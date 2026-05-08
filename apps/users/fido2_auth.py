"""
apps/users/fido2_auth.py

FIDO2/WebAuthn MFA registration and authentication using the fido2 library.

Flow — Registration:
  1. GET  /api/v1/users/mfa/register/begin/    → options (PublicKeyCredentialCreationOptions)
  2. POST /api/v1/users/mfa/register/complete/  → credential stored in FIDO2Credential

Flow — Authentication (login MFA challenge):
  1. GET  /api/v1/users/mfa/authenticate/begin/    → options (PublicKeyCredentialRequestOptions)
  2. POST /api/v1/users/mfa/authenticate/complete/  → verify, issue JWT

State (challenge) is stored in the server-side Django session.
"""

import logging
from django.conf import settings
from django.utils import timezone
from rest_framework import permissions, status
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView
from fido2.webauthn import (
    PublicKeyCredentialRpEntity,
    PublicKeyCredentialUserEntity,
    AuthenticatorSelectionCriteria,
    UserVerificationRequirement,
)
from fido2.server import Fido2Server
from fido2.cbor import encode as cbor_encode, decode as cbor_decode
import base64

from .models import User, FIDO2Credential
from apps.compliance.models import AuditLog

logger = logging.getLogger(__name__)

# ─────────────────────────────────────────────────────────────────────────────
# Fido2Server singleton
# ─────────────────────────────────────────────────────────────────────────────

_rp = PublicKeyCredentialRpEntity(
    id=settings.FIDO2_RP_ID,
    name=settings.FIDO2_RP_NAME,
)
_fido2_server = Fido2Server(_rp)


def _get_existing_credentials(user: User):
    """
    Return list of AttestedCredentialData for all registered devices.

    @param user  The User whose credentials to load.
    @return      List of fido2 credential data objects.
    """
    from fido2.webauthn import AttestedCredentialData
    credentials = []
    for cred in FIDO2Credential.objects.filter(user=user):
        try:
            data = AttestedCredentialData(bytes(cred.public_key))
            credentials.append(data)
        except Exception as exc:
            logger.warning("Malformed credential %s: %s", cred.id, exc)
    return credentials


# ─────────────────────────────────────────────────────────────────────────────
# Registration
# ─────────────────────────────────────────────────────────────────────────────

class FIDO2RegisterBeginView(APIView):
    """
    GET /api/v1/users/mfa/register/begin/

    Begin WebAuthn credential registration. Returns creation options
    and stores the challenge in the session.
    """

    permission_classes = [permissions.IsAuthenticated]

    def get(self, request: Request) -> Response:
        user = request.user
        existing = _get_existing_credentials(user)

        registration_data, state = _fido2_server.register_begin(
            user=PublicKeyCredentialUserEntity(
                id=str(user.id).encode(),
                name=user.email,
                display_name=user.display_name or user.email,
            ),
            credentials=existing,
            authenticator_selection=AuthenticatorSelectionCriteria(
                user_verification=UserVerificationRequirement.REQUIRED,
            ),
        )
        request.session["fido2_registration_state"] = state
        return Response({
            "publicKey": dict(registration_data),
        })


class FIDO2RegisterCompleteView(APIView):
    """
    POST /api/v1/users/mfa/register/complete/

    Complete WebAuthn credential registration. Verifies the attestation
    and stores the credential in FIDO2Credential.
    """

    permission_classes = [permissions.IsAuthenticated]

    def post(self, request: Request) -> Response:
        state = request.session.pop("fido2_registration_state", None)
        if not state:
            return Response(
                {"detail": "No registration state found. Please restart the flow."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        try:
            auth_data = _fido2_server.register_complete(
                state=state,
                response=request.data,
            )
        except Exception as exc:
            logger.warning("FIDO2 registration failed for %s: %s",
                           request.user.id, exc)
            return Response(
                {"detail": f"Registration failed: {exc}"},
                status=status.HTTP_400_BAD_REQUEST,
            )

        cred = FIDO2Credential.objects.create(
            user=request.user,
            credential_id=bytes(auth_data.credential_id),
            public_key=bytes(auth_data),
            sign_count=auth_data.counter,
            device_name=request.data.get("device_name", ""),
            aaguid=str(auth_data.aaguid) if auth_data.aaguid else "",
        )

        # Enable MFA on user account
        request.user.mfa_enabled = True
        request.user.save(update_fields=["mfa_enabled"])

        AuditLog.log(
            actor=request.user, action="user.mfa_credential_registered",
            resource_type="fido2_credential", resource_id=str(cred.id))

        logger.info("FIDO2 credential registered for user %s", request.user.id)
        return Response({"detail": "MFA device registered successfully.",
                         "credential_id": str(cred.id)},
                        status=status.HTTP_201_CREATED)


# ─────────────────────────────────────────────────────────────────────────────
# Authentication
# ─────────────────────────────────────────────────────────────────────────────

class FIDO2AuthBeginView(APIView):
    """
    POST /api/v1/users/mfa/authenticate/begin/

    Begin MFA authentication. Client posts { email } to get assertion options.
    Challenge is stored in the session.
    """

    permission_classes = [permissions.AllowAny]

    def post(self, request: Request) -> Response:
        email = request.data.get("email", "").strip().lower()
        try:
            user = User.objects.get(email=email, is_active=True, mfa_enabled=True)
        except User.DoesNotExist:
            # Don't reveal whether the user exists
            return Response({"detail": "MFA challenge issued."},
                            status=status.HTTP_200_OK)

        credentials = _get_existing_credentials(user)
        if not credentials:
            return Response(
                {"detail": "No credentials registered."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        auth_data, state = _fido2_server.authenticate_begin(credentials)
        request.session["fido2_auth_state"] = state
        request.session["fido2_auth_user_id"] = str(user.id)

        return Response({"publicKey": dict(auth_data)})


class FIDO2AuthCompleteView(APIView):
    """
    POST /api/v1/users/mfa/authenticate/complete/

    Complete MFA authentication. On success, issues JWT tokens.
    """

    permission_classes = [permissions.AllowAny]

    def post(self, request: Request) -> Response:
        state = request.session.pop("fido2_auth_state", None)
        user_id = request.session.pop("fido2_auth_user_id", None)

        if not state or not user_id:
            return Response(
                {"detail": "No authentication state found."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        try:
            user = User.objects.get(id=user_id, is_active=True)
        except User.DoesNotExist:
            return Response({"detail": "User not found."}, status=status.HTTP_400_BAD_REQUEST)

        credentials = _get_existing_credentials(user)

        try:
            credential, auth_data = _fido2_server.authenticate_complete(
                state=state,
                credentials=credentials,
                response=request.data,
            )
        except Exception as exc:
            logger.warning("FIDO2 auth failed for user %s: %s", user_id, exc)
            AuditLog.log(
                actor=user, action="user.mfa_auth_failed",
                resource_type="user", resource_id=user_id)
            return Response(
                {"detail": "Authentication failed."},
                status=status.HTTP_401_UNAUTHORIZED,
            )

        # Update sign count to prevent replay attacks
        cred_obj = FIDO2Credential.objects.get(
            credential_id=bytes(credential.credential_id))
        cred_obj.sign_count = auth_data.counter
        cred_obj.last_used_at = timezone.now()
        cred_obj.save(update_fields=["sign_count", "last_used_at"])

        # Issue JWT
        from rest_framework_simplejwt.tokens import RefreshToken
        refresh = RefreshToken.for_user(user)
        refresh["role"] = user.role

        AuditLog.log(
            actor=user, action="user.mfa_auth_success",
            resource_type="user", resource_id=str(user.id))

        return Response({
            "access":  str(refresh.access_token),
            "refresh": str(refresh),
        })
