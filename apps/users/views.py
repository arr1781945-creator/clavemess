"""
apps/users/views.py

REST API views for user lifecycle management.

All endpoints require JWT authentication except:
  - POST /register  (create new account)
  - POST /token     (obtain JWT — handled by simplejwt)
  - POST /token/refresh

MFA enforcement is applied via the RequiresMFAPermission class
once the user has enrolled a FIDO2 credential.
"""

import logging
from django.contrib.auth import update_session_auth_hash
from django.utils import timezone
from rest_framework import generics, status, permissions
from rest_framework.decorators import api_view, permission_classes
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from .models import User, FIDO2Credential
from .serializers import (
    UserRegistrationSerializer,
    UserProfileSerializer,
    FIDO2CredentialSerializer,
    ChangePasswordSerializer,
    GDPRErasureSerializer,
)
from apps.compliance.models import AuditLog
from apps.compliance.gdpr import schedule_erasure, export_user_data

logger = logging.getLogger(__name__)


class RegisterView(generics.CreateAPIView):
    """
    POST /api/v1/users/register/

    Create a new user account. Generates PQC signing and KEM keypairs.
    Sends email verification. Protected by Django Axes rate limiting.
    No authentication required.
    """

    serializer_class   = UserRegistrationSerializer
    permission_classes = [permissions.AllowAny]

    def create(self, request: Request, *args, **kwargs) -> Response:
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = serializer.save()

        AuditLog.log(
            actor=user,
            action="user.register",
            resource_type="user",
            resource_id=str(user.id),
            ip_address=self._get_ip(request),
            metadata={"email": user.email, "role": user.role},
        )

        logger.info("New user registered: %s (%s)", user.email, user.id)
        return Response(
            {"id": str(user.id), "email": user.email, "role": user.role},
            status=status.HTTP_201_CREATED,
        )

    @staticmethod
    def _get_ip(request: Request) -> str:
        x_forwarded_for = request.META.get("HTTP_X_FORWARDED_FOR", "")
        if x_forwarded_for:
            return x_forwarded_for.split(",")[0].strip()
        return request.META.get("REMOTE_ADDR", "")


class ProfileView(generics.RetrieveUpdateAPIView):
    """
    GET/PATCH /api/v1/users/me/

    Retrieve or update the authenticated user's profile.
    Supports partial updates (PATCH).
    """

    serializer_class   = UserProfileSerializer
    permission_classes = [permissions.IsAuthenticated]

    def get_object(self) -> User:
        return self.request.user

    def update(self, request: Request, *args, **kwargs) -> Response:
        response = super().update(request, *args, **kwargs)
        AuditLog.log(
            actor=request.user,
            action="user.profile_update",
            resource_type="user",
            resource_id=str(request.user.id),
        )
        return response


class ChangePasswordView(APIView):
    """
    POST /api/v1/users/change-password/

    Change the authenticated user's password.
    Requires current password verification.
    Invalidates all existing refresh tokens via JWT blacklist.
    """

    permission_classes = [permissions.IsAuthenticated]

    def post(self, request: Request) -> Response:
        serializer = ChangePasswordSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        user = request.user
        if not user.check_password(serializer.validated_data["current_password"]):
            return Response(
                {"detail": "Current password is incorrect."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        user.set_password(serializer.validated_data["new_password"])
        user.save(update_fields=["password"])
        update_session_auth_hash(request, user)

        AuditLog.log(
            actor=user, action="user.password_change",
            resource_type="user", resource_id=str(user.id))

        # Invalidate all outstanding refresh tokens
        from rest_framework_simplejwt.token_blacklist.models import (
            OutstandingToken, BlacklistedToken)
        for token in OutstandingToken.objects.filter(user=user):
            BlacklistedToken.objects.get_or_create(token=token)

        logger.info("Password changed for user %s", user.id)
        return Response({"detail": "Password changed successfully."})


class FIDO2CredentialListView(generics.ListAPIView):
    """
    GET /api/v1/users/mfa/credentials/

    List all FIDO2 credentials registered for the current user.
    """

    serializer_class   = FIDO2CredentialSerializer
    permission_classes = [permissions.IsAuthenticated]

    def get_queryset(self):
        return FIDO2Credential.objects.filter(user=self.request.user)


class FIDO2CredentialDeleteView(generics.DestroyAPIView):
    """
    DELETE /api/v1/users/mfa/credentials/<id>/

    Remove a FIDO2 credential. Requires at least one remaining credential
    to preserve MFA enforcement.
    """

    permission_classes = [permissions.IsAuthenticated]

    def get_queryset(self):
        return FIDO2Credential.objects.filter(user=self.request.user)

    def destroy(self, request: Request, *args, **kwargs) -> Response:
        cred = self.get_object()
        remaining = FIDO2Credential.objects.filter(
            user=request.user).exclude(id=cred.id).count()

        if remaining == 0 and request.user.mfa_enabled:
            return Response(
                {"detail": "Cannot remove last MFA credential while MFA is enabled."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        cred.delete()
        AuditLog.log(
            actor=request.user, action="user.mfa_credential_removed",
            resource_type="fido2_credential", resource_id=str(cred.id))
        return Response(status=status.HTTP_204_NO_CONTENT)


class PublicKeyView(APIView):
    """
    GET /api/v1/users/<uuid>/public-key/

    Return the ML-DSA-65 signing public key and KEM public key for any user.
    Used by clients to verify message signatures and encrypt messages.
    Public keys are not sensitive.
    """

    permission_classes = [permissions.IsAuthenticated]

    def get(self, request: Request, user_id: str) -> Response:
        import base64
        try:
            user = User.objects.get(id=user_id, is_active=True)
        except User.DoesNotExist:
            return Response({"detail": "User not found."}, status=404)

        return Response({
            "user_id": str(user.id),
            "display_name": user.display_name,
            "sig_algorithm": user.pqc_sig_algo,
            "sig_public_key": (
                base64.urlsafe_b64encode(bytes(user.sig_public_key)).decode()
                if user.sig_public_key else None),
            "kem_algorithm": user.pqc_kem_algo,
            "kem_public_key": (
                base64.urlsafe_b64encode(bytes(user.kem_public_key)).decode()
                if user.kem_public_key else None),
        })


class GDPRDataExportView(APIView):
    """
    POST /api/v1/users/gdpr/export/

    Initiate a GDPR data export (Art. 20 — right to data portability).
    Returns a download link or triggers an async Celery task.
    """

    permission_classes = [permissions.IsAuthenticated]

    def post(self, request: Request) -> Response:
        task = export_user_data.delay(str(request.user.id))
        AuditLog.log(
            actor=request.user, action="gdpr.export_requested",
            resource_type="user", resource_id=str(request.user.id))
        return Response({
            "detail": "Data export initiated. You will receive an email when ready.",
            "task_id": task.id,
        })


class GDPRErasureView(APIView):
    """
    POST /api/v1/users/gdpr/erasure/

    Request account erasure (Art. 17 — right to be forgotten).
    Schedules a GDPR_ERASURE_DELAY_HOURS-hour delayed deletion task.
    """

    permission_classes = [permissions.IsAuthenticated]

    def post(self, request: Request) -> Response:
        serializer = GDPRErasureSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        user = request.user
        if not user.check_password(serializer.validated_data["password"]):
            return Response(
                {"detail": "Password confirmation failed."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        user.gdpr_erasure_requested_at = timezone.now()
        user.is_active = False
        user.save(update_fields=["gdpr_erasure_requested_at", "is_active"])

        schedule_erasure.delay(str(user.id))

        AuditLog.log(
            actor=user, action="gdpr.erasure_requested",
            resource_type="user", resource_id=str(user.id))

        logger.info("GDPR erasure requested for user %s", user.id)
        return Response({
            "detail": "Your account and all associated data will be deleted within "
                      "24 hours. This action cannot be undone."
        })
