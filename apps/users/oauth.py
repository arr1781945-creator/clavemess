"""
apps/users/oauth.py

django-allauth adapters for Google and GitHub OAuth2 sign-in,
and a customised SimpleJWT token serializer that embeds role claims.

OAuth flow:
  1. User clicks "Sign in with Google/GitHub"
  2. allauth handles the OAuth dance
  3. ClavemessSocialAccountAdapter.save_user() is called
  4. PQC keypair is generated for the new user
  5. JWT tokens are issued
"""

import logging
from allauth.account.adapter import DefaultAccountAdapter
from allauth.socialaccount.adapter import DefaultSocialAccountAdapter
from rest_framework_simplejwt.serializers import TokenObtainPairSerializer
from rest_framework_simplejwt.views import TokenObtainPairView

from .models import User, UserRole

logger = logging.getLogger(__name__)


class ClavemessAccountAdapter(DefaultAccountAdapter):
    """
    Custom allauth account adapter.

    Overrides email normalisation and post-signup behaviour
    to generate PQC keypairs for locally-registered accounts.
    """

    def save_user(self, request, user, form, commit=True):
        """
        Save the user and generate PQC keys after local registration.

        @param request  HTTP request.
        @param user     Unsaved User instance.
        @param form     Registration form.
        @param commit   Whether to save to DB.
        @return         Saved User instance.
        """
        user = super().save_user(request, user, form, commit=False)
        user.role = UserRole.UNVERIFIED_USER
        if commit:
            user.save()
            _provision_pqc_keys(user)
        return user

    def is_open_for_signup(self, request) -> bool:
        """Allow public registration."""
        return True


class ClavemessSocialAccountAdapter(DefaultSocialAccountAdapter):
    """
    Custom allauth social account adapter for OAuth2 providers.

    On first OAuth sign-in, creates the user with verified_user role
    (email already verified by the provider) and generates PQC keys.
    """

    def save_user(self, request, sociallogin, form=None):
        """
        Save OAuth user. Set role to verified_user since provider has verified email.

        @param request      HTTP request.
        @param sociallogin  allauth SocialLogin object with provider data.
        @param form         Optional form (None for OAuth flows).
        @return             Saved User instance.
        """
        user = super().save_user(request, sociallogin, form)

        # Mark as verified — OAuth provider has confirmed the email
        user.email_verified = True
        user.role = UserRole.VERIFIED_USER
        user.oauth_provider = sociallogin.account.provider
        user.oauth_uid = sociallogin.account.uid
        user.save(update_fields=[
            "email_verified", "role", "oauth_provider", "oauth_uid"])

        _provision_pqc_keys(user)
        logger.info(
            "OAuth user created: %s via %s",
            user.email, user.oauth_provider)
        return user

    def is_auto_signup_allowed(self, request, sociallogin) -> bool:
        """
        Auto-signup allowed if the email is not already taken by a local account.

        If the email exists via local registration, link the social account
        to the existing user instead of creating a duplicate.
        """
        email = sociallogin.user.email
        if email and User.objects.filter(email=email).exists():
            return False
        return True


# ─────────────────────────────────────────────────────────────────────────────
# Custom JWT token serializer (adds role and PQC claims)
# ─────────────────────────────────────────────────────────────────────────────

class ClavemessTokenObtainPairSerializer(TokenObtainPairSerializer):
    """
    Extends the SimpleJWT token serializer to embed RBAC and PQC claims.

    Extra claims added to access token:
      role, email_verified, mfa_enabled, pqc_kem_algo, pqc_sig_algo
    """

    @classmethod
    def get_token(cls, user: User):
        """
        Generate a token with Clavemess-specific claims.

        @param user  Authenticated user.
        @return      Token with custom claims.
        """
        token = super().get_token(user)
        from .rbac import enrich_jwt_claims
        enrich_jwt_claims(token, user)
        return token


class ClavemessTokenObtainPairView(TokenObtainPairView):
    """
    POST /api/v1/auth/token/

    Standard email+password login that returns a JWT pair with
    Clavemess role and PQC claims embedded.

    Protected by Django Axes brute-force detection.
    """

    serializer_class = ClavemessTokenObtainPairSerializer


# ─────────────────────────────────────────────────────────────────────────────
# PQC key provisioning helper
# ─────────────────────────────────────────────────────────────────────────────

def _provision_pqc_keys(user: User) -> None:
    """
    Generate and store PQC signing and KEM keypairs for a new user.

    The signing secret key is AES-256-GCM encrypted before storage.
    In production, the encryption key should be derived from a KMS/HSM.
    This function is idempotent — skipped if keys already exist.

    @param user  User instance (must already be saved to DB).
    """
    if user.sig_public_key:
        return  # Keys already provisioned

    try:
        import os
        from apps.crypto_bridge.pqc import sig_keygen, kem_keygen
        from apps.crypto_bridge.symmetric import aes256gcm_encrypt, pack_aead_result

        sig_kp = sig_keygen(user.pqc_sig_algo)
        kem_kp = kem_keygen(user.pqc_kem_algo)

        # Encrypt the signing secret key before storage
        # TODO production: replace os.urandom(32) with KMS-derived key
        enc_key = os.urandom(32)
        enc_result = aes256gcm_encrypt(enc_key, sig_kp.secret_key)

        User.objects.filter(id=user.id).update(
            sig_public_key=sig_kp.public_key,
            sig_secret_key_enc=pack_aead_result(enc_result),
            kem_public_key=kem_kp.public_key,
        )
        logger.info("PQC keys provisioned for user %s", user.id)
    except Exception as exc:
        logger.error("PQC key provisioning failed for user %s: %s", user.id, exc)
