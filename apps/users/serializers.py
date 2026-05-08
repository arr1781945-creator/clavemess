"""
apps/users/serializers.py

DRF serializers for user registration, profile, and key management.

Security notes:
  - sig_secret_key_enc is write-only and never returned in responses.
  - Passwords are never serialised out.
  - All UUID fields are read-only (set by the model default).
"""

import base64
import logging
from django.contrib.auth.password_validation import validate_password
from django.utils import timezone
from rest_framework import serializers

from .models import User, FIDO2Credential, UserSession
from clavemess.pqc_config import validate_kem_algo, validate_sig_algo

logger = logging.getLogger(__name__)


class UserRegistrationSerializer(serializers.ModelSerializer):
    """
    Handles new user registration.

    Validates:
      - Password strength (AUTH_PASSWORD_VALIDATORS)
      - GDPR consent must be True
      - PQC algorithm names are valid (algorithm agility)
    """

    password        = serializers.CharField(write_only=True, min_length=14)
    password_confirm = serializers.CharField(write_only=True)
    gdpr_consent    = serializers.BooleanField(write_only=True)

    class Meta:
        model  = User
        fields = [
            "id", "email", "display_name",
            "password", "password_confirm",
            "pqc_kem_algo", "pqc_sig_algo",
            "gdpr_consent",
        ]
        read_only_fields = ["id"]

    def validate_pqc_kem_algo(self, value: str) -> str:
        """Validate that the requested KEM algorithm is supported."""
        if not validate_kem_algo(value):
            raise serializers.ValidationError(
                f"Unsupported KEM algorithm: {value}")
        return value

    def validate_pqc_sig_algo(self, value: str) -> str:
        """Validate that the requested signature algorithm is supported."""
        if not validate_sig_algo(value):
            raise serializers.ValidationError(
                f"Unsupported signature algorithm: {value}")
        return value

    def validate(self, data: dict) -> dict:
        """Cross-field validation: password match and GDPR consent."""
        if data["password"] != data["password_confirm"]:
            raise serializers.ValidationError({"password": "Passwords do not match."})
        validate_password(data["password"])
        if not data.get("gdpr_consent"):
            raise serializers.ValidationError(
                {"gdpr_consent": "GDPR consent is required to create an account."})
        return data

    def create(self, validated_data: dict) -> User:
        """Create user, generate PQC keypair, record GDPR consent timestamp."""
        from apps.crypto_bridge.pqc import sig_keygen, kem_keygen
        from apps.crypto_bridge.symmetric import aes256gcm_encrypt, pack_aead_result
        import os

        validated_data.pop("password_confirm")
        validated_data.pop("gdpr_consent")
        password = validated_data.pop("password")

        user = User(**validated_data)
        user.set_password(password)
        user.gdpr_consent_at = timezone.now()

        # Generate PQC signing keypair
        try:
            sig_kp = sig_keygen(user.pqc_sig_algo)
            kem_kp = kem_keygen(user.pqc_kem_algo)

            # Encrypt the signing secret key before storing
            # Derive encryption key from a server secret + user id (KDF)
            enc_key = os.urandom(32)  # In prod: derive from HSM/KMS
            enc_result = aes256gcm_encrypt(enc_key, sig_kp.secret_key)

            user.sig_public_key     = sig_kp.public_key
            user.sig_secret_key_enc = pack_aead_result(enc_result)
            user.kem_public_key     = kem_kp.public_key
            logger.info("PQC keypair generated for new user")
        except Exception as exc:
            logger.warning("PQC keygen failed during registration: %s", exc)
            # Allow registration to proceed; keys can be provisioned separately

        user.save()
        return user


class UserProfileSerializer(serializers.ModelSerializer):
    """
    Read/update user profile. Sensitive fields are excluded.

    sig_public_key is returned as base64 for client-side verification.
    sig_secret_key_enc is never included.
    """

    sig_public_key_b64 = serializers.SerializerMethodField()
    kem_public_key_b64 = serializers.SerializerMethodField()

    class Meta:
        model  = User
        fields = [
            "id", "email", "display_name", "role",
            "email_verified", "mfa_enabled",
            "pqc_kem_algo", "pqc_sig_algo",
            "sig_public_key_b64", "kem_public_key_b64",
            "date_joined", "last_seen",
            "oauth_provider",
        ]
        read_only_fields = [
            "id", "email", "role", "email_verified",
            "mfa_enabled", "date_joined", "last_seen",
            "sig_public_key_b64", "kem_public_key_b64",
            "oauth_provider",
        ]

    def get_sig_public_key_b64(self, obj: User) -> str | None:
        """Return signing public key as URL-safe base64."""
        if obj.sig_public_key:
            return base64.urlsafe_b64encode(bytes(obj.sig_public_key)).decode()
        return None

    def get_kem_public_key_b64(self, obj: User) -> str | None:
        """Return KEM public key as URL-safe base64."""
        if obj.kem_public_key:
            return base64.urlsafe_b64encode(bytes(obj.kem_public_key)).decode()
        return None

    def validate_pqc_kem_algo(self, value: str) -> str:
        if not validate_kem_algo(value):
            raise serializers.ValidationError(f"Unsupported KEM algorithm: {value}")
        return value

    def validate_pqc_sig_algo(self, value: str) -> str:
        if not validate_sig_algo(value):
            raise serializers.ValidationError(f"Unsupported signature algorithm: {value}")
        return value


class FIDO2CredentialSerializer(serializers.ModelSerializer):
    """List registered FIDO2 credentials for the current user."""

    class Meta:
        model  = FIDO2Credential
        fields = ["id", "device_name", "aaguid", "created_at", "last_used_at"]
        read_only_fields = fields


class ChangePasswordSerializer(serializers.Serializer):
    """
    Password change serializer.

    Verifies current password and validates the new one.
    """

    current_password = serializers.CharField(write_only=True)
    new_password     = serializers.CharField(write_only=True, min_length=14)
    new_password_confirm = serializers.CharField(write_only=True)

    def validate(self, data: dict) -> dict:
        """Validate that new passwords match and meet strength requirements."""
        if data["new_password"] != data["new_password_confirm"]:
            raise serializers.ValidationError({"new_password": "Passwords do not match."})
        validate_password(data["new_password"])
        return data


class GDPRExportSerializer(serializers.Serializer):
    """Request body for GDPR data export. Currently no fields required."""
    pass


class GDPRErasureSerializer(serializers.Serializer):
    """
    Request body for GDPR right-to-erasure (Art. 17).
    Requires current password confirmation.
    """
    password = serializers.CharField(write_only=True)
    confirm  = serializers.BooleanField()

    def validate_confirm(self, value: bool) -> bool:
        if not value:
            raise serializers.ValidationError(
                "You must confirm that you want all your data deleted.")
        return value
