"""
apps/users/models.py

Custom User model and related models for Clavemess.

Key design decisions:
  - UUID primary keys throughout
  - Argon2 password hashing (PASSWORD_HASHERS)
  - Field-level AES-256-GCM encryption for signing keys (via crypto_bridge)
  - RBAC roles: admin, verified_user, unverified_user, blocked
  - FIDO2 credential storage
  - Per-user PQC algorithm preferences (algorithm agility)
  - GDPR consent and erasure tracking
"""

import uuid
import logging
from django.contrib.auth.models import AbstractBaseUser, PermissionsMixin
from django.db import models
from django.utils import timezone

logger = logging.getLogger(__name__)


class UserRole(models.TextChoices):
    """RBAC role choices — mirrors C++ anti_fraud.hpp policy."""
    ADMIN           = "admin",           "Administrator"
    VERIFIED_USER   = "verified_user",   "Verified User"
    UNVERIFIED_USER = "unverified_user", "Unverified User"
    BLOCKED         = "blocked",         "Blocked"


class UserManager(models.Manager):
    """Custom manager for the User model."""

    def create_user(self, email: str, password: str, **extra_fields):
        """
        Create and save a regular user with email and password.

        @param email     User's email address (login identifier).
        @param password  Plaintext password (hashed with Argon2).
        @return          Saved User instance.
        """
        if not email:
            raise ValueError("email is required")
        email = self.normalize_email(email)
        extra_fields.setdefault("role", UserRole.UNVERIFIED_USER)
        extra_fields.setdefault("is_active", True)
        user = self.model(email=email, **extra_fields)
        user.set_password(password)
        user.save(using=self._db)
        return user

    def create_superuser(self, email: str, password: str, **extra_fields):
        """Create a superuser (admin role, is_staff, is_superuser)."""
        extra_fields.setdefault("is_staff", True)
        extra_fields.setdefault("is_superuser", True)
        extra_fields.setdefault("role", UserRole.ADMIN)
        return self.create_user(email, password, **extra_fields)

    def normalize_email(self, email: str) -> str:
        """Lowercase and strip the email address."""
        return email.strip().lower()


class User(AbstractBaseUser, PermissionsMixin):
    """
    Clavemess user account.

    Fields:
      id             UUID primary key (never sequential int).
      email          Login identifier; unique; normalised to lowercase.
      display_name   User-facing name (not used for auth).
      role           RBAC role (controls what messages can be sent/received).
      is_active      Account enabled; set to False instead of deleting.
      is_staff       Django admin access.
      date_joined    Account creation timestamp.
      last_seen      Last WebSocket or API activity.
      email_verified Whether the email has been confirmed.
      mfa_enabled    Whether FIDO2/WebAuthn MFA is active.
      pqc_kem_algo   User's preferred KEM algorithm (algorithm agility).
      pqc_sig_algo   User's preferred signature algorithm.
      sig_public_key ML-DSA-65 public key (stored in DB for verification).
      sig_secret_key_enc  AES-256-GCM encrypted signing secret key.
                     Never transmitted. Decrypted only during signing.
      kem_public_key KEM public key for this user's device.
      oauth_provider OAuth provider name if created via social auth.
      gdpr_consent_at   When GDPR consent was given.
      gdpr_erasure_requested_at  When erasure was requested (GDPR Art. 17).
    """

    id             = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    email          = models.EmailField(unique=True, db_index=True)
    display_name   = models.CharField(max_length=128, blank=True)
    role           = models.CharField(
        max_length=32, choices=UserRole.choices,
        default=UserRole.UNVERIFIED_USER, db_index=True)
    is_active      = models.BooleanField(default=True)
    is_staff       = models.BooleanField(default=False)
    date_joined    = models.DateTimeField(default=timezone.now)
    last_seen      = models.DateTimeField(null=True, blank=True)
    email_verified = models.BooleanField(default=False)
    mfa_enabled    = models.BooleanField(default=False)

    # PQC algorithm preferences (algorithm agility per user)
    pqc_kem_algo   = models.CharField(max_length=64, default="ML_KEM_1024")
    pqc_sig_algo   = models.CharField(max_length=64, default="ML_DSA_65")

    # PQC keys — stored as base64-encoded bytes
    # sig_secret_key_enc is AES-256-GCM encrypted before storage
    sig_public_key     = models.BinaryField(null=True, blank=True)
    sig_secret_key_enc = models.BinaryField(null=True, blank=True)  # encrypted
    kem_public_key     = models.BinaryField(null=True, blank=True)

    # OAuth
    oauth_provider = models.CharField(max_length=32, blank=True)
    oauth_uid      = models.CharField(max_length=256, blank=True)

    # GDPR
    gdpr_consent_at              = models.DateTimeField(null=True, blank=True)
    gdpr_erasure_requested_at    = models.DateTimeField(null=True, blank=True)
    gdpr_erasure_completed_at    = models.DateTimeField(null=True, blank=True)

    USERNAME_FIELD  = "email"
    REQUIRED_FIELDS = []

    objects = UserManager()

    class Meta:
        db_table        = "users"
        verbose_name    = "user"
        verbose_name_plural = "users"
        indexes = [
            models.Index(fields=["role"]),
            models.Index(fields=["email_verified"]),
        ]

    def __str__(self) -> str:
        return f"{self.email} ({self.role})"

    def get_full_name(self) -> str:
        return self.display_name or self.email

    def get_short_name(self) -> str:
        return self.display_name or self.email.split("@")[0]

    @property
    def is_verified(self) -> bool:
        return self.email_verified and self.role == UserRole.VERIFIED_USER

    @property
    def is_blocked(self) -> bool:
        return self.role == UserRole.BLOCKED

    def promote_to_verified(self) -> None:
        """Upgrade an unverified_user to verified_user after ID check."""
        if self.role == UserRole.UNVERIFIED_USER:
            self.role = UserRole.VERIFIED_USER
            self.save(update_fields=["role"])

    def block(self) -> None:
        """Block a user — they can no longer send messages."""
        self.role = UserRole.BLOCKED
        self.is_active = False
        self.save(update_fields=["role", "is_active"])


class FIDO2Credential(models.Model):
    """
    Stores a FIDO2/WebAuthn credential for MFA.

    Each user may have multiple devices registered.
    Credentials are verified on login via the fido2 library.
    """

    id             = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user           = models.ForeignKey(
        User, on_delete=models.CASCADE, related_name="fido2_credentials")
    credential_id  = models.BinaryField(unique=True)
    public_key     = models.BinaryField()
    sign_count     = models.PositiveBigIntegerField(default=0)
    device_name    = models.CharField(max_length=128, blank=True)
    aaguid         = models.CharField(max_length=64, blank=True)
    created_at     = models.DateTimeField(auto_now_add=True)
    last_used_at   = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = "fido2_credentials"

    def __str__(self) -> str:
        return f"{self.user.email} — {self.device_name or 'unnamed'}"


class UserSession(models.Model):
    """
    Tracks active WebSocket sessions for a user.

    Stores the hybrid KEM session key material (encrypted) so that
    the server can resume or revoke sessions.
    """

    id              = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user            = models.ForeignKey(
        User, on_delete=models.CASCADE, related_name="sessions")
    channel_name    = models.CharField(max_length=256, unique=True)
    created_at      = models.DateTimeField(auto_now_add=True)
    last_activity   = models.DateTimeField(auto_now=True)
    is_active       = models.BooleanField(default=True)

    # Serialised hybrid public key bundle sent to the client
    hybrid_pub_key  = models.BinaryField(null=True, blank=True)
    # AES-256-GCM encrypted session key (derived from hybrid KEM)
    session_key_enc = models.BinaryField(null=True, blank=True)

    class Meta:
        db_table = "user_sessions"
        indexes  = [models.Index(fields=["user", "is_active"])]
