"""
apps/compliance/models.py

Compliance models: immutable audit log and GDPR consent records.

AuditLog is append-only and must never be modified or deleted.
GDPR consent records track when consent was given and revoked.
"""

import uuid
import logging
from django.db import models
from django.conf import settings
from django.utils import timezone

logger = logging.getLogger(__name__)


class AuditLog(models.Model):
    """
    Immutable audit trail record.

    Records every security-relevant action: authentication, key operations,
    fraud events, admin actions, GDPR requests.

    These records must never be deleted — even for GDPR erasure requests
    (audit logs are a legitimate interest override under GDPR Art. 17(3)(b)).
    Actor PII is pseudonymised on GDPR erasure (actor set to null, actor_email
    replaced with a one-way hash).
    """

    id            = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    timestamp     = models.DateTimeField(default=timezone.now, db_index=True)
    actor         = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL,
        null=True, blank=True, related_name="audit_logs")
    actor_email   = models.CharField(max_length=256, blank=True)  # pseudonymised on erasure
    action        = models.CharField(max_length=128, db_index=True)
    resource_type = models.CharField(max_length=64, blank=True)
    resource_id   = models.CharField(max_length=256, blank=True)
    ip_address    = models.GenericIPAddressField(null=True, blank=True)
    user_agent    = models.TextField(blank=True)
    metadata      = models.JSONField(default=dict, blank=True)
    success       = models.BooleanField(default=True)

    class Meta:
        db_table = "audit_logs"
        ordering = ["-timestamp"]
        default_permissions = ("add", "view")  # no change/delete

    def __str__(self) -> str:
        return f"AuditLog({self.action}, actor={self.actor_id}, ts={self.timestamp})"

    def delete(self, *args, **kwargs):
        """Prevent deletion of audit records."""
        raise RuntimeError("AuditLog records are immutable and cannot be deleted.")

    @classmethod
    def log(
        cls,
        action: str,
        actor=None,
        resource_type: str = "",
        resource_id: str = "",
        ip_address: str = None,
        user_agent: str = "",
        metadata: dict = None,
        success: bool = True,
    ) -> "AuditLog":
        """
        Create an audit log entry.

        Convenience classmethod. Does not raise — logs errors internally.

        @param action         Action identifier (e.g. "user.login", "message.delete").
        @param actor          User model instance (optional).
        @param resource_type  Type of affected resource.
        @param resource_id    ID of affected resource.
        @param ip_address     Request IP address.
        @param user_agent     HTTP User-Agent string.
        @param metadata       Additional JSON-serialisable metadata.
        @param success        Whether the action succeeded.
        @return               Created AuditLog instance.
        """
        try:
            return cls.objects.create(
                actor=actor,
                actor_email=actor.email if actor else "",
                action=action,
                resource_type=resource_type,
                resource_id=resource_id,
                ip_address=ip_address,
                user_agent=user_agent,
                metadata=metadata or {},
                success=success,
            )
        except Exception as exc:
            logger.error("AuditLog.log failed (action=%s): %s", action, exc)


class GDPRConsentRecord(models.Model):
    """
    Records GDPR consent events for each user.

    A new record is created whenever consent is given or revoked.
    The consent_given field distinguishes consent from withdrawal.
    """

    id              = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user            = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL,
        null=True, related_name="gdpr_consents")
    consent_given   = models.BooleanField()  # True=given, False=withdrawn
    consent_type    = models.CharField(max_length=64, default="terms_and_privacy")
    given_at        = models.DateTimeField(default=timezone.now)
    ip_address      = models.GenericIPAddressField(null=True, blank=True)
    user_agent      = models.TextField(blank=True)

    class Meta:
        db_table = "gdpr_consent_records"
        ordering = ["-given_at"]

    def __str__(self) -> str:
        verb = "given" if self.consent_given else "withdrawn"
        return f"GDPRConsent({verb}, user={self.user_id}, at={self.given_at})"


class DataRetentionPolicy(models.Model):
    """
    Configurable data retention policy per resource type.

    The compliance Celery task reads these settings to determine
    when to purge data. Default: 365 days for messages.
    """

    id              = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    resource_type   = models.CharField(max_length=64, unique=True)
    retention_days  = models.IntegerField(default=365)
    auto_purge      = models.BooleanField(default=True)
    updated_at      = models.DateTimeField(auto_now=True)
    updated_by      = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL,
        null=True, blank=True)

    class Meta:
        db_table = "data_retention_policies"

    def __str__(self) -> str:
        return f"RetentionPolicy({self.resource_type}: {self.retention_days}d)"
