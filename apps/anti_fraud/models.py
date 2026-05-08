"""
apps/anti_fraud/models.py

Immutable fraud event log.
FraudEvent records are never deleted — they form the audit trail.
"""

import uuid
from django.db import models
from django.conf import settings


class FraudEvent(models.Model):
    """
    Immutable record of a detected fraud event.

    Created when ML-DSA-65 signature verification fails or when a
    blocked/unknown role attempts to send a message.
    These records are append-only and must never be deleted
    (not even via GDPR erasure — they are audit records, not personal data).
    """

    id           = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    message      = models.OneToOneField(
        "messaging.Message", on_delete=models.SET_NULL,
        null=True, related_name="fraud_event")
    sender       = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL,
        null=True, related_name="fraud_events")
    channel_id   = models.UUIDField(db_index=True)
    reason       = models.TextField()
    sender_role  = models.CharField(max_length=32)
    payload_size = models.IntegerField(default=0)  # bytes (no payload stored)
    detected_at  = models.DateTimeField(auto_now_add=True)
    resolved     = models.BooleanField(default=False)
    resolved_by  = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL,
        null=True, blank=True, related_name="resolved_fraud_events")
    resolved_at  = models.DateTimeField(null=True, blank=True)
    notes        = models.TextField(blank=True)

    class Meta:
        db_table = "fraud_events"
        ordering = ["-detected_at"]
        # Prevent deletion via admin or ORM
        default_permissions = ("add", "change", "view")  # no "delete"

    def __str__(self) -> str:
        return f"FraudEvent({self.id}, reason={self.reason[:50]})"

    def delete(self, *args, **kwargs):
        """Override delete to prevent erasure of fraud records."""
        raise RuntimeError(
            "FraudEvent records are immutable and cannot be deleted.")
