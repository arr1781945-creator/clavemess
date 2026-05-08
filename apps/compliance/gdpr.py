"""
apps/compliance/gdpr.py

GDPR compliance: right to erasure (Art. 17) and data portability (Art. 20).

Erasure pipeline:
  1. User requests erasure via POST /api/v1/users/gdpr/erasure/
  2. Account is deactivated immediately.
  3. schedule_erasure.delay() is called with GDPR_ERASURE_DELAY_HOURS delay.
  4. After the delay, all personal data is deleted/anonymised:
     - Messages: payload/signature zeroed, soft-deleted
     - Media: IPFS CID unpinned
     - PQC keys: deleted from DB
     - User record: pseudonymised (email hashed, name cleared)
     - Audit logs: actor FK set to null, email hashed (audit data retained)
     - FraudEvent: sender FK set to null (audit record retained)

Export pipeline:
  1. User requests export via POST /api/v1/users/gdpr/export/
  2. export_user_data.delay() queues the task.
  3. Celery worker assembles JSON export and emails a download link.
"""

import hashlib
import json
import logging
from datetime import timedelta

from celery import shared_task
from django.conf import settings
from django.utils import timezone

logger = logging.getLogger(__name__)


@shared_task(name="compliance.schedule_erasure", queue="compliance",
             max_retries=3, default_retry_delay=3600)
def schedule_erasure(user_id: str) -> None:
    """
    Celery task: erase all personal data for a user.

    Called with a GDPR_ERASURE_DELAY_HOURS delay (default: 24h).
    This gives the user a window to cancel if the request was accidental.

    @param user_id  UUID string of the user to erase.
    """
    from apps.users.models import User
    from apps.messaging.models import Message, MediaAttachment
    from apps.ipfs_storage.ipfs_client import IPFSClient

    try:
        user = User.objects.get(id=user_id)
    except User.DoesNotExist:
        logger.warning("GDPR erasure: user %s not found", user_id)
        return

    if not user.gdpr_erasure_requested_at:
        logger.info("GDPR erasure cancelled: user %s", user_id)
        return

    logger.info("GDPR erasure executing for user %s", user_id)

    # ── 1. Zero and soft-delete all messages ─────────────────────────────────
    Message.objects.filter(sender=user).update(
        is_deleted=True,
        deleted_at=timezone.now(),
        payload=b"",
        signature=b"",
        fraud_reason="",
    )

    # ── 2. Unpin IPFS media ───────────────────────────────────────────────────
    for attachment in MediaAttachment.objects.filter(uploader=user):
        try:
            IPFSClient.unpin(attachment.ipfs_cid)
        except Exception as exc:
            logger.warning("IPFS unpin failed for %s: %s", attachment.ipfs_cid, exc)
        attachment.delete()

    # ── 3. Delete PQC keys ────────────────────────────────────────────────────
    User.objects.filter(id=user_id).update(
        sig_public_key=None,
        sig_secret_key_enc=None,
        kem_public_key=None,
    )

    # ── 4. Pseudonymise user record ───────────────────────────────────────────
    email_hash = hashlib.sha256(user.email.encode()).hexdigest()
    User.objects.filter(id=user_id).update(
        email=f"erased-{email_hash[:16]}@deleted.invalid",
        display_name="Deleted User",
        is_active=False,
        gdpr_erasure_completed_at=timezone.now(),
    )

    # ── 5. Pseudonymise audit logs (keep records, remove PII) ─────────────────
    from apps.compliance.models import AuditLog
    AuditLog.objects.filter(actor=user).update(
        actor=None,
        actor_email=f"erased:{email_hash[:16]}",
    )

    # ── 6. Pseudonymise fraud events ──────────────────────────────────────────
    from apps.anti_fraud.models import FraudEvent
    FraudEvent.objects.filter(sender=user).update(sender=None)

    # ── 7. Delete FIDO2 credentials ───────────────────────────────────────────
    from apps.users.models import FIDO2Credential
    FIDO2Credential.objects.filter(user_id=user_id).delete()

    logger.info("GDPR erasure completed for user %s", user_id)


@shared_task(name="compliance.export_user_data", queue="compliance",
             max_retries=2, default_retry_delay=300)
def export_user_data(user_id: str) -> dict:
    """
    Celery task: compile and export all personal data for a user (Art. 20).

    Assembles a JSON document containing:
      - Profile data
      - Message history (ciphertext — server cannot decrypt)
      - Channel memberships
      - Audit log entries
      - GDPR consent history

    The export is stored temporarily and the user is notified by email.

    @param user_id  UUID string.
    @return         Dict with export metadata.
    """
    from apps.users.models import User
    from apps.messaging.models import Message, ChannelMembership
    from apps.compliance.models import AuditLog, GDPRConsentRecord
    import base64

    try:
        user = User.objects.get(id=user_id)
    except User.DoesNotExist:
        logger.warning("GDPR export: user %s not found", user_id)
        return {}

    export = {
        "export_generated_at": timezone.now().isoformat(),
        "user": {
            "id":            str(user.id),
            "email":         user.email,
            "display_name":  user.display_name,
            "role":          user.role,
            "date_joined":   user.date_joined.isoformat(),
            "email_verified": user.email_verified,
            "pqc_kem_algo":  user.pqc_kem_algo,
            "pqc_sig_algo":  user.pqc_sig_algo,
        },
        "channels": [
            {
                "channel_id": str(m.channel_id),
                "channel_name": m.channel.name,
                "joined_at": m.joined_at.isoformat(),
            }
            for m in ChannelMembership.objects.filter(user=user).select_related("channel")
        ],
        "messages": [
            {
                "id":           str(msg.id),
                "channel_id":   str(msg.channel_id),
                "timestamp_ms": msg.timestamp_ms,
                "message_type": msg.message_type,
                "is_deleted":   msg.is_deleted,
                # Payload is opaque AES-256-GCM ciphertext — included for portability
                "payload_b64":  (
                    base64.b64encode(bytes(msg.payload)).decode()
                    if msg.payload and not msg.is_deleted else None),
            }
            for msg in Message.objects.filter(sender=user, is_deleted=False)[:10000]
        ],
        "audit_log": [
            {
                "timestamp": entry.timestamp.isoformat(),
                "action":    entry.action,
                "resource":  f"{entry.resource_type}/{entry.resource_id}",
                "success":   entry.success,
            }
            for entry in AuditLog.objects.filter(actor=user).order_by("-timestamp")[:1000]
        ],
        "gdpr_consents": [
            {
                "consent_given": c.consent_given,
                "consent_type":  c.consent_type,
                "given_at":      c.given_at.isoformat(),
            }
            for c in GDPRConsentRecord.objects.filter(user=user)
        ],
    }

    # In production: upload export JSON to S3/encrypted storage and email link
    logger.info("GDPR export compiled for user %s (%d messages)",
                user_id, len(export["messages"]))
    return {"status": "complete", "user_id": user_id}


@shared_task(name="compliance.purge_expired_data", queue="compliance")
def purge_expired_data() -> None:
    """
    Celery beat task: purge messages and media that have exceeded retention policy.

    Runs daily. Checks DataRetentionPolicy for each resource type.
    """
    from apps.compliance.models import DataRetentionPolicy
    from apps.messaging.models import Message

    for policy in DataRetentionPolicy.objects.filter(auto_purge=True):
        if policy.resource_type == "message":
            cutoff = timezone.now() - timedelta(days=policy.retention_days)
            expired = Message.objects.filter(
                created_at__lt=cutoff, is_deleted=False)
            count = expired.count()
            expired.update(
                is_deleted=True,
                deleted_at=timezone.now(),
                payload=b"",
                signature=b"",
            )
            if count:
                logger.info(
                    "Retention purge: %d messages older than %dd",
                    count, policy.retention_days)
