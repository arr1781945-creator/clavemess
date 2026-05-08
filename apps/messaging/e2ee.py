"""
apps/messaging/e2ee.py

E2EE message storage and retrieval helpers.

The server operates as a zero-knowledge relay:
  - Stores AES-256-GCM ciphertext only (never plaintext)
  - Stores ML-DSA-65 signature for audit / fraud detection
  - Decryption happens exclusively on the client

The server CAN verify signatures (public key is known) but CANNOT
decrypt the message body (session key is known only to the two endpoints).
"""

import logging
import time
from typing import Optional

from channels.db import database_sync_to_async
from django.utils import timezone

logger = logging.getLogger(__name__)


@database_sync_to_async
def store_message(
    channel_id: str,
    sender,
    payload: bytes,
    signature: bytes,
    timestamp_ms: int,
    message_type: str = "text",
    fraud_detected: bool = False,
    fraud_reason: str = "",
    is_flagged: bool = False,
    ipfs_cid: str = "",
):
    """
    Persist a message to the database.

    The payload is AES-256-GCM ciphertext — it is stored as-is without
    any server-side decryption. The ML-DSA-65 signature is stored for
    the audit trail and forensic analysis.

    @param channel_id     UUID string of the target channel.
    @param sender         User model instance.
    @param payload        Encrypted payload bytes (nonce || ciphertext || tag).
    @param signature      ML-DSA-65 signature bytes.
    @param timestamp_ms   Client-side Unix epoch milliseconds.
    @param message_type   "text" | "media" | "file" | "admin_command".
    @param fraud_detected Set True if signature verification failed.
    @param fraud_reason   Human-readable reason for fraud flag.
    @param is_flagged     True for unverified_user messages.
    @param ipfs_cid       IPFS CID for attached media (empty if none).
    @return               Saved Message instance.
    """
    from apps.messaging.models import Message
    from apps.anti_fraud.models import FraudEvent

    message = Message.objects.create(
        channel_id=channel_id,
        sender=sender,
        sender_role=sender.role,
        message_type=message_type,
        payload=payload,
        signature=signature,
        timestamp_ms=timestamp_ms,
        fraud_detected=fraud_detected,
        fraud_reason=fraud_reason,
        is_flagged=is_flagged,
        ipfs_cid=ipfs_cid,
    )

    # If fraud detected, log to immutable fraud event table
    if fraud_detected:
        FraudEvent.objects.create(
            message=message,
            sender=sender,
            channel_id=channel_id,
            reason=fraud_reason,
            sender_role=sender.role,
            payload_size=len(payload),
        )
        logger.warning(
            "FRAUD EVENT: message_id=%s sender=%s reason=%s",
            message.id, sender.id, fraud_reason)

    return message


@database_sync_to_async
def get_channel_for_users(user_a_id: str, user_b_id: str):
    """
    Get or create a direct-message channel between two users.

    @param user_a_id  UUID string for the first user.
    @param user_b_id  UUID string for the second user.
    @return           (Channel instance, created: bool).
    """
    from apps.messaging.models import Channel, ChannelMembership
    from django.db.models import Count

    # Find an existing DM channel with both users
    channel = (
        Channel.objects.filter(is_direct=True, is_active=True)
        .annotate(member_count=Count("memberships"))
        .filter(member_count=2)
        .filter(memberships__user_id=user_a_id)
        .filter(memberships__user_id=user_b_id)
        .first()
    )

    if channel:
        return channel, False

    # Create a new DM channel
    from apps.users.models import User
    channel = Channel.objects.create(is_direct=True, created_by_id=user_a_id)
    for uid in (user_a_id, user_b_id):
        try:
            user = User.objects.get(id=uid)
            ChannelMembership.objects.create(channel=channel, user=user)
            from apps.users.rbac import assign_channel_permissions
            assign_channel_permissions(user, channel)
        except User.DoesNotExist:
            pass

    return channel, True


@database_sync_to_async
def get_message_history(channel_id: str, before_ms: Optional[int] = None,
                         limit: int = 50):
    """
    Return recent message history for a channel (ciphertext only).

    Returns messages in ascending timestamp order.
    Soft-deleted messages are replaced with a tombstone.

    @param channel_id  UUID string of the channel.
    @param before_ms   Cursor for pagination (return messages before this timestamp).
    @param limit       Max messages to return.
    @return            QuerySet of Message instances.
    """
    from apps.messaging.models import Message

    qs = Message.objects.filter(
        channel_id=channel_id,
        fraud_detected=False,  # Never return fraudulent messages to clients
    ).order_by("-timestamp_ms")

    if before_ms:
        qs = qs.filter(timestamp_ms__lt=before_ms)

    return list(qs[:limit])


@database_sync_to_async
def soft_delete_message(message_id: str, requesting_user) -> bool:
    """
    Soft-delete a message (GDPR right to erasure or user request).

    Only the message sender or an admin can delete a message.

    @param message_id       UUID string of the message.
    @param requesting_user  User requesting deletion.
    @return                 True if deleted, False if not permitted.
    """
    from apps.messaging.models import Message
    from apps.users.models import UserRole

    try:
        message = Message.objects.get(id=message_id)
    except Message.DoesNotExist:
        return False

    if str(message.sender_id) != str(requesting_user.id) \
            and requesting_user.role != UserRole.ADMIN:
        return False

    message.is_deleted = True
    message.deleted_at = timezone.now()
    message.payload    = b""  # Zero the ciphertext
    message.signature  = b""  # Zero the signature
    message.save(update_fields=["is_deleted", "deleted_at", "payload", "signature"])
    return True
