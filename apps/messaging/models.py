"""
apps/messaging/models.py

Data models for E2EE messaging.

Design principles:
  - UUID primary keys everywhere
  - Payload stored as opaque bytes (AES-256-GCM ciphertext — server never sees plaintext)
  - ML-DSA-65 signature stored alongside each message
  - IPFS CID stored for media attachments (encrypted before upload)
  - Soft-delete (is_deleted flag) to support GDPR erasure without breaking
    thread integrity; erased messages show "This message was deleted."
  - Message retention enforced by Celery task (compliance/tasks.py)
"""

import uuid
from django.db import models
from django.conf import settings


class Channel(models.Model):
    """
    A messaging channel (direct message or group).

    Direct messages: is_direct=True, exactly two members.
    Groups: is_direct=False, N members, admin-managed.
    """

    id          = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name        = models.CharField(max_length=256, blank=True)
    is_direct   = models.BooleanField(default=False, db_index=True)
    created_by  = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL,
        null=True, related_name="created_channels")
    created_at  = models.DateTimeField(auto_now_add=True)
    updated_at  = models.DateTimeField(auto_now=True)
    is_active   = models.BooleanField(default=True)

    class Meta:
        db_table = "channels"
        permissions = [
            ("send_message_in_channel", "Can send messages in channel"),
            ("view_channel", "Can view channel"),
            ("manage_channel", "Can manage channel membership"),
        ]

    def __str__(self) -> str:
        return f"Channel({self.id}, direct={self.is_direct})"


class ChannelMembership(models.Model):
    """Tracks membership of users in channels."""

    id         = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    channel    = models.ForeignKey(Channel, on_delete=models.CASCADE,
                                    related_name="memberships")
    user       = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE,
                                    related_name="channel_memberships")
    joined_at  = models.DateTimeField(auto_now_add=True)
    is_admin   = models.BooleanField(default=False)
    is_muted   = models.BooleanField(default=False)
    last_read  = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table        = "channel_memberships"
        unique_together = [("channel", "user")]
        indexes = [models.Index(fields=["channel", "user"])]

    def __str__(self) -> str:
        return f"{self.user_id} in {self.channel_id}"


class Message(models.Model):
    """
    An end-to-end encrypted message.

    payload     — AES-256-GCM ciphertext (server never decrypts this)
    signature   — ML-DSA-65 signature over (sender_id || recipient_id || ts || payload)
    message_type — text | media | file | admin_command
    is_flagged  — set by anti-fraud if sender is unverified_user
    fraud_detected — set when signature verification fails; message is blocked
    is_deleted  — soft-delete for GDPR right to erasure

    The server stores ciphertext only. Decryption happens client-side using
    the AES session key derived from the hybrid KEM handshake.
    """

    class MessageType(models.TextChoices):
        TEXT          = "text",          "Text"
        MEDIA         = "media",         "Media"
        FILE          = "file",          "File"
        ADMIN_COMMAND = "admin_command", "Admin Command"

    id             = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    channel        = models.ForeignKey(Channel, on_delete=models.CASCADE,
                                        related_name="messages")
    sender         = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL,
        null=True, related_name="sent_messages")
    sender_role    = models.CharField(max_length=32)  # snapshot at send time
    message_type   = models.CharField(
        max_length=32, choices=MessageType.choices, default=MessageType.TEXT)

    # E2EE payload — AES-256-GCM encrypted; opaque to server
    payload        = models.BinaryField()          # nonce || ciphertext || tag
    signature      = models.BinaryField()          # ML-DSA-65 signature bytes
    timestamp_ms   = models.BigIntegerField(db_index=True)

    # Anti-fraud flags
    is_flagged     = models.BooleanField(default=False, db_index=True)
    fraud_detected = models.BooleanField(default=False, db_index=True)
    fraud_reason   = models.TextField(blank=True)

    # IPFS attachment
    ipfs_cid       = models.CharField(max_length=256, blank=True)  # encrypted file CID

    # Soft-delete (GDPR)
    is_deleted     = models.BooleanField(default=False, db_index=True)
    deleted_at     = models.DateTimeField(null=True, blank=True)

    # Delivery tracking
    created_at     = models.DateTimeField(auto_now_add=True)
    delivered_at   = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = "messages"
        indexes = [
            models.Index(fields=["channel", "timestamp_ms"]),
            models.Index(fields=["sender", "timestamp_ms"]),
            models.Index(fields=["fraud_detected"]),
        ]
        ordering = ["timestamp_ms"]

    def __str__(self) -> str:
        return f"Message({self.id}, sender={self.sender_id}, type={self.message_type})"

    @property
    def display_payload(self) -> bytes | None:
        """Return None if soft-deleted (GDPR erasure)."""
        return None if self.is_deleted else bytes(self.payload)


class MessageReadReceipt(models.Model):
    """Tracks which messages have been read by which users."""

    id         = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    message    = models.ForeignKey(Message, on_delete=models.CASCADE,
                                    related_name="read_receipts")
    user       = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE,
                                    related_name="read_receipts")
    read_at    = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table        = "message_read_receipts"
        unique_together = [("message", "user")]


class MediaAttachment(models.Model):
    """
    Metadata for an encrypted media attachment stored on IPFS.

    The file content is AES-256-GCM encrypted before upload.
    The decryption key is included (encrypted) in the message payload.
    A forensic watermark is embedded in the media before encryption
    to trace any leaks back to the recipient (anti-screenshot).

    NOTE: OS-level screenshots cannot be prevented by the server.
    The watermark allows forensic identification of the leaking party.
    """

    id            = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    message       = models.ForeignKey(Message, on_delete=models.CASCADE,
                                       related_name="attachments", null=True, blank=True)
    uploader      = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL,
                                       null=True, related_name="uploaded_attachments")
    ipfs_cid      = models.CharField(max_length=256, unique=True)
    filename      = models.CharField(max_length=512, blank=True)
    mime_type     = models.CharField(max_length=128, blank=True)
    file_size     = models.BigIntegerField(default=0)     # bytes (encrypted size)
    watermark_id  = models.UUIDField(default=uuid.uuid4)  # unique per recipient+send
    created_at    = models.DateTimeField(auto_now_add=True)
    expires_at    = models.DateTimeField(null=True, blank=True)  # for ephemeral media

    class Meta:
        db_table = "media_attachments"
        indexes  = [models.Index(fields=["ipfs_cid"])]

    def __str__(self) -> str:
        return f"MediaAttachment({self.ipfs_cid[:12]}…, {self.mime_type})"
