"""
apps/messaging/consumers.py

Django Channels WebSocket consumer for E2EE messaging.

Connection lifecycle:
  1. connect()   — JWT auth verified in ws_auth middleware; hybrid KEM handshake
  2. receive()   — Verify ML-DSA-65 signature; route message
  3. disconnect() — Clean up session; revoke ephemeral keys

Message wire format (JSON over WSS):
  {
    "type": "message" | "handshake_complete" | "read_receipt" | "typing",
    "channel_id": "<uuid>",
    "payload_b64": "<base64 AES-256-GCM ciphertext>",
    "signature_b64": "<base64 ML-DSA-65 signature>",
    "timestamp_ms": 1700000000000,
    "message_type": "text" | "media" | "file",
    "sender_role": "verified_user"
  }

Handshake (sent immediately on connect):
  Server → Client: { "type": "kem_handshake", "pub_b64": "<hybrid pubkey>" }
  Client → Server: { "type": "kem_response",  "ct_b64":  "<hybrid ciphertext>" }
  Server derives session AES key; all subsequent messages are AES-256-GCM encrypted.
"""

import json
import base64
import logging
import time
from typing import Any

from channels.generic.websocket import AsyncWebsocketConsumer
from channels.db import database_sync_to_async

from apps.crypto_bridge.hybrid_kem import (
    hybrid_keygen, hybrid_decapsulate,
    hybrid_pub_to_b64, hybrid_b64_to_ct,
)
from apps.crypto_bridge.symmetric import hkdf_sha512
from apps.crypto_bridge.anti_fraud import verify_message, role_can_send_type
from apps.messaging.e2ee import store_message, get_channel_for_users

logger = logging.getLogger(__name__)


class ChatConsumer(AsyncWebsocketConsumer):
    """
    Async WebSocket consumer for E2EE chat.

    State per connection:
      self.user            — authenticated User (from JWT middleware)
      self.channel_id      — UUID of the channel being accessed
      self.session_key     — 32-byte AES session key (derived from hybrid KEM)
      self.hybrid_sec      — server-side KEM secret key bytes (cleared after handshake)
      self.handshake_done  — True after client sends kem_response
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.user           = None
        self.channel_id     = None
        self.groups_joined  = []
        self.session_key    = None
        self.hybrid_sec     = None
        self.handshake_done = False

    # ── Connect ──────────────────────────────────────────────────────────────

    async def connect(self):
        """
        Accept the WebSocket connection, verify channel access,
        and initiate the hybrid KEM handshake.
        """
        self.user = self.scope.get("user")
        if not self.user or not self.user.is_authenticated:
            logger.warning("WS connect rejected: unauthenticated")
            await self.close(code=4001)
            return

        self.channel_id = self.scope["url_route"]["kwargs"].get("channel_id")

        # Verify the user is a member of this channel
        has_access = await self._check_channel_access()
        if not has_access:
            logger.warning(
                "WS connect rejected: user %s not in channel %s",
                self.user.id, self.channel_id)
            await self.close(code=4004)
            return

        # Join the Django Channels group for this channel
        group_name = f"channel_{self.channel_id}"
        await self.channel_layer.group_add(group_name, self.channel_name)
        self.groups_joined.append(group_name)

        # Also join the user's personal notification group
        user_group = f"user_{self.user.id}"
        await self.channel_layer.group_add(user_group, self.channel_name)
        self.groups_joined.append(user_group)

        await self.accept()
        logger.info(
            "WS connected: user=%s channel=%s", self.user.id, self.channel_id)

        # Initiate hybrid KEM handshake
        await self._send_kem_handshake()

    # ── Disconnect ───────────────────────────────────────────────────────────

    async def disconnect(self, close_code: int):
        """
        Clean up channel group memberships and zero the session key.
        """
        for group in self.groups_joined:
            await self.channel_layer.group_discard(group, self.channel_name)

        # Zero sensitive key material
        if self.session_key:
            import ctypes
            key_array = (ctypes.c_char * len(self.session_key)).from_buffer_copy(
                self.session_key)
            ctypes.memset(key_array, 0, len(self.session_key))
            self.session_key = None

        self.hybrid_sec = None
        logger.info(
            "WS disconnected: user=%s channel=%s code=%s",
            getattr(self.user, "id", "?"), self.channel_id, close_code)

    # ── Receive ──────────────────────────────────────────────────────────────

    async def receive(self, text_data: str = None, bytes_data: bytes = None):
        """
        Handle incoming WebSocket messages.

        Routes:
          kem_response → complete handshake, derive session key
          message      → verify signature, store, broadcast
          read_receipt → update read status
          typing       → broadcast typing indicator
        """
        try:
            data = json.loads(text_data or bytes_data.decode())
        except (json.JSONDecodeError, UnicodeDecodeError):
            await self._send_error("Invalid JSON")
            return

        msg_type = data.get("type")

        if msg_type == "kem_response":
            await self._handle_kem_response(data)
        elif not self.handshake_done:
            await self._send_error("Handshake not complete")
        elif msg_type == "message":
            await self._handle_chat_message(data)
        elif msg_type == "read_receipt":
            await self._handle_read_receipt(data)
        elif msg_type == "typing":
            await self._handle_typing(data)
        else:
            await self._send_error(f"Unknown message type: {msg_type}")

    # ── KEM Handshake ─────────────────────────────────────────────────────────

    async def _send_kem_handshake(self):
        """
        Step 1: Generate hybrid KEM keypair and send public key to client.
        """
        try:
            kp = hybrid_keygen()
            self.hybrid_sec = kp.sec
            pub_b64 = hybrid_pub_to_b64(kp.pub)
            await self.send(json.dumps({
                "type": "kem_handshake",
                "pub_b64": pub_b64,
                "algorithm": "X25519+ML-KEM-1024",
                "session_id": self.channel_name,
            }))
            logger.debug("KEM handshake initiated for %s", self.user.id)
        except Exception as exc:
            logger.error("KEM keygen failed: %s", exc)
            await self.close(code=1011)

    async def _handle_kem_response(self, data: dict):
        """
        Step 2: Client sends ciphertext bundle; server decapsulates to derive session key.
        The session key is then used for AES-256-GCM encryption of all messages.
        """
        ct_b64 = data.get("ct_b64")
        if not ct_b64 or not self.hybrid_sec:
            await self._send_error("Invalid KEM response")
            return

        try:
            ct_bytes = hybrid_b64_to_ct(ct_b64)
            raw_ss = hybrid_decapsulate(self.hybrid_sec, ct_bytes)

            # Derive 32-byte AES session key from shared secret
            self.session_key = hkdf_sha512(
                raw_ss,
                info=f"clavemess-session-{self.channel_name}",
                length=32,
            )
            # Clear the ephemeral KEM secret — no longer needed
            self.hybrid_sec = None
            self.handshake_done = True

            await self.send(json.dumps({
                "type": "handshake_complete",
                "session_id": self.channel_name,
            }))
            logger.info(
                "KEM handshake complete: user=%s channel=%s",
                self.user.id, self.channel_id)
        except Exception as exc:
            logger.error("KEM decapsulate failed for %s: %s", self.user.id, exc)
            await self.close(code=1011)

    # ── Message Handling ──────────────────────────────────────────────────────

    async def _handle_chat_message(self, data: dict):
        """
        Receive, verify, store and broadcast a chat message.

        Verification steps:
          1. RBAC: can the sender's role send this message type?
          2. ML-DSA-65 signature verification (anti-fraud)
          3. Store to DB (opaque ciphertext only)
          4. Broadcast to channel group
        """
        payload_b64   = data.get("payload_b64", "")
        signature_b64 = data.get("signature_b64", "")
        message_type  = data.get("message_type", "text")
        timestamp_ms  = data.get("timestamp_ms", int(time.time() * 1000))

        if not payload_b64 or not signature_b64:
            await self._send_error("payload_b64 and signature_b64 are required")
            return

        # 1. RBAC pre-check
        try:
            if not role_can_send_type(self.user.role, message_type):
                await self._send_error(
                    f"Your role ({self.user.role}) cannot send {message_type} messages")
                return
        except Exception as exc:
            logger.error("RBAC check failed: %s", exc)

        # 2. Signature verification
        payload   = base64.b64decode(payload_b64)
        signature = base64.b64decode(signature_b64)

        sender_pub_key = await self._get_sender_public_key()
        if sender_pub_key:
            verification = verify_message(
                public_key=sender_pub_key,
                sender_id=str(self.user.id),
                recipient_id=str(self.channel_id),
                timestamp_ms=timestamp_ms,
                payload=payload,
                signature=signature,
                sender_role=self.user.role,
            )
            fraud_detected = not verification.valid
            fraud_reason   = verification.failure_reason
        else:
            # No public key stored — cannot verify (treat as unverified)
            fraud_detected = False
            fraud_reason   = "public key not available"
            logger.warning("No sig public key for user %s", self.user.id)

        # 3. Store to DB (even fraud messages are stored for audit trail)
        message = await store_message(
            channel_id=self.channel_id,
            sender=self.user,
            payload=payload,
            signature=signature,
            timestamp_ms=timestamp_ms,
            message_type=message_type,
            fraud_detected=fraud_detected,
            fraud_reason=fraud_reason,
            is_flagged=self.user.role == "unverified_user",
        )

        # 4. Broadcast to channel group (even if fraud — clients decide display)
        await self.channel_layer.group_send(
            f"channel_{self.channel_id}",
            {
                "type":          "chat.message",
                "message_id":    str(message.id),
                "sender_id":     str(self.user.id),
                "channel_id":    str(self.channel_id),
                "payload_b64":   payload_b64,
                "signature_b64": signature_b64,
                "timestamp_ms":  timestamp_ms,
                "message_type":  message_type,
                "sender_role":   self.user.role,
                "fraud_detected": fraud_detected,
                "is_flagged":    self.user.role == "unverified_user",
            },
        )

        # Send ACK to sender
        await self.send(json.dumps({
            "type":       "message_ack",
            "message_id": str(message.id),
            "timestamp_ms": timestamp_ms,
        }))

    async def _handle_read_receipt(self, data: dict):
        """Mark a message as read and broadcast the receipt."""
        message_id = data.get("message_id")
        if not message_id:
            return

        await self._mark_message_read(message_id)
        await self.channel_layer.group_send(
            f"channel_{self.channel_id}",
            {
                "type":       "read.receipt",
                "message_id": message_id,
                "user_id":    str(self.user.id),
                "read_at":    int(time.time() * 1000),
            },
        )

    async def _handle_typing(self, data: dict):
        """Broadcast typing indicator to the channel group."""
        await self.channel_layer.group_send(
            f"channel_{self.channel_id}",
            {
                "type":    "typing.indicator",
                "user_id": str(self.user.id),
                "is_typing": bool(data.get("is_typing", True)),
            },
        )

    # ── Channel layer event handlers ──────────────────────────────────────────

    async def chat_message(self, event: dict):
        """Forward a broadcast chat message to the WebSocket."""
        await self.send(json.dumps({
            "type":          "message",
            "message_id":    event["message_id"],
            "sender_id":     event["sender_id"],
            "channel_id":    event["channel_id"],
            "payload_b64":   event["payload_b64"],
            "signature_b64": event["signature_b64"],
            "timestamp_ms":  event["timestamp_ms"],
            "message_type":  event["message_type"],
            "sender_role":   event["sender_role"],
            "fraud_detected": event.get("fraud_detected", False),
            "is_flagged":    event.get("is_flagged", False),
        }))

    async def read_receipt(self, event: dict):
        """Forward read receipt to the WebSocket."""
        await self.send(json.dumps({
            "type":       "read_receipt",
            "message_id": event["message_id"],
            "user_id":    event["user_id"],
            "read_at":    event["read_at"],
        }))

    async def typing_indicator(self, event: dict):
        """Forward typing indicator to the WebSocket."""
        await self.send(json.dumps({
            "type":      "typing",
            "user_id":   event["user_id"],
            "is_typing": event["is_typing"],
        }))

    # ── DB helpers ────────────────────────────────────────────────────────────

    @database_sync_to_async
    def _check_channel_access(self) -> bool:
        """Return True if self.user is a member of self.channel_id."""
        from apps.messaging.models import ChannelMembership
        return ChannelMembership.objects.filter(
            channel_id=self.channel_id, user=self.user).exists()

    @database_sync_to_async
    def _get_sender_public_key(self) -> bytes | None:
        """Return the sender's ML-DSA-65 public key bytes, or None."""
        from apps.users.models import User
        try:
            user = User.objects.get(id=self.user.id)
            return bytes(user.sig_public_key) if user.sig_public_key else None
        except User.DoesNotExist:
            return None

    @database_sync_to_async
    def _mark_message_read(self, message_id: str) -> None:
        """Record that self.user has read message_id."""
        from apps.messaging.models import MessageReadReceipt, Message
        try:
            msg = Message.objects.get(id=message_id, channel_id=self.channel_id)
            MessageReadReceipt.objects.get_or_create(message=msg, user=self.user)
        except Message.DoesNotExist:
            pass

    # ── Utility ───────────────────────────────────────────────────────────────

    async def _send_error(self, detail: str):
        """Send an error frame to the client."""
        await self.send(json.dumps({"type": "error", "detail": detail}))
