"""
apps/crypto_bridge/anti_fraud.py

Python bridge for ML-DSA-65 per-message anti-fraud signing and verification.

Every message sent through Clavemess is signed with the sender's ML-DSA-65
signing key at the C++ level. The server verifies signatures before routing.

NOTE on anti-screenshot:
  OS-level screenshots cannot be fully prevented by the server.
  Each media item is forensically watermarked with the recipient's user UUID
  (see apps/messaging/anti_screenshot.py). If a screenshot is shared, the
  watermark can be used to identify the source of the leak.
"""

import logging
import time
from dataclasses import dataclass
from typing import Optional

from .pqc import get_crypto, CryptoError

logger = logging.getLogger(__name__)


@dataclass
class SignedMessageBundle:
    """
    Represents a fully signed message ready for transmission.

    Fields mirror the C++ SignedMessage struct.
    """
    sender_id: str
    recipient_id: str
    timestamp_ms: int
    payload: bytes          # AES-256-GCM encrypted content
    signature: bytes        # ML-DSA-65 signature
    sender_role: str


@dataclass
class VerificationResult:
    """Result of signature verification."""
    valid: bool
    failure_reason: str


def sign_message(secret_key: bytes,
                  sender_id: str,
                  recipient_id: str,
                  payload: bytes,
                  timestamp_ms: Optional[int] = None) -> bytes:
    """
    Sign a message payload with ML-DSA-65.

    The canonical signing input is built by the C++ engine:
      sender_id || recipient_id || timestamp_ms || payload
    (length-prefixed to prevent ambiguity).

    @param secret_key    Sender's ML-DSA-65 secret key bytes.
    @param sender_id     Sender UUID string.
    @param recipient_id  Recipient UUID string.
    @param payload       AES-256-GCM encrypted message bytes.
    @param timestamp_ms  Unix epoch milliseconds (default: now).
    @return              ML-DSA-65 signature bytes.
    @raises              CryptoError on failure.
    """
    ts = timestamp_ms if timestamp_ms is not None else int(time.time() * 1000)
    try:
        return get_crypto().sign_message(
            secret_key, sender_id, recipient_id, ts, payload)
    except Exception as exc:
        raise CryptoError(f"sign_message failed: {exc}") from exc


def verify_message(public_key: bytes,
                    sender_id: str,
                    recipient_id: str,
                    timestamp_ms: int,
                    payload: bytes,
                    signature: bytes,
                    sender_role: str = "verified_user") -> VerificationResult:
    """
    Verify a signed message.

    Returns VerificationResult { valid=False } when:
      - Signature is mathematically invalid (message tampered / forged)
      - Sender's RBAC role prohibits sending (blocked / unknown)

    Both cases are logged as FRAUD events.

    @param public_key    Sender's ML-DSA-65 public key bytes.
    @param sender_id     Sender UUID.
    @param recipient_id  Recipient UUID.
    @param timestamp_ms  Timestamp from the message envelope.
    @param payload       Encrypted payload bytes.
    @param signature     ML-DSA-65 signature from the envelope.
    @param sender_role   RBAC role string.
    @return              VerificationResult { valid, failure_reason }.
    """
    try:
        r = get_crypto().verify_message(
            public_key, sender_id, recipient_id,
            timestamp_ms, payload, signature, sender_role)
        result = VerificationResult(
            valid=r["valid"],
            failure_reason=r["failure_reason"],
        )
        if not result.valid:
            logger.warning(
                "FRAUD DETECTED: sender=%s recipient=%s role=%s reason=%s",
                sender_id, recipient_id, sender_role, result.failure_reason)
        return result
    except Exception as exc:
        raise CryptoError(f"verify_message failed: {exc}") from exc


def role_can_send(role: str) -> bool:
    """
    Check whether a role is permitted to send messages at all.

    @param role  RBAC role string (admin, verified_user, unverified_user, blocked).
    @return      True if the role can send; False for blocked/unknown.
    """
    try:
        return bool(get_crypto().role_can_send(role))
    except Exception as exc:
        raise CryptoError(f"role_can_send failed: {exc}") from exc


def role_can_send_type(role: str, message_type: str) -> bool:
    """
    Check whether a role is permitted to send a specific message type.

    @param role          RBAC role.
    @param message_type  "text" | "media" | "file" | "admin_command".
    @return              True if permitted.
    """
    try:
        return bool(get_crypto().role_can_send_type(role, message_type))
    except Exception as exc:
        raise CryptoError(f"role_can_send_type failed: {exc}") from exc


def role_is_flagged(role: str) -> bool:
    """
    Return True if messages from this role should be flagged for review.

    Currently: unverified_user → True; all others → False.
    """
    try:
        return bool(get_crypto().role_is_flagged(role))
    except Exception as exc:
        raise CryptoError(f"role_is_flagged failed: {exc}") from exc
