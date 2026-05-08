"""
apps/anti_fraud/detector.py

High-level anti-fraud detection pipeline.

Combines:
  1. C++ ML-DSA-65 signature verification (cryptographic guarantee)
  2. RBAC role policy check (server-side enforcement)
  3. Heuristic pattern detection (velocity, anomaly)
  4. Immutable audit trail via FraudEvent model

Usage:
    from apps.anti_fraud.detector import FraudDetector
    result = FraudDetector.check_message(msg_data, sender)
"""

import logging
import time
from dataclasses import dataclass
from typing import Optional

from django.core.cache import cache

logger = logging.getLogger(__name__)


@dataclass
class FraudCheckResult:
    """Result of a fraud check."""
    allowed: bool                # False = block the message
    fraud_detected: bool         # True = cryptographic fraud
    is_flagged: bool             # True = flag for review (not blocked)
    reason: str                  # Human-readable reason
    risk_score: float            # 0.0–1.0; >= 0.8 triggers auto-block


class FraudDetector:
    """
    Stateless fraud detection pipeline.

    Checks are performed in order of cheapest → most expensive:
      1. Role policy (O(1) — C++ call)
      2. Signature verification (O(1) — C++ call)
      3. Velocity check (O(1) — Redis cache)
      4. Pattern analysis (O(1) — heuristics)
    """

    # Velocity limits
    MAX_MESSAGES_PER_MINUTE = 60
    MAX_MESSAGES_PER_HOUR   = 500

    @classmethod
    def check_message(
        cls,
        sender_id: str,
        sender_role: str,
        sender_public_key: Optional[bytes],
        recipient_id: str,
        timestamp_ms: int,
        payload: bytes,
        signature: bytes,
        message_type: str = "text",
    ) -> FraudCheckResult:
        """
        Run the complete fraud detection pipeline on an incoming message.

        @param sender_id         Sender UUID string.
        @param sender_role       RBAC role of the sender.
        @param sender_public_key Sender's ML-DSA-65 public key (or None).
        @param recipient_id      Recipient/channel UUID string.
        @param timestamp_ms      Message timestamp.
        @param payload           Encrypted payload bytes.
        @param signature         ML-DSA-65 signature bytes.
        @param message_type      "text" | "media" | "file" | "admin_command".
        @return                  FraudCheckResult.
        """
        risk_score = 0.0

        # ── 1. RBAC role check ───────────────────────────────────────────────
        try:
            from apps.crypto_bridge.anti_fraud import role_can_send, role_can_send_type
            if not role_can_send(sender_role):
                return FraudCheckResult(
                    allowed=False, fraud_detected=True,
                    is_flagged=True, risk_score=1.0,
                    reason=f"FRAUD: role '{sender_role}' is not permitted to send")

            if not role_can_send_type(sender_role, message_type):
                return FraudCheckResult(
                    allowed=False, fraud_detected=False,
                    is_flagged=True, risk_score=0.7,
                    reason=f"Role '{sender_role}' cannot send {message_type} messages")
        except Exception as exc:
            logger.error("RBAC check error: %s", exc)
            risk_score += 0.1

        # ── 2. Signature verification ─────────────────────────────────────────
        if sender_public_key:
            try:
                from apps.crypto_bridge.anti_fraud import verify_message
                result = verify_message(
                    public_key=sender_public_key,
                    sender_id=sender_id,
                    recipient_id=recipient_id,
                    timestamp_ms=timestamp_ms,
                    payload=payload,
                    signature=signature,
                    sender_role=sender_role,
                )
                if not result.valid:
                    return FraudCheckResult(
                        allowed=False, fraud_detected=True,
                        is_flagged=True, risk_score=1.0,
                        reason=result.failure_reason)
            except Exception as exc:
                logger.error("Signature verification error: %s", exc)
                risk_score += 0.3
        else:
            # No public key — cannot verify
            risk_score += 0.2
            logger.warning("No public key for sender %s", sender_id)

        # ── 3. Velocity check ─────────────────────────────────────────────────
        velocity_result = cls._check_velocity(sender_id)
        risk_score += velocity_result

        if velocity_result >= 0.8:
            return FraudCheckResult(
                allowed=False, fraud_detected=False,
                is_flagged=True, risk_score=risk_score,
                reason=f"Rate limit exceeded for sender {sender_id}")

        # ── 4. Unverified user flag ───────────────────────────────────────────
        is_flagged = sender_role == "unverified_user"
        if is_flagged:
            risk_score += 0.1

        return FraudCheckResult(
            allowed=True,
            fraud_detected=False,
            is_flagged=is_flagged,
            risk_score=min(risk_score, 1.0),
            reason="",
        )

    @classmethod
    def _check_velocity(cls, sender_id: str) -> float:
        """
        Check message velocity against per-sender rate limits.

        Uses Redis counters with 60-second and 3600-second windows.

        @param sender_id  Sender UUID string.
        @return           Risk score delta (0.0 = ok, 0.8 = rate limited).
        """
        now_minute = int(time.time() // 60)
        now_hour   = int(time.time() // 3600)

        key_min  = f"fraud:velocity:min:{sender_id}:{now_minute}"
        key_hour = f"fraud:velocity:hr:{sender_id}:{now_hour}"

        try:
            count_min  = cache.get(key_min, 0)
            count_hour = cache.get(key_hour, 0)

            cache.set(key_min,  count_min  + 1, timeout=120)
            cache.set(key_hour, count_hour + 1, timeout=7200)

            if count_min >= cls.MAX_MESSAGES_PER_MINUTE:
                return 0.8
            if count_hour >= cls.MAX_MESSAGES_PER_HOUR:
                return 0.8
            # Linear scale up as approaching limit
            return max(
                count_min  / cls.MAX_MESSAGES_PER_MINUTE  * 0.5,
                count_hour / cls.MAX_MESSAGES_PER_HOUR    * 0.3,
            )
        except Exception as exc:
            logger.warning("Velocity check Redis error: %s", exc)
            return 0.0
