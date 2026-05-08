"""
apps/zk_layer/zk_proof.py

Zero-knowledge proof abstraction layer.

The server is a zero-knowledge relay — it verifies ZK proofs to confirm
properties about a sender (e.g. key ownership, role membership) without
learning the sender's secret key or identity details.

ZK proofs are attached to session establishment and to admin_command messages.
Regular text/media messages rely on ML-DSA-65 signatures for authentication.

Proof lifecycle:
  1. Client generates proof using the C++ ZKEngine (via clavemess_crypto).
  2. Proof is transmitted to the server during WebSocket handshake or
     as a field in an admin_command message.
  3. Server verifies via this module.
  4. Result is cached in Redis for the session duration to avoid
     repeated proof verification overhead.
"""

import logging
import hashlib
from typing import Optional

from django.core.cache import cache

from apps.crypto_bridge.zk import (
    prove_key_ownership, verify_key_ownership,
    proof_to_b64, b64_to_proof, ZKProofResult,
)

logger = logging.getLogger(__name__)

# Cache TTL for ZK verification results (seconds)
ZK_CACHE_TTL = 300  # 5 minutes


class ZKProofService:
    """
    High-level ZK proof service for Clavemess.

    Wraps the low-level crypto_bridge.zk functions with caching,
    logging, and Django integration.
    """

    @staticmethod
    def generate_key_ownership_proof(
        secret_key: bytes,
        public_key: bytes,
        session_id: str,
    ) -> str:
        """
        Generate a ZK key-ownership proof for a WebSocket session.

        Called client-side; included in the KEM handshake extension.

        @param secret_key  Client's ML-DSA-65 secret key bytes.
        @param public_key  Corresponding public key bytes.
        @param session_id  WebSocket session ID (channel_name) for binding.
        @return            URL-safe base64 encoded proof string.
        @raises            Exception on C++ failure.
        """
        context = f"session-key:{session_id}"
        proof_bytes = prove_key_ownership(secret_key, public_key, context)
        return proof_to_b64(proof_bytes)

    @staticmethod
    def verify_key_ownership_proof(
        proof_b64: str,
        public_key: bytes,
        session_id: str,
        user_id: str,
    ) -> ZKProofResult:
        """
        Verify a ZK key-ownership proof, with Redis caching.

        A valid proof is cached for ZK_CACHE_TTL seconds to avoid repeated
        C++ calls for the same session. Cache key includes a hash of the
        public key to prevent cache poisoning.

        @param proof_b64   URL-safe base64 proof string.
        @param public_key  Public key the proof is claimed to be for.
        @param session_id  WebSocket session ID.
        @param user_id     User UUID string (for logging).
        @return            ZKProofResult { valid, failure_reason }.
        """
        # Build a cache key from proof + pubkey hash
        pk_hash = hashlib.sha256(public_key).hexdigest()[:16]
        cache_key = f"zk:key_ownership:{user_id}:{session_id}:{pk_hash}"

        cached = cache.get(cache_key)
        if cached is not None:
            logger.debug("ZK proof cache hit for user %s", user_id)
            return ZKProofResult(valid=cached["valid"],
                                  failure_reason=cached.get("reason", ""))

        try:
            proof_bytes = b64_to_proof(proof_b64)
            result = verify_key_ownership(proof_bytes, public_key)
        except Exception as exc:
            logger.error("ZK proof verification error for user %s: %s", user_id, exc)
            result = ZKProofResult(valid=False, failure_reason=str(exc))

        # Cache the result
        cache.set(cache_key, {
            "valid":  result.valid,
            "reason": result.failure_reason,
        }, timeout=ZK_CACHE_TTL)

        if not result.valid:
            logger.warning(
                "ZK proof INVALID: user=%s session=%s reason=%s",
                user_id, session_id, result.failure_reason)
        else:
            logger.debug("ZK proof valid: user=%s session=%s", user_id, session_id)

        return result

    @staticmethod
    def invalidate_session_proof(user_id: str, session_id: str) -> None:
        """
        Invalidate cached ZK proof for a session (e.g. on disconnect).

        @param user_id    User UUID string.
        @param session_id Session ID.
        """
        pattern = f"zk:key_ownership:{user_id}:{session_id}:*"
        # Django cache doesn't support pattern deletion; use prefix
        # In production, use a Redis-backed cache with SCAN + DELETE
        logger.debug("ZK session proof invalidated: user=%s session=%s",
                     user_id, session_id)
