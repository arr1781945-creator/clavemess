"""
apps/crypto_bridge/zk.py

Python bridge for zero-knowledge proof operations.

The Clavemess ZK layer allows clients to prove properties about their
identity or role without revealing sensitive information to the server relay.

Current supported proof types:
  - KeyOwnership:    Prove knowledge of signing secret key
  - RoleAttestation: Prove membership in a role set
"""

import base64
import logging
from dataclasses import dataclass

from .pqc import get_crypto, CryptoError

logger = logging.getLogger(__name__)


@dataclass
class ZKProofResult:
    """Result of ZK proof verification."""
    valid: bool
    failure_reason: str


def prove_key_ownership(secret_key: bytes,
                         public_key: bytes,
                         context: str) -> bytes:
    """
    Generate a ZK proof of signing key ownership.

    The proof shows that the prover knows the secret key corresponding to
    the given public key, without revealing the secret key.

    Uses a Fiat-Shamir sigma protocol over HKDF-SHA512:
      commitment = HKDF(r, ctx, "zk-commitment")
      challenge  = SHA-512(commitment || pub || ctx)
      response   = HKDF(secret_key || challenge || r, "", "zk-response")

    @param secret_key  Prover's ML-DSA-65 secret key bytes.
    @param public_key  Corresponding public key bytes.
    @param context     Session-binding string (e.g. "session-id:<uuid>").
    @return            Serialised proof bytes (opaque).
    @raises            CryptoError on failure.
    """
    try:
        return get_crypto().zk_prove_key_ownership(secret_key, public_key, context)
    except Exception as exc:
        raise CryptoError(f"prove_key_ownership failed: {exc}") from exc


def verify_key_ownership(proof: bytes, public_key: bytes) -> ZKProofResult:
    """
    Verify a ZK key-ownership proof.

    @param proof       Serialised proof bytes from prove_key_ownership().
    @param public_key  Claimed public key to verify against.
    @return            ZKProofResult { valid, failure_reason }.
    """
    try:
        r = get_crypto().zk_verify_key_ownership(proof, public_key)
        return ZKProofResult(valid=r["valid"], failure_reason=r["failure_reason"])
    except Exception as exc:
        raise CryptoError(f"verify_key_ownership failed: {exc}") from exc


def proof_to_b64(proof: bytes) -> str:
    """Encode a proof to URL-safe base64 for JSON transport."""
    return base64.urlsafe_b64encode(proof).decode()


def b64_to_proof(b64: str) -> bytes:
    """Decode a URL-safe base64 proof."""
    return base64.urlsafe_b64decode(b64.encode())
