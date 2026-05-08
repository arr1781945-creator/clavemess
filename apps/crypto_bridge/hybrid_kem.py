"""
apps/crypto_bridge/hybrid_kem.py

Python bridge for the X25519 + ML-KEM-1024 hybrid KEM handshake.

Used by the WebSocket consumer on every new connection:
  1. Server calls hybrid_keygen() and sends pub to client.
  2. Client calls hybrid_encapsulate(pub) and sends ciphertext.
  3. Server calls hybrid_decapsulate(sec, ciphertext).
  4. Both derive session key via hkdf_sha512.
"""

import base64
import logging
from dataclasses import dataclass

from .pqc import get_crypto, CryptoError

logger = logging.getLogger(__name__)


@dataclass
class HybridKeyPair:
    """Serialised hybrid keypair (pub and sec are raw bytes)."""
    pub: bytes   # serialised public key bundle
    sec: bytes   # serialised secret key bundle (NEVER send to client)


@dataclass
class HybridEncapResult:
    """Result of hybrid KEM encapsulation."""
    ciphertext: bytes   # serialised ciphertext bundle to send to server
    shared_secret: bytes  # 32-byte combined shared secret


def hybrid_keygen() -> HybridKeyPair:
    """
    Generate a server-side hybrid KEM keypair.

    Called once per WebSocket session. The public key bundle is sent to
    the connecting client as a base64-encoded JSON field.

    @return  HybridKeyPair { pub (bytes), sec (bytes) }.
    @raises  CryptoError on C++ failure.
    """
    try:
        r = get_crypto().hybrid_keygen()
        return HybridKeyPair(pub=r["pub"], sec=r["sec"])
    except Exception as exc:
        raise CryptoError(f"hybrid_keygen failed: {exc}") from exc


def hybrid_encapsulate(server_pub: bytes) -> HybridEncapResult:
    """
    Client-side: encapsulate a shared secret to the server's public key.

    @param server_pub  Raw bytes of the server's hybrid public key bundle.
    @return            HybridEncapResult { ciphertext, shared_secret }.
    """
    try:
        r = get_crypto().hybrid_encapsulate(server_pub)
        return HybridEncapResult(
            ciphertext=r["ciphertext"],
            shared_secret=r["shared_secret"],
        )
    except Exception as exc:
        raise CryptoError(f"hybrid_encapsulate failed: {exc}") from exc


def hybrid_decapsulate(server_sec: bytes, ciphertext: bytes) -> bytes:
    """
    Server-side: decapsulate to recover the shared secret.

    @param server_sec  Raw bytes of the server's hybrid secret key bundle.
    @param ciphertext  Client's ciphertext bundle.
    @return            32-byte combined shared secret.
    @raises            CryptoError on decapsulation failure.
    """
    try:
        return get_crypto().hybrid_decapsulate(server_sec, ciphertext)
    except Exception as exc:
        raise CryptoError(f"hybrid_decapsulate failed: {exc}") from exc


def hybrid_pub_to_b64(pub: bytes) -> str:
    """Encode a hybrid public key bundle to URL-safe base64 for JSON transport."""
    return base64.urlsafe_b64encode(pub).decode()


def hybrid_b64_to_pub(b64: str) -> bytes:
    """Decode a URL-safe base64 hybrid public key bundle."""
    return base64.urlsafe_b64decode(b64.encode())


def hybrid_ct_to_b64(ct: bytes) -> str:
    """Encode a hybrid ciphertext bundle to URL-safe base64."""
    return base64.urlsafe_b64encode(ct).decode()


def hybrid_b64_to_ct(b64: str) -> bytes:
    """Decode a URL-safe base64 hybrid ciphertext bundle."""
    return base64.urlsafe_b64decode(b64.encode())
