"""
apps/crypto_bridge/symmetric.py

Python bridge for AES-256-GCM, ChaCha20-Poly1305, and HKDF-SHA512.

Usage:
    from apps.crypto_bridge.symmetric import aes256gcm_encrypt, hkdf_sha512

    key = random_bytes(32)
    result = aes256gcm_encrypt(key, b"hello world", aad=b"session-uuid")
    plaintext = aes256gcm_decrypt(
        key, result["nonce"], result["ciphertext"], result["tag"], aad=b"session-uuid")
"""

import logging
from dataclasses import dataclass
from typing import Optional

from .pqc import get_crypto, CryptoError

logger = logging.getLogger(__name__)


@dataclass
class AEADResult:
    """Result of an AEAD encryption operation."""
    nonce: bytes
    ciphertext: bytes
    tag: bytes


def aes256gcm_encrypt(key: bytes, plaintext: bytes,
                       aad: bytes = b"") -> AEADResult:
    """
    Encrypt plaintext with AES-256-GCM.

    A random 96-bit nonce is generated per call.
    Wire format: nonce (12 B) || ciphertext || tag (16 B).

    @param key        32-byte AES-256 key (zero after deriving).
    @param plaintext  Plaintext bytes.
    @param aad        Additional authenticated data (optional).
    @return           AEADResult { nonce, ciphertext, tag }.
    @raises           CryptoError on failure.
    """
    try:
        r = get_crypto().aes256gcm_encrypt(key, plaintext, aad)
        return AEADResult(nonce=r["nonce"], ciphertext=r["ciphertext"], tag=r["tag"])
    except Exception as exc:
        raise CryptoError(f"aes256gcm_encrypt failed: {exc}") from exc


def aes256gcm_decrypt(key: bytes, nonce: bytes, ciphertext: bytes,
                       tag: bytes, aad: bytes = b"") -> bytes:
    """
    Decrypt and authenticate AES-256-GCM ciphertext.

    Raises CryptoError on authentication failure — caller must treat
    the message as fraudulent and discard all output.

    @param key        32-byte AES key.
    @param nonce      12-byte nonce (from encryption).
    @param ciphertext Encrypted bytes.
    @param tag        16-byte authentication tag.
    @param aad        Same AAD used during encryption.
    @return           Decrypted plaintext bytes.
    @raises           CryptoError if authentication fails.
    """
    try:
        return get_crypto().aes256gcm_decrypt(key, nonce, ciphertext, tag, aad)
    except Exception as exc:
        raise CryptoError(f"aes256gcm_decrypt authentication failed: {exc}") from exc


def hkdf_sha512(ikm: bytes, info: str, length: int = 32,
                 salt: bytes = b"") -> bytes:
    """
    Derive key material using HKDF-SHA512.

    @param ikm     Input key material (shared secret from KEM).
    @param info    Context binding string.
    @param length  Output length (max 64 for SHA-512).
    @param salt    Optional salt bytes.
    @return        Derived key bytes.
    @raises        CryptoError on failure.
    """
    try:
        return get_crypto().hkdf_sha512(ikm, salt, info, length)
    except Exception as exc:
        raise CryptoError(f"hkdf_sha512 failed: {exc}") from exc


def pack_aead_result(result: AEADResult) -> bytes:
    """
    Serialise an AEADResult to a wire-format byte string.

    Format: [1B nonce_len][nonce][4B ct_len][ciphertext][1B tag_len][tag]
    This is compact and suitable for storage in the database.
    """
    import struct
    nonce = result.nonce
    ct = result.ciphertext
    tag = result.tag
    return struct.pack(">B", len(nonce)) + nonce + \
           struct.pack(">I", len(ct)) + ct + \
           struct.pack(">B", len(tag)) + tag


def unpack_aead_result(data: bytes) -> AEADResult:
    """
    Deserialise a wire-format byte string to an AEADResult.

    @param data  Bytes produced by pack_aead_result().
    @return      AEADResult { nonce, ciphertext, tag }.
    """
    import struct
    offset = 0
    nonce_len = struct.unpack_from(">B", data, offset)[0]; offset += 1
    nonce = data[offset:offset + nonce_len]; offset += nonce_len
    ct_len = struct.unpack_from(">I", data, offset)[0]; offset += 4
    ciphertext = data[offset:offset + ct_len]; offset += ct_len
    tag_len = struct.unpack_from(">B", data, offset)[0]; offset += 1
    tag = data[offset:offset + tag_len]
    return AEADResult(nonce=nonce, ciphertext=ciphertext, tag=tag)
