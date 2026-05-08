"""
apps/crypto_bridge/pqc.py

Python bridge to the clavemess_crypto C++ pybind11 module.
Handles module loading, secure heap initialisation, and provides
type-annotated wrappers for all PQC operations.

All exceptions from the C++ layer are caught and re-raised as
CryptoError so callers don't need to handle pybind11 internals.
"""

import importlib
import importlib.util
import sys
import logging
import threading
from dataclasses import dataclass
from typing import Optional

from django.conf import settings

logger = logging.getLogger(__name__)

# ─────────────────────────────────────────────────────────────────────────────
# Module loading
# ─────────────────────────────────────────────────────────────────────────────

_module_lock = threading.Lock()
_crypto_module = None
_initialised = False


class CryptoError(Exception):
    """Raised when a C++ crypto operation fails."""
    pass


def _load_module():
    """Load the clavemess_crypto .so from the configured path (once per process)."""
    global _crypto_module, _initialised
    with _module_lock:
        if _crypto_module is not None:
            return _crypto_module

        lib_path = settings.CRYPTO_ENGINE.get("LIB_PATH", "")
        heap_size = settings.CRYPTO_ENGINE.get("SECURE_HEAP_SIZE", 131072)

        try:
            spec = importlib.util.spec_from_file_location(
                "clavemess_crypto", lib_path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            sys.modules["clavemess_crypto"] = mod
            _crypto_module = mod
            logger.info("clavemess_crypto loaded from %s", lib_path)
        except Exception as exc:
            logger.warning(
                "Could not load clavemess_crypto .so (%s). "
                "Using stub mode — crypto operations will raise CryptoError. "
                "Build the crypto engine with Dockerfile.crypto.", exc)
            _crypto_module = None
            return None

        if not _initialised:
            try:
                _crypto_module.secure_memory_init(heap_size, 16)
                _initialised = True
                logger.info("OpenSSL secure heap initialised (%d bytes)", heap_size)
            except Exception as exc:
                logger.warning("secure_memory_init failed: %s", exc)

        return _crypto_module


def get_crypto():
    """Return the loaded crypto module, or raise CryptoError if unavailable."""
    mod = _load_module()
    if mod is None:
        raise CryptoError(
            "clavemess_crypto C++ module is not available. "
            "Ensure the crypto engine is built and LIB_PATH is correct.")
    return mod


# ─────────────────────────────────────────────────────────────────────────────
# Data classes
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class KEMKeyPair:
    """KEM keypair returned from kem_keygen()."""
    public_key: bytes
    secret_key: bytes
    algorithm: str


@dataclass
class KEMEncapResult:
    """Result of KEM encapsulation."""
    ciphertext: bytes
    shared_secret: bytes


@dataclass
class SigKeyPair:
    """Signature keypair."""
    public_key: bytes
    secret_key: bytes
    algorithm: str


# ─────────────────────────────────────────────────────────────────────────────
# KEM operations
# ─────────────────────────────────────────────────────────────────────────────

def kem_keygen(algorithm: Optional[str] = None) -> KEMKeyPair:
    """
    Generate a KEM keypair.

    @param algorithm  KEM algorithm name (default: server setting).
    @return           KEMKeyPair with public_key, secret_key, algorithm.
    @raises           CryptoError on failure.
    """
    algo = algorithm or settings.CRYPTO_ENGINE.get("DEFAULT_KEM", "ML_KEM_1024")
    try:
        result = get_crypto().kem_keygen(algo)
        return KEMKeyPair(
            public_key=result["public_key"],
            secret_key=result["secret_key"],
            algorithm=result["algorithm"],
        )
    except Exception as exc:
        raise CryptoError(f"kem_keygen({algo}) failed: {exc}") from exc


def kem_encapsulate(public_key: bytes,
                     algorithm: Optional[str] = None) -> KEMEncapResult:
    """
    Encapsulate a shared secret to a public key.

    @param public_key  Recipient's KEM public key bytes.
    @param algorithm   KEM algorithm (must match key generation algorithm).
    @return            KEMEncapResult { ciphertext, shared_secret }.
    """
    algo = algorithm or settings.CRYPTO_ENGINE.get("DEFAULT_KEM", "ML_KEM_1024")
    try:
        result = get_crypto().kem_encapsulate(algo, public_key)
        return KEMEncapResult(
            ciphertext=result["ciphertext"],
            shared_secret=result["shared_secret"],
        )
    except Exception as exc:
        raise CryptoError(f"kem_encapsulate({algo}) failed: {exc}") from exc


def kem_decapsulate(secret_key: bytes, ciphertext: bytes,
                     algorithm: Optional[str] = None) -> bytes:
    """
    Decapsulate a shared secret from a ciphertext.

    @param secret_key  Our KEM secret key bytes.
    @param ciphertext  Ciphertext from the encapsulator.
    @param algorithm   KEM algorithm.
    @return            Shared secret bytes. Caller must zero after deriving session key.
    """
    algo = algorithm or settings.CRYPTO_ENGINE.get("DEFAULT_KEM", "ML_KEM_1024")
    try:
        return get_crypto().kem_decapsulate(algo, secret_key, ciphertext)
    except Exception as exc:
        raise CryptoError(f"kem_decapsulate({algo}) failed: {exc}") from exc


# ─────────────────────────────────────────────────────────────────────────────
# Signature operations
# ─────────────────────────────────────────────────────────────────────────────

def sig_keygen(algorithm: Optional[str] = None) -> SigKeyPair:
    """
    Generate a signature keypair.

    @param algorithm  Signature algorithm (default: ML_DSA_65).
    @return           SigKeyPair.
    """
    algo = algorithm or settings.CRYPTO_ENGINE.get("DEFAULT_SIG", "ML_DSA_65")
    try:
        result = get_crypto().sig_keygen(algo)
        return SigKeyPair(
            public_key=result["public_key"],
            secret_key=result["secret_key"],
            algorithm=result["algorithm"],
        )
    except Exception as exc:
        raise CryptoError(f"sig_keygen({algo}) failed: {exc}") from exc


def sig_sign(secret_key: bytes, message: bytes,
              algorithm: Optional[str] = None) -> bytes:
    """
    Sign arbitrary bytes.

    @param secret_key  Signing secret key.
    @param message     Message bytes to sign.
    @param algorithm   Signature algorithm.
    @return            Signature bytes.
    """
    algo = algorithm or settings.CRYPTO_ENGINE.get("DEFAULT_SIG", "ML_DSA_65")
    try:
        return get_crypto().sig_sign(algo, secret_key, message)
    except Exception as exc:
        raise CryptoError(f"sig_sign({algo}) failed: {exc}") from exc


def sig_verify(public_key: bytes, message: bytes, signature: bytes,
                algorithm: Optional[str] = None) -> bool:
    """
    Verify a signature.

    @param public_key  Signer's public key.
    @param message     Original message bytes.
    @param signature   Signature to verify.
    @param algorithm   Signature algorithm.
    @return            True if valid, False = signature mismatch (FRAUD DETECTED).
    """
    algo = algorithm or settings.CRYPTO_ENGINE.get("DEFAULT_SIG", "ML_DSA_65")
    try:
        return bool(get_crypto().sig_verify(algo, public_key, message, signature))
    except Exception as exc:
        raise CryptoError(f"sig_verify({algo}) failed: {exc}") from exc


def random_bytes(n: int) -> bytes:
    """Return n cryptographically random bytes from OpenSSL RAND_bytes."""
    try:
        return get_crypto().random_bytes(n)
    except Exception as exc:
        raise CryptoError(f"random_bytes({n}) failed: {exc}") from exc
