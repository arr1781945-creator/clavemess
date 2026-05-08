"""
PQC algorithm agility configuration.

Per-user algorithm preferences are stored in the database (users.User.pqc_kem_algo,
users.User.pqc_sig_algo). These constants define the valid choices and defaults.

Algorithm selection precedence:
  1. Per-message override (advanced mode, admin only)
  2. Per-user preference (stored in DB)
  3. Server default (CRYPTO_ENGINE settings)
  4. Hardcoded fallback (ML_KEM_1024 / ML_DSA_65)
"""

from django.conf import settings

# ─────────────────────────────────────────────────────────────────────────────
# Supported KEM algorithms (must match pybind11 bindings in clavemess_crypto)
# ─────────────────────────────────────────────────────────────────────────────

KEM_ALGORITHMS = {
    "ML_KEM_512":              {"security_level": 128, "nist_level": 1},
    "ML_KEM_768":              {"security_level": 192, "nist_level": 3},
    "ML_KEM_1024":             {"security_level": 256, "nist_level": 5},  # default
    "FrodoKEM_640_AES":        {"security_level": 128, "nist_level": 1},
    "FrodoKEM_976_AES":        {"security_level": 192, "nist_level": 3},
    "FrodoKEM_1344_AES":       {"security_level": 256, "nist_level": 5},
    "BIKE_L1":                 {"security_level": 128, "nist_level": 1},
    "BIKE_L3":                 {"security_level": 192, "nist_level": 3},
    "BIKE_L5":                 {"security_level": 256, "nist_level": 5},
    "HQC_128":                 {"security_level": 128, "nist_level": 1},
    "HQC_192":                 {"security_level": 192, "nist_level": 3},
    "HQC_256":                 {"security_level": 256, "nist_level": 5},
    "ClassicMcEliece_348864":  {"security_level": 128, "nist_level": 1},
    "ClassicMcEliece_460896":  {"security_level": 192, "nist_level": 3},
    "ClassicMcEliece_6688128": {"security_level": 256, "nist_level": 5},
}

# ─────────────────────────────────────────────────────────────────────────────
# Supported signature algorithms
# ─────────────────────────────────────────────────────────────────────────────

SIG_ALGORITHMS = {
    "ML_DSA_44":          {"security_level": 128, "nist_level": 2},
    "ML_DSA_65":          {"security_level": 192, "nist_level": 3},  # default (anti-fraud)
    "ML_DSA_87":          {"security_level": 256, "nist_level": 5},
    "Falcon_512":         {"security_level": 128, "nist_level": 1},
    "Falcon_1024":        {"security_level": 256, "nist_level": 5},
    "SLH_DSA_SHA2_128f":  {"security_level": 128, "nist_level": 1},
    "SLH_DSA_SHA2_192f":  {"security_level": 192, "nist_level": 3},
    "SLH_DSA_SHA2_256f":  {"security_level": 256, "nist_level": 5},
    "MAYO_1":             {"security_level": 128, "nist_level": 1},
    "MAYO_2":             {"security_level": 128, "nist_level": 1},
    "MAYO_3":             {"security_level": 192, "nist_level": 3},
    "MAYO_5":             {"security_level": 256, "nist_level": 5},
    "CROSS_R_SDP_1_fast": {"security_level": 128, "nist_level": 1},
}

# Hybrid KEM is always X25519 + ML-KEM-1024 (BSI TR-02102-1)
HYBRID_KEM_CLASSICAL = "X25519"
HYBRID_KEM_PQC       = "ML_KEM_1024"
HYBRID_KEM_COMBINER  = "HKDF-SHA512"

# Anti-fraud signature algorithm — fixed, not user-selectable
ANTI_FRAUD_SIG_ALGORITHM = "ML_DSA_65"

# Symmetric AEAD options
SYMMETRIC_ALGORITHMS = ["AES256GCM", "ChaCha20Poly1305"]


def get_default_kem() -> str:
    """Return the server-configured default KEM algorithm."""
    return settings.CRYPTO_ENGINE.get("DEFAULT_KEM", "ML_KEM_1024")


def get_default_sig() -> str:
    """Return the server-configured default signature algorithm."""
    return settings.CRYPTO_ENGINE.get("DEFAULT_SIG", "ML_DSA_65")


def validate_kem_algo(algo: str) -> bool:
    """Return True if algo is a known, supported KEM algorithm name."""
    return algo in KEM_ALGORITHMS


def validate_sig_algo(algo: str) -> bool:
    """Return True if algo is a known, supported signature algorithm name."""
    return algo in SIG_ALGORITHMS


def kem_security_level(algo: str) -> int:
    """Return the security level in bits for a KEM algorithm."""
    return KEM_ALGORITHMS.get(algo, {}).get("security_level", 0)


def sig_security_level(algo: str) -> int:
    """Return the security level in bits for a signature algorithm."""
    return SIG_ALGORITHMS.get(algo, {}).get("security_level", 0)
