#pragma once
/**
 * @file pqc_engine.hpp
 * @brief Post-Quantum Cryptography engine with algorithm agility.
 *
 * Supports all liboqs 0.15.0 KEM and signature algorithms.
 * Algorithm selection is per-operation; callers pass an AlgorithmID enum
 * so that the server can honour per-user preferences stored in the database.
 *
 * Thread-safety: All functions are stateless and thread-safe.
 */

#include "secure_memory.hpp"
#include <string>
#include <vector>
#include <stdexcept>
#include <cstdint>
#include <oqs/oqs.h>

namespace clavemess {

// ─────────────────────────────────────────────────────────────────────────────
// KEM Algorithm IDs
// ─────────────────────────────────────────────────────────────────────────────

/**
 * @brief Supported KEM algorithms (subset of liboqs 0.15.0).
 */
enum class KEMAlgorithm {
    ML_KEM_512,
    ML_KEM_768,
    ML_KEM_1024,          ///< Default; used in hybrid handshake
    FrodoKEM_640_AES,
    FrodoKEM_976_AES,
    FrodoKEM_1344_AES,
    eFrodoKEM_640_AES,
    eFrodoKEM_976_AES,
    eFrodoKEM_1344_AES,
    BIKE_L1,
    BIKE_L3,
    BIKE_L5,
    HQC_128,
    HQC_192,
    HQC_256,
    ClassicMcEliece_348864,
    ClassicMcEliece_460896,
    ClassicMcEliece_6688128,
};

// ─────────────────────────────────────────────────────────────────────────────
// Signature Algorithm IDs
// ─────────────────────────────────────────────────────────────────────────────

/**
 * @brief Supported signature algorithms.
 */
enum class SigAlgorithm {
    ML_DSA_44,
    ML_DSA_65,            ///< Default; used for anti-fraud
    ML_DSA_87,
    Falcon_512,
    Falcon_1024,
    SLH_DSA_SHA2_128f,
    SLH_DSA_SHA2_192f,
    SLH_DSA_SHA2_256f,
    MAYO_1,
    MAYO_2,
    MAYO_3,
    MAYO_5,
    CROSS_R_SDP_1_fast,
    OV_Is,
    SNOVA_24_5_4,
};

// ─────────────────────────────────────────────────────────────────────────────
// Key structures
// ─────────────────────────────────────────────────────────────────────────────

/**
 * @brief KEM keypair. Both buffers are zeroed on destruction.
 */
struct KEMKeyPair {
    SecureBuffer public_key;
    SecureBuffer secret_key;
    KEMAlgorithm algorithm;
};

/**
 * @brief KEM encapsulation result.
 */
struct KEMEncapResult {
    SecureBuffer ciphertext;
    SecureBuffer shared_secret;  ///< Must be zeroed after key derivation
};

/**
 * @brief Signature keypair.
 */
struct SigKeyPair {
    SecureBuffer public_key;
    SecureBuffer secret_key;
    SigAlgorithm algorithm;
};

// ─────────────────────────────────────────────────────────────────────────────
// PQCEngine
// ─────────────────────────────────────────────────────────────────────────────

/**
 * @brief Stateless PQC operations using liboqs 0.15.0.
 *
 * All methods throw std::runtime_error on failure. Callers must catch and
 * log — never propagate raw liboqs error codes to the network layer.
 */
class PQCEngine {
public:
    // ── KEM ──────────────────────────────────────────────────────────────────

    /**
     * @brief Generate a KEM keypair for the specified algorithm.
     * @param algo  Algorithm to use.
     * @return      KEMKeyPair with public and secret key.
     * @throws      std::runtime_error on liboqs failure.
     */
    static KEMKeyPair kem_keygen(KEMAlgorithm algo);

    /**
     * @brief Encapsulate a shared secret to the given public key.
     * @param algo        Algorithm (must match keygen algorithm).
     * @param public_key  Recipient's public key bytes.
     * @return            KEMEncapResult with ciphertext + shared_secret.
     */
    static KEMEncapResult kem_encapsulate(KEMAlgorithm algo,
                                           const std::vector<uint8_t>& public_key);

    /**
     * @brief Decapsulate a shared secret from a ciphertext.
     * @param algo        Algorithm (must match keygen algorithm).
     * @param secret_key  Our secret key bytes.
     * @param ciphertext  Ciphertext received from peer.
     * @return            Shared secret bytes (caller must zero after use).
     */
    static SecureBuffer kem_decapsulate(KEMAlgorithm algo,
                                         const SecureBuffer& secret_key,
                                         const std::vector<uint8_t>& ciphertext);

    // ── Signatures ───────────────────────────────────────────────────────────

    /**
     * @brief Generate a signature keypair.
     */
    static SigKeyPair sig_keygen(SigAlgorithm algo);

    /**
     * @brief Sign a message.
     * @param algo        Signature algorithm.
     * @param secret_key  Signer's secret key.
     * @param message     Arbitrary byte message.
     * @return            Signature bytes.
     */
    static std::vector<uint8_t> sig_sign(
        SigAlgorithm algo,
        const SecureBuffer& secret_key,
        const std::vector<uint8_t>& message);

    /**
     * @brief Verify a signature.
     * @param algo        Signature algorithm.
     * @param public_key  Signer's public key.
     * @param message     Original message bytes.
     * @param signature   Signature to verify.
     * @return            true if signature is valid, false = FRAUD DETECTED.
     */
    static bool sig_verify(
        SigAlgorithm algo,
        const std::vector<uint8_t>& public_key,
        const std::vector<uint8_t>& message,
        const std::vector<uint8_t>& signature);

    // ── Helpers ──────────────────────────────────────────────────────────────

    /**
     * @brief Convert KEMAlgorithm enum to liboqs algorithm name string.
     */
    static const char* kem_algo_name(KEMAlgorithm algo);

    /**
     * @brief Convert SigAlgorithm enum to liboqs algorithm name string.
     */
    static const char* sig_algo_name(SigAlgorithm algo);

    /**
     * @brief Return true if the algorithm is enabled in this liboqs build.
     */
    static bool kem_is_enabled(KEMAlgorithm algo);
    static bool sig_is_enabled(SigAlgorithm algo);

private:
    PQCEngine() = delete;
};

} // namespace clavemess
