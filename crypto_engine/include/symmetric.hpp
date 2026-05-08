#pragma once
/**
 * @file symmetric.hpp
 * @brief Symmetric encryption and key derivation.
 *
 * Provides AES-256-GCM and ChaCha20-Poly1305 AEAD, plus HKDF-SHA512
 * for key derivation from shared secrets. All operations use OpenSSL 3.x.
 *
 * Usage pattern:
 *   1. Derive a session key via hkdf_sha512().
 *   2. Encrypt with aes256gcm_encrypt() or chacha20poly1305_encrypt().
 *   3. Transmit (nonce || ciphertext || tag).
 *   4. Decrypt on receive; discard on auth failure.
 */

#include "secure_memory.hpp"
#include <vector>
#include <cstdint>
#include <stdexcept>

namespace clavemess {

// ─────────────────────────────────────────────────────────────────────────────
// Constants
// ─────────────────────────────────────────────────────────────────────────────

constexpr std::size_t AES256GCM_KEY_LEN    = 32;  ///< bytes
constexpr std::size_t AES256GCM_NONCE_LEN  = 12;  ///< bytes (96-bit)
constexpr std::size_t AES256GCM_TAG_LEN    = 16;  ///< bytes (128-bit)

constexpr std::size_t CHACHA_KEY_LEN       = 32;  ///< bytes
constexpr std::size_t CHACHA_NONCE_LEN     = 12;  ///< bytes
constexpr std::size_t CHACHA_TAG_LEN       = 16;  ///< bytes

constexpr std::size_t HKDF_SHA512_LEN      = 64;  ///< max output bytes

// ─────────────────────────────────────────────────────────────────────────────
// AEAD result structures
// ─────────────────────────────────────────────────────────────────────────────

/**
 * @brief AES-256-GCM encryption output.
 * Wire format: nonce (12 B) || ciphertext || tag (16 B).
 */
struct AES256GCMResult {
    std::vector<uint8_t> nonce;       ///< 12-byte random nonce
    std::vector<uint8_t> ciphertext;  ///< same length as plaintext
    std::vector<uint8_t> tag;         ///< 16-byte authentication tag
};

/**
 * @brief ChaCha20-Poly1305 encryption output.
 */
struct ChaChaResult {
    std::vector<uint8_t> nonce;
    std::vector<uint8_t> ciphertext;
    std::vector<uint8_t> tag;
};

// ─────────────────────────────────────────────────────────────────────────────
// SymmetricEngine
// ─────────────────────────────────────────────────────────────────────────────

/**
 * @brief Stateless symmetric crypto operations (OpenSSL 3.x EVP API).
 */
class SymmetricEngine {
public:
    // ── AES-256-GCM ──────────────────────────────────────────────────────────

    /**
     * @brief Encrypt plaintext with AES-256-GCM.
     *
     * A cryptographically random 96-bit nonce is generated per call.
     * Additional authenticated data (AAD) is optional; pass empty vector
     * to skip. Never reuse a (key, nonce) pair.
     *
     * @param key        32-byte AES key (SecureBuffer zeroed on exit).
     * @param plaintext  Plaintext bytes.
     * @param aad        Additional authenticated data (may be empty).
     * @return           AES256GCMResult with nonce, ciphertext, tag.
     * @throws           std::runtime_error on OpenSSL failure.
     */
    static AES256GCMResult aes256gcm_encrypt(
        const SecureBuffer& key,
        const std::vector<uint8_t>& plaintext,
        const std::vector<uint8_t>& aad = {});

    /**
     * @brief Decrypt and verify AES-256-GCM ciphertext.
     *
     * Throws std::runtime_error on authentication failure — caller MUST
     * discard all output and treat the message as fraudulent.
     *
     * @param key        32-byte AES key.
     * @param nonce      12-byte nonce from encryption.
     * @param ciphertext Encrypted bytes.
     * @param tag        16-byte authentication tag.
     * @param aad        Same AAD used during encryption.
     * @return           Decrypted plaintext (SecureBuffer).
     */
    static SecureBuffer aes256gcm_decrypt(
        const SecureBuffer& key,
        const std::vector<uint8_t>& nonce,
        const std::vector<uint8_t>& ciphertext,
        const std::vector<uint8_t>& tag,
        const std::vector<uint8_t>& aad = {});

    // ── ChaCha20-Poly1305 ────────────────────────────────────────────────────

    /**
     * @brief Encrypt with ChaCha20-Poly1305 (alternative to AES for
     *        environments without AES hardware acceleration).
     */
    static ChaChaResult chacha20poly1305_encrypt(
        const SecureBuffer& key,
        const std::vector<uint8_t>& plaintext,
        const std::vector<uint8_t>& aad = {});

    /**
     * @brief Decrypt and verify ChaCha20-Poly1305 ciphertext.
     */
    static SecureBuffer chacha20poly1305_decrypt(
        const SecureBuffer& key,
        const std::vector<uint8_t>& nonce,
        const std::vector<uint8_t>& ciphertext,
        const std::vector<uint8_t>& tag,
        const std::vector<uint8_t>& aad = {});

    // ── HKDF ─────────────────────────────────────────────────────────────────

    /**
     * @brief Derive key material using HKDF-SHA512.
     *
     * Used to derive symmetric session keys from KEM shared secrets.
     * The 'info' parameter should include context (e.g. "clavemess-v1-session").
     *
     * @param ikm    Input key material (shared secret from KEM decapsulate).
     * @param salt   Optional salt (may be empty for zero-salt HKDF).
     * @param info   Context string.
     * @param length Output length in bytes (max 64 for SHA-512).
     * @return       Derived key bytes (SecureBuffer).
     */
    static SecureBuffer hkdf_sha512(
        const SecureBuffer& ikm,
        const std::vector<uint8_t>& salt,
        const std::string& info,
        std::size_t length);

    // ── RNG ──────────────────────────────────────────────────────────────────

    /**
     * @brief Generate cryptographically random bytes via RAND_bytes.
     * @param length  Number of bytes.
     * @return        Random bytes.
     * @throws        std::runtime_error if the PRNG is not seeded.
     */
    static std::vector<uint8_t> random_bytes(std::size_t length);

private:
    SymmetricEngine() = delete;
};

} // namespace clavemess
