#pragma once
/**
 * @file hybrid_kem.hpp
 * @brief Hybrid KEM: X25519 + ML-KEM-1024.
 *
 * Implements the BSI TR-02102-1 hybrid KEM construction combining
 * classical X25519 with the post-quantum ML-KEM-1024.
 *
 * Combined shared secret derivation:
 *   ss = HKDF-SHA512(
 *          ikm  = x25519_ss || ml_kem_ss,
 *          salt = <empty>,
 *          info = "clavemess-hybrid-kem-v1"
 *        )
 *
 * This ensures that security holds if EITHER the classical or the
 * post-quantum component is unbroken (combiner security).
 *
 * WebSocket handshake flow:
 *   Server calls hybrid_kem_keygen() → sends public key bundle to client.
 *   Client calls hybrid_kem_encapsulate() → sends ciphertext bundle to server.
 *   Server calls hybrid_kem_decapsulate() → both sides have shared secret.
 *   Both derive session key via hkdf_sha512() and use AES-256-GCM.
 */

#include "secure_memory.hpp"
#include "pqc_engine.hpp"
#include <vector>
#include <cstdint>

namespace clavemess {

// ─────────────────────────────────────────────────────────────────────────────
// Key structures
// ─────────────────────────────────────────────────────────────────────────────

/**
 * @brief Combined public key for hybrid KEM.
 * Transmitted from server (or initiator) to peer.
 */
struct HybridPublicKey {
    std::vector<uint8_t> x25519_pub;    ///< 32 bytes
    std::vector<uint8_t> mlkem_pub;     ///< ML-KEM-1024 public key
};

/**
 * @brief Combined secret key (never leaves the local process).
 */
struct HybridSecretKey {
    SecureBuffer x25519_sec;            ///< 32-byte X25519 scalar
    SecureBuffer mlkem_sec;             ///< ML-KEM-1024 secret key
};

/**
 * @brief Full hybrid keypair.
 */
struct HybridKeyPair {
    HybridPublicKey  pub;
    HybridSecretKey  sec;
};

/**
 * @brief Ciphertext bundle transmitted from encapsulator to decapsulator.
 */
struct HybridCiphertext {
    std::vector<uint8_t> x25519_ephemeral_pub;  ///< 32 bytes
    std::vector<uint8_t> mlkem_ciphertext;       ///< ML-KEM-1024 ciphertext
};

// ─────────────────────────────────────────────────────────────────────────────
// HybridKEM
// ─────────────────────────────────────────────────────────────────────────────

/**
 * @brief Stateless hybrid KEM operations.
 *
 * All methods are thread-safe and stateless.
 * The caller is responsible for zeroing the returned shared secret
 * once a session key has been derived from it.
 */
class HybridKEM {
public:
    /**
     * @brief Generate a hybrid keypair (server-side, called once per session).
     *
     * Generates an X25519 static keypair and an ML-KEM-1024 keypair.
     * The public key bundle is sent to the connecting client.
     *
     * @return HybridKeyPair containing public and secret components.
     * @throws std::runtime_error on OpenSSL or liboqs failure.
     */
    static HybridKeyPair keygen();

    /**
     * @brief Encapsulate a shared secret (client-side).
     *
     * 1. Generate ephemeral X25519 keypair.
     * 2. Compute X25519 DH with server's static X25519 public key.
     * 3. Encapsulate ML-KEM-1024 shared secret to server's public key.
     * 4. Combine both shared secrets via HKDF-SHA512.
     *
     * @param server_pub  Server's HybridPublicKey (received from handshake).
     * @return            { ciphertext_bundle, combined_shared_secret }.
     */
    static std::pair<HybridCiphertext, SecureBuffer>
    encapsulate(const HybridPublicKey& server_pub);

    /**
     * @brief Decapsulate the shared secret (server-side).
     *
     * 1. Perform X25519 DH with client's ephemeral public key.
     * 2. Decapsulate ML-KEM-1024 shared secret.
     * 3. Combine via HKDF-SHA512.
     *
     * @param secret_key  Server's HybridSecretKey.
     * @param ciphertext  Client's HybridCiphertext bundle.
     * @return            Combined shared secret (zeroed by caller after use).
     * @throws            std::runtime_error on decapsulation failure.
     */
    static SecureBuffer
    decapsulate(const HybridSecretKey& secret_key,
                const HybridCiphertext& ciphertext);

    /**
     * @brief Serialise HybridPublicKey to bytes for wire transmission.
     * Format: [2B x25519_len][x25519_pub][2B mlkem_len][mlkem_pub]
     */
    static std::vector<uint8_t> serialize_public_key(const HybridPublicKey& pk);

    /**
     * @brief Deserialise HybridPublicKey from wire bytes.
     */
    static HybridPublicKey deserialize_public_key(const std::vector<uint8_t>& data);

    /**
     * @brief Serialise HybridCiphertext to bytes.
     * Format: [2B eph_len][eph_pub][4B ct_len][mlkem_ct]
     */
    static std::vector<uint8_t> serialize_ciphertext(const HybridCiphertext& ct);

    /**
     * @brief Deserialise HybridCiphertext from bytes.
     */
    static HybridCiphertext deserialize_ciphertext(const std::vector<uint8_t>& data);

private:
    HybridKEM() = delete;

    /**
     * @brief Generate an X25519 keypair using OpenSSL EVP.
     * Returns { pub_bytes (32), sec_bytes (32) }.
     */
    static std::pair<std::vector<uint8_t>, SecureBuffer> x25519_keygen();

    /**
     * @brief Perform X25519 DH and return the shared secret.
     */
    static SecureBuffer x25519_dh(const SecureBuffer& our_secret,
                                   const std::vector<uint8_t>& their_public);
};

} // namespace clavemess
