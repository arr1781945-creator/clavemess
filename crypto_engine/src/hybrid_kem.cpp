/**
 * @file hybrid_kem.cpp
 * @brief Hybrid KEM: X25519 (OpenSSL EVP) + ML-KEM-1024 (liboqs).
 *
 * Combined shared secret: HKDF-SHA512(x25519_ss || mlkem_ss, "", "clavemess-hybrid-kem-v1")
 */

#include "hybrid_kem.hpp"
#include "symmetric.hpp"
#include <openssl/evp.h>
#include <openssl/ec.h>
#include <stdexcept>
#include <cstdint>
#include <cstring>

namespace clavemess {

// ─────────────────────────────────────────────────────────────────────────────
// X25519 helpers (private)
// ─────────────────────────────────────────────────────────────────────────────

std::pair<std::vector<uint8_t>, SecureBuffer> HybridKEM::x25519_keygen() {
    /**
     * Generate an X25519 keypair using OpenSSL 3.x EVP_PKEY API.
     * Returns { public_bytes (32), secret_bytes (32) }.
     */
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr);
    if (!ctx) throw std::runtime_error("x25519_keygen: EVP_PKEY_CTX_new_id failed");

    if (EVP_PKEY_keygen_init(ctx) != 1) {
        EVP_PKEY_CTX_free(ctx);
        throw std::runtime_error("x25519_keygen: EVP_PKEY_keygen_init failed");
    }

    EVP_PKEY* pkey = nullptr;
    if (EVP_PKEY_keygen(ctx, &pkey) != 1) {
        EVP_PKEY_CTX_free(ctx);
        throw std::runtime_error("x25519_keygen: EVP_PKEY_keygen failed");
    }
    EVP_PKEY_CTX_free(ctx);

    std::size_t pub_len = 32, sec_len = 32;
    std::vector<uint8_t> pub(pub_len);
    SecureBuffer sec(sec_len);

    EVP_PKEY_get_raw_public_key(pkey, pub.data(), &pub_len);
    EVP_PKEY_get_raw_private_key(pkey, sec.data(), &sec_len);
    EVP_PKEY_free(pkey);

    return { pub, std::move(sec) };
}

SecureBuffer HybridKEM::x25519_dh(const SecureBuffer& our_secret,
                                    const std::vector<uint8_t>& their_public) {
    /**
     * X25519 DH using EVP_PKEY derive. Output is 32 bytes.
     */
    EVP_PKEY* priv_pkey = EVP_PKEY_new_raw_private_key(
        EVP_PKEY_X25519, nullptr, our_secret.data(), our_secret.size());
    if (!priv_pkey) throw std::runtime_error("x25519_dh: import private key failed");

    EVP_PKEY* pub_pkey = EVP_PKEY_new_raw_public_key(
        EVP_PKEY_X25519, nullptr, their_public.data(), their_public.size());
    if (!pub_pkey) {
        EVP_PKEY_free(priv_pkey);
        throw std::runtime_error("x25519_dh: import public key failed");
    }

    EVP_PKEY_CTX* dh_ctx = EVP_PKEY_CTX_new(priv_pkey, nullptr);
    if (!dh_ctx || EVP_PKEY_derive_init(dh_ctx) != 1 ||
        EVP_PKEY_derive_set_peer(dh_ctx, pub_pkey) != 1) {
        EVP_PKEY_free(priv_pkey);
        EVP_PKEY_free(pub_pkey);
        if (dh_ctx) EVP_PKEY_CTX_free(dh_ctx);
        throw std::runtime_error("x25519_dh: derive init failed");
    }

    std::size_t ss_len = 32;
    SecureBuffer shared(ss_len);
    if (EVP_PKEY_derive(dh_ctx, shared.data(), &ss_len) != 1) {
        EVP_PKEY_CTX_free(dh_ctx);
        EVP_PKEY_free(priv_pkey);
        EVP_PKEY_free(pub_pkey);
        throw std::runtime_error("x25519_dh: derive failed");
    }

    EVP_PKEY_CTX_free(dh_ctx);
    EVP_PKEY_free(priv_pkey);
    EVP_PKEY_free(pub_pkey);
    return shared;
}

// ─────────────────────────────────────────────────────────────────────────────
// Public API
// ─────────────────────────────────────────────────────────────────────────────

HybridKeyPair HybridKEM::keygen() {
    HybridKeyPair kp;

    // X25519 keypair
    auto [x25519_pub, x25519_sec] = x25519_keygen();
    kp.pub.x25519_pub = std::move(x25519_pub);
    kp.sec.x25519_sec = std::move(x25519_sec);

    // ML-KEM-1024 keypair
    auto mlkem_kp = PQCEngine::kem_keygen(KEMAlgorithm::ML_KEM_1024);
    kp.pub.mlkem_pub = std::move(mlkem_kp.public_key);
    kp.sec.mlkem_sec = std::move(mlkem_kp.secret_key);

    return kp;
}

std::pair<HybridCiphertext, SecureBuffer>
HybridKEM::encapsulate(const HybridPublicKey& server_pub) {
    // 1. Ephemeral X25519 keypair
    auto [eph_pub, eph_sec] = x25519_keygen();

    // 2. X25519 DH
    SecureBuffer x25519_ss = x25519_dh(eph_sec, server_pub.x25519_pub);

    // 3. ML-KEM-1024 encapsulate
    auto ml_result = PQCEngine::kem_encapsulate(
        KEMAlgorithm::ML_KEM_1024, server_pub.mlkem_pub);

    // 4. Combine: HKDF-SHA512(x25519_ss || mlkem_ss)
    SecureBuffer ikm;
    ikm.insert(ikm.end(), x25519_ss.begin(), x25519_ss.end());
    ikm.insert(ikm.end(), ml_result.shared_secret.begin(),
                           ml_result.shared_secret.end());

    SecureBuffer combined = SymmetricEngine::hkdf_sha512(
        ikm, {}, "clavemess-hybrid-kem-v1", 32);

    HybridCiphertext ct;
    ct.x25519_ephemeral_pub = std::move(eph_pub);
    ct.mlkem_ciphertext = std::move(ml_result.ciphertext);

    return { std::move(ct), std::move(combined) };
}

SecureBuffer HybridKEM::decapsulate(const HybridSecretKey& secret_key,
                                     const HybridCiphertext& ciphertext) {
    // 1. X25519 DH
    SecureBuffer x25519_ss = x25519_dh(
        secret_key.x25519_sec, ciphertext.x25519_ephemeral_pub);

    // 2. ML-KEM-1024 decapsulate
    SecureBuffer mlkem_ss = PQCEngine::kem_decapsulate(
        KEMAlgorithm::ML_KEM_1024,
        secret_key.mlkem_sec,
        ciphertext.mlkem_ciphertext);

    // 3. Combine
    SecureBuffer ikm;
    ikm.insert(ikm.end(), x25519_ss.begin(), x25519_ss.end());
    ikm.insert(ikm.end(), mlkem_ss.begin(), mlkem_ss.end());

    return SymmetricEngine::hkdf_sha512(
        ikm, {}, "clavemess-hybrid-kem-v1", 32);
}

// ─────────────────────────────────────────────────────────────────────────────
// Serialisation helpers
// ─────────────────────────────────────────────────────────────────────────────

static void write_u16_be(std::vector<uint8_t>& buf, uint16_t v) {
    buf.push_back((v >> 8) & 0xFF);
    buf.push_back(v & 0xFF);
}
static void write_u32_be(std::vector<uint8_t>& buf, uint32_t v) {
    buf.push_back((v >> 24) & 0xFF);
    buf.push_back((v >> 16) & 0xFF);
    buf.push_back((v >>  8) & 0xFF);
    buf.push_back(v & 0xFF);
}
static uint16_t read_u16_be(const uint8_t* p) {
    return (uint16_t(p[0]) << 8) | p[1];
}
static uint32_t read_u32_be(const uint8_t* p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8) | p[3];
}

std::vector<uint8_t> HybridKEM::serialize_public_key(const HybridPublicKey& pk) {
    std::vector<uint8_t> out;
    write_u16_be(out, static_cast<uint16_t>(pk.x25519_pub.size()));
    out.insert(out.end(), pk.x25519_pub.begin(), pk.x25519_pub.end());
    write_u16_be(out, static_cast<uint16_t>(pk.mlkem_pub.size()));
    out.insert(out.end(), pk.mlkem_pub.begin(), pk.mlkem_pub.end());
    return out;
}

HybridPublicKey HybridKEM::deserialize_public_key(const std::vector<uint8_t>& data) {
    if (data.size() < 4) throw std::runtime_error("deserialize_public_key: too short");
    const uint8_t* p = data.data();
    uint16_t x25519_len = read_u16_be(p); p += 2;
    HybridPublicKey pk;
    pk.x25519_pub.assign(p, p + x25519_len); p += x25519_len;
    uint16_t mlkem_len = read_u16_be(p); p += 2;
    pk.mlkem_pub.assign(p, p + mlkem_len);
    return pk;
}

std::vector<uint8_t> HybridKEM::serialize_ciphertext(const HybridCiphertext& ct) {
    std::vector<uint8_t> out;
    write_u16_be(out, static_cast<uint16_t>(ct.x25519_ephemeral_pub.size()));
    out.insert(out.end(), ct.x25519_ephemeral_pub.begin(),
                           ct.x25519_ephemeral_pub.end());
    write_u32_be(out, static_cast<uint32_t>(ct.mlkem_ciphertext.size()));
    out.insert(out.end(), ct.mlkem_ciphertext.begin(), ct.mlkem_ciphertext.end());
    return out;
}

HybridCiphertext HybridKEM::deserialize_ciphertext(const std::vector<uint8_t>& data) {
    if (data.size() < 6) throw std::runtime_error("deserialize_ciphertext: too short");
    const uint8_t* p = data.data();
    uint16_t eph_len = read_u16_be(p); p += 2;
    HybridCiphertext ct;
    ct.x25519_ephemeral_pub.assign(p, p + eph_len); p += eph_len;
    uint32_t mlkem_len = read_u32_be(p); p += 4;
    ct.mlkem_ciphertext.assign(p, p + mlkem_len);
    return ct;
}

} // namespace clavemess
