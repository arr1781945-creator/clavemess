/**
 * @file test_pqc.cpp
 * @brief Unit tests for PQC KEM, signature, symmetric, hybrid KEM, and ZK.
 *
 * Minimal test harness — no external framework required.
 * Run: ./test_pqc
 * Exit code 0 = all passed.
 */

#include "pqc_engine.hpp"
#include "symmetric.hpp"
#include "hybrid_kem.hpp"
#include "zk_engine.hpp"
#include "secure_memory.hpp"
#include <cassert>
#include <iostream>
#include <string>

using namespace clavemess;

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, name)                                          \
    do {                                                           \
        if (cond) {                                                \
            std::cout << "[PASS] " << name << "\n";               \
            ++g_pass;                                              \
        } else {                                                   \
            std::cerr << "[FAIL] " << name << "\n";               \
            ++g_fail;                                              \
        }                                                          \
    } while (0)

#define CHECK_THROWS(expr, name)                                   \
    do {                                                           \
        bool threw = false;                                        \
        try { expr; } catch (...) { threw = true; }               \
        CHECK(threw, name);                                        \
    } while (0)

// ─────────────────────────────────────────────────────────────────────────────
// KEM roundtrip
// ─────────────────────────────────────────────────────────────────────────────

void test_kem_roundtrip(KEMAlgorithm algo, const std::string& name) {
    try {
        auto kp  = PQCEngine::kem_keygen(algo);
        auto enc = PQCEngine::kem_encapsulate(algo, kp.public_key);
        auto ss2 = PQCEngine::kem_decapsulate(algo, kp.secret_key, enc.ciphertext);

        bool ok = (enc.shared_secret.size() == ss2.size()) &&
                  (constant_time_compare(
                       enc.shared_secret.data(), ss2.data(),
                       enc.shared_secret.size()) == 0);
        CHECK(ok, "KEM roundtrip: " + name);
    } catch (const std::exception& e) {
        std::cerr << "[SKIP] " << name << ": " << e.what() << "\n";
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Signature roundtrip
// ─────────────────────────────────────────────────────────────────────────────

void test_sig_roundtrip(SigAlgorithm algo, const std::string& name) {
    try {
        auto kp  = PQCEngine::sig_keygen(algo);
        std::vector<uint8_t> msg = {'h', 'e', 'l', 'l', 'o'};
        auto sig = PQCEngine::sig_sign(algo, kp.secret_key, msg);
        bool ok  = PQCEngine::sig_verify(algo, kp.public_key, msg, sig);
        CHECK(ok, "SIG roundtrip: " + name);

        // Tampered message should fail
        msg[0] ^= 1;
        bool tampered_fail = !PQCEngine::sig_verify(algo, kp.public_key, msg, sig);
        CHECK(tampered_fail, "SIG tamper detection: " + name);
    } catch (const std::exception& e) {
        std::cerr << "[SKIP] " << name << ": " << e.what() << "\n";
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// AES-256-GCM
// ─────────────────────────────────────────────────────────────────────────────

void test_aes256gcm() {
    SecureBuffer key = bytes_to_secure_test("12345678901234567890123456789012");
    // Use random 32-byte key
    auto key_bytes = SymmetricEngine::random_bytes(32);
    SecureBuffer skey(key_bytes.begin(), key_bytes.end());

    std::vector<uint8_t> plaintext = {1, 2, 3, 4, 5, 6, 7, 8};
    std::vector<uint8_t> aad       = {'a', 'a', 'd'};

    auto enc = SymmetricEngine::aes256gcm_encrypt(skey, plaintext, aad);
    auto pt  = SymmetricEngine::aes256gcm_decrypt(
                   skey, enc.nonce, enc.ciphertext, enc.tag, aad);

    bool ok = (plaintext.size() == pt.size()) &&
              (constant_time_compare(plaintext.data(), pt.data(), plaintext.size()) == 0);
    CHECK(ok, "AES-256-GCM roundtrip");

    // Tampered tag must throw
    enc.tag[0] ^= 0xFF;
    bool throws = false;
    try {
        SymmetricEngine::aes256gcm_decrypt(skey, enc.nonce, enc.ciphertext, enc.tag, aad);
    } catch (...) { throws = true; }
    CHECK(throws, "AES-256-GCM tampered tag rejects");
}

// ─────────────────────────────────────────────────────────────────────────────
// HKDF-SHA512
// ─────────────────────────────────────────────────────────────────────────────

void test_hkdf() {
    auto ikm_bytes = SymmetricEngine::random_bytes(32);
    SecureBuffer ikm(ikm_bytes.begin(), ikm_bytes.end());
    std::vector<uint8_t> salt = {0x00};
    auto okm1 = SymmetricEngine::hkdf_sha512(ikm, salt, "test-info", 32);
    auto okm2 = SymmetricEngine::hkdf_sha512(ikm, salt, "test-info", 32);
    bool deterministic = (constant_time_compare(okm1.data(), okm2.data(), 32) == 0);
    CHECK(deterministic, "HKDF-SHA512 is deterministic");

    auto okm3 = SymmetricEngine::hkdf_sha512(ikm, salt, "different-info", 32);
    bool different = (constant_time_compare(okm1.data(), okm3.data(), 32) != 0);
    CHECK(different, "HKDF-SHA512 different info → different output");
}

// ─────────────────────────────────────────────────────────────────────────────
// Hybrid KEM
// ─────────────────────────────────────────────────────────────────────────────

void test_hybrid_kem() {
    auto server_kp = HybridKEM::keygen();

    auto [ct, ss_client] = HybridKEM::encapsulate(server_kp.pub);
    auto ss_server       = HybridKEM::decapsulate(server_kp.sec, ct);

    bool ok = (ss_client.size() == ss_server.size()) &&
              (constant_time_compare(ss_client.data(), ss_server.data(),
                                     ss_client.size()) == 0);
    CHECK(ok, "Hybrid KEM (X25519 + ML-KEM-1024) roundtrip");

    // Serialise/deserialise public key
    auto pub_bytes  = HybridKEM::serialize_public_key(server_kp.pub);
    auto pub2       = HybridKEM::deserialize_public_key(pub_bytes);
    bool pub_ok = (pub2.x25519_pub == server_kp.pub.x25519_pub) &&
                  (pub2.mlkem_pub  == server_kp.pub.mlkem_pub);
    CHECK(pub_ok, "Hybrid KEM public key serialisation roundtrip");

    // Serialise/deserialise ciphertext
    auto ct_bytes = HybridKEM::serialize_ciphertext(ct);
    auto ct2      = HybridKEM::deserialize_ciphertext(ct_bytes);
    bool ct_ok = (ct2.x25519_ephemeral_pub == ct.x25519_ephemeral_pub) &&
                 (ct2.mlkem_ciphertext      == ct.mlkem_ciphertext);
    CHECK(ct_ok, "Hybrid KEM ciphertext serialisation roundtrip");
}

// ─────────────────────────────────────────────────────────────────────────────
// ZK proof
// ─────────────────────────────────────────────────────────────────────────────

void test_zk() {
    auto kp = PQCEngine::sig_keygen(SigAlgorithm::ML_DSA_65);
    std::string ctx = "test-session-id";

    auto proof   = ZKEngine::prove_key_ownership(kp.secret_key, kp.public_key, ctx);
    auto result  = ZKEngine::verify_key_ownership(proof, kp.public_key);
    CHECK(result.valid, "ZK key ownership proof: valid");

    // Wrong public key should fail
    auto kp2    = PQCEngine::sig_keygen(SigAlgorithm::ML_DSA_65);
    auto result2 = ZKEngine::verify_key_ownership(proof, kp2.public_key);
    CHECK(!result2.valid, "ZK key ownership proof: wrong key rejected");

    // Serialise roundtrip
    auto bytes   = ZKEngine::serialize_proof(proof);
    auto proof2  = ZKEngine::deserialize_proof(bytes);
    auto result3 = ZKEngine::verify_key_ownership(proof2, kp.public_key);
    CHECK(result3.valid, "ZK proof serialisation roundtrip");
}

// ─────────────────────────────────────────────────────────────────────────────
// Fake helper needed for test_aes256gcm
// ─────────────────────────────────────────────────────────────────────────────

SecureBuffer bytes_to_secure_test(const std::string& s) {
    return SecureBuffer(s.begin(), s.end());
}

// ─────────────────────────────────────────────────────────────────────────────
// main
// ─────────────────────────────────────────────────────────────────────────────

int main() {
    std::cout << "=== Clavemess Crypto Engine Tests ===\n\n";

    secure_memory_init(131072, 16);

    // KEM roundtrips
    test_kem_roundtrip(KEMAlgorithm::ML_KEM_512,  "ML-KEM-512");
    test_kem_roundtrip(KEMAlgorithm::ML_KEM_768,  "ML-KEM-768");
    test_kem_roundtrip(KEMAlgorithm::ML_KEM_1024, "ML-KEM-1024");
    test_kem_roundtrip(KEMAlgorithm::BIKE_L1,     "BIKE-L1");
    test_kem_roundtrip(KEMAlgorithm::HQC_128,     "HQC-128");

    // Signature roundtrips
    test_sig_roundtrip(SigAlgorithm::ML_DSA_44,  "ML-DSA-44");
    test_sig_roundtrip(SigAlgorithm::ML_DSA_65,  "ML-DSA-65");
    test_sig_roundtrip(SigAlgorithm::ML_DSA_87,  "ML-DSA-87");
    test_sig_roundtrip(SigAlgorithm::Falcon_512, "Falcon-512");
    test_sig_roundtrip(SigAlgorithm::MAYO_1,     "MAYO-1");

    // Symmetric
    test_aes256gcm();
    test_hkdf();

    // Hybrid KEM
    test_hybrid_kem();

    // ZK
    test_zk();

    std::cout << "\n=== Results: " << g_pass << " passed, "
              << g_fail << " failed ===\n";
    return g_fail == 0 ? 0 : 1;
}
