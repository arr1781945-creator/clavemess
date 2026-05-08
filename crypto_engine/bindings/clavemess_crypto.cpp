/**
 * @file clavemess_crypto.cpp
 * @brief pybind11 Python bindings for the Clavemess crypto engine.
 *
 * Exposes all PQC, symmetric, hybrid KEM, anti-fraud, and ZK operations
 * to Python. Bytes are exchanged as py::bytes.
 *
 * Usage from Python:
 *   import clavemess_crypto as cc
 *
 *   # Key generation
 *   kp = cc.kem_keygen("ML_KEM_1024")
 *   sig_kp = cc.sig_keygen("ML_DSA_65")
 *
 *   # Hybrid KEM handshake
 *   server_kp = cc.hybrid_keygen()
 *   ct, ss = cc.hybrid_encapsulate(server_kp["pub"])
 *   ss2 = cc.hybrid_decapsulate(server_kp["sec"], ct)
 *   assert ss == ss2
 *
 *   # Sign and verify a message
 *   sig = cc.sign_message(sig_kp["secret_key"], "sender", "recip", 0, b"payload")
 *   ok = cc.verify_message(sig_kp["public_key"], "sender", "recip", 0, b"payload", sig)
 */

#include <pybind11/pybind11.h>
#include <pybind11/stl.h>

#include "pqc_engine.hpp"
#include "symmetric.hpp"
#include "hybrid_kem.hpp"
#include "anti_fraud.hpp"
#include "zk_engine.hpp"
#include "secure_memory.hpp"

namespace py = pybind11;
using namespace clavemess;

// ─────────────────────────────────────────────────────────────────────────────
// Conversion helpers
// ─────────────────────────────────────────────────────────────────────────────

static std::vector<uint8_t> bytes_to_vec(const py::bytes& b) {
    std::string s = b;
    return std::vector<uint8_t>(s.begin(), s.end());
}

static py::bytes vec_to_bytes(const std::vector<uint8_t>& v) {
    return py::bytes(reinterpret_cast<const char*>(v.data()), v.size());
}

static py::bytes secure_to_bytes(const SecureBuffer& v) {
    return py::bytes(reinterpret_cast<const char*>(v.data()), v.size());
}

static SecureBuffer bytes_to_secure(const py::bytes& b) {
    std::string s = b;
    return SecureBuffer(s.begin(), s.end());
}

static KEMAlgorithm parse_kem_algo(const std::string& name) {
    if (name == "ML_KEM_512")              return KEMAlgorithm::ML_KEM_512;
    if (name == "ML_KEM_768")              return KEMAlgorithm::ML_KEM_768;
    if (name == "ML_KEM_1024")             return KEMAlgorithm::ML_KEM_1024;
    if (name == "FrodoKEM_640_AES")        return KEMAlgorithm::FrodoKEM_640_AES;
    if (name == "FrodoKEM_976_AES")        return KEMAlgorithm::FrodoKEM_976_AES;
    if (name == "FrodoKEM_1344_AES")       return KEMAlgorithm::FrodoKEM_1344_AES;
    if (name == "BIKE_L1")                 return KEMAlgorithm::BIKE_L1;
    if (name == "BIKE_L3")                 return KEMAlgorithm::BIKE_L3;
    if (name == "HQC_128")                 return KEMAlgorithm::HQC_128;
    if (name == "HQC_192")                 return KEMAlgorithm::HQC_192;
    if (name == "HQC_256")                 return KEMAlgorithm::HQC_256;
    if (name == "ClassicMcEliece_348864")  return KEMAlgorithm::ClassicMcEliece_348864;
    throw std::invalid_argument("Unknown KEM algorithm: " + name);
}

static SigAlgorithm parse_sig_algo(const std::string& name) {
    if (name == "ML_DSA_44")          return SigAlgorithm::ML_DSA_44;
    if (name == "ML_DSA_65")          return SigAlgorithm::ML_DSA_65;
    if (name == "ML_DSA_87")          return SigAlgorithm::ML_DSA_87;
    if (name == "Falcon_512")         return SigAlgorithm::Falcon_512;
    if (name == "Falcon_1024")        return SigAlgorithm::Falcon_1024;
    if (name == "SLH_DSA_SHA2_128f")  return SigAlgorithm::SLH_DSA_SHA2_128f;
    if (name == "MAYO_1")             return SigAlgorithm::MAYO_1;
    if (name == "MAYO_2")             return SigAlgorithm::MAYO_2;
    if (name == "MAYO_3")             return SigAlgorithm::MAYO_3;
    if (name == "MAYO_5")             return SigAlgorithm::MAYO_5;
    if (name == "CROSS_R_SDP_1_fast") return SigAlgorithm::CROSS_R_SDP_1_fast;
    throw std::invalid_argument("Unknown signature algorithm: " + name);
}

// ─────────────────────────────────────────────────────────────────────────────
// Module definition
// ─────────────────────────────────────────────────────────────────────────────

PYBIND11_MODULE(clavemess_crypto, m) {
    m.doc() = "Clavemess PQC crypto engine — C++ via pybind11";

    // ── Secure memory init ───────────────────────────────────────────────────
    m.def("secure_memory_init",
        [](std::size_t heap_size, std::size_t min_unit) {
            secure_memory_init(heap_size, min_unit);
        },
        py::arg("heap_size") = 131072,
        py::arg("min_unit")  = 16,
        "Initialise OpenSSL secure heap. Call once at startup.");

    // ── KEM ──────────────────────────────────────────────────────────────────
    m.def("kem_keygen",
        [](const std::string& algo_name) -> py::dict {
            auto kp = PQCEngine::kem_keygen(parse_kem_algo(algo_name));
            py::dict d;
            d["public_key"]  = vec_to_bytes(kp.public_key);
            d["secret_key"]  = secure_to_bytes(kp.secret_key);
            d["algorithm"]   = algo_name;
            return d;
        },
        py::arg("algorithm") = "ML_KEM_1024",
        "Generate a KEM keypair. Returns {'public_key', 'secret_key', 'algorithm'}.");

    m.def("kem_encapsulate",
        [](const std::string& algo_name, const py::bytes& public_key) -> py::dict {
            auto result = PQCEngine::kem_encapsulate(
                parse_kem_algo(algo_name), bytes_to_vec(public_key));
            py::dict d;
            d["ciphertext"]    = vec_to_bytes(result.ciphertext);
            d["shared_secret"] = secure_to_bytes(result.shared_secret);
            return d;
        },
        py::arg("algorithm"), py::arg("public_key"),
        "Encapsulate. Returns {'ciphertext', 'shared_secret'}.");

    m.def("kem_decapsulate",
        [](const std::string& algo_name, const py::bytes& secret_key,
           const py::bytes& ciphertext) -> py::bytes {
            auto ss = PQCEngine::kem_decapsulate(
                parse_kem_algo(algo_name),
                bytes_to_secure(secret_key),
                bytes_to_vec(ciphertext));
            return secure_to_bytes(ss);
        },
        py::arg("algorithm"), py::arg("secret_key"), py::arg("ciphertext"),
        "Decapsulate and return shared secret bytes.");

    // ── Signatures ───────────────────────────────────────────────────────────
    m.def("sig_keygen",
        [](const std::string& algo_name) -> py::dict {
            auto kp = PQCEngine::sig_keygen(parse_sig_algo(algo_name));
            py::dict d;
            d["public_key"] = vec_to_bytes(kp.public_key);
            d["secret_key"] = secure_to_bytes(kp.secret_key);
            d["algorithm"]  = algo_name;
            return d;
        },
        py::arg("algorithm") = "ML_DSA_65",
        "Generate a signature keypair.");

    m.def("sig_sign",
        [](const std::string& algo_name, const py::bytes& secret_key,
           const py::bytes& message) -> py::bytes {
            auto sig = PQCEngine::sig_sign(
                parse_sig_algo(algo_name),
                bytes_to_secure(secret_key),
                bytes_to_vec(message));
            return vec_to_bytes(sig);
        },
        py::arg("algorithm"), py::arg("secret_key"), py::arg("message"),
        "Sign message bytes. Returns signature bytes.");

    m.def("sig_verify",
        [](const std::string& algo_name, const py::bytes& public_key,
           const py::bytes& message, const py::bytes& signature) -> bool {
            return PQCEngine::sig_verify(
                parse_sig_algo(algo_name),
                bytes_to_vec(public_key),
                bytes_to_vec(message),
                bytes_to_vec(signature));
        },
        py::arg("algorithm"), py::arg("public_key"),
        py::arg("message"), py::arg("signature"),
        "Verify signature. Returns True if valid, False = FRAUD.");

    // ── AES-256-GCM ──────────────────────────────────────────────────────────
    m.def("aes256gcm_encrypt",
        [](const py::bytes& key, const py::bytes& plaintext,
           const py::bytes& aad) -> py::dict {
            auto result = SymmetricEngine::aes256gcm_encrypt(
                bytes_to_secure(key),
                bytes_to_vec(plaintext),
                bytes_to_vec(aad));
            py::dict d;
            d["nonce"]      = vec_to_bytes(result.nonce);
            d["ciphertext"] = vec_to_bytes(result.ciphertext);
            d["tag"]        = vec_to_bytes(result.tag);
            return d;
        },
        py::arg("key"), py::arg("plaintext"), py::arg("aad") = py::bytes(""),
        "AES-256-GCM encrypt. Returns {'nonce', 'ciphertext', 'tag'}.");

    m.def("aes256gcm_decrypt",
        [](const py::bytes& key, const py::bytes& nonce,
           const py::bytes& ciphertext, const py::bytes& tag,
           const py::bytes& aad) -> py::bytes {
            auto pt = SymmetricEngine::aes256gcm_decrypt(
                bytes_to_secure(key),
                bytes_to_vec(nonce),
                bytes_to_vec(ciphertext),
                bytes_to_vec(tag),
                bytes_to_vec(aad));
            return secure_to_bytes(pt);
        },
        py::arg("key"), py::arg("nonce"), py::arg("ciphertext"),
        py::arg("tag"), py::arg("aad") = py::bytes(""),
        "AES-256-GCM decrypt. Throws RuntimeError on auth failure.");

    m.def("hkdf_sha512",
        [](const py::bytes& ikm, const py::bytes& salt,
           const std::string& info, std::size_t length) -> py::bytes {
            auto okm = SymmetricEngine::hkdf_sha512(
                bytes_to_secure(ikm),
                bytes_to_vec(salt),
                info, length);
            return secure_to_bytes(okm);
        },
        py::arg("ikm"), py::arg("salt"), py::arg("info"), py::arg("length"),
        "HKDF-SHA512 key derivation.");

    m.def("random_bytes",
        [](std::size_t n) -> py::bytes {
            auto b = SymmetricEngine::random_bytes(n);
            return vec_to_bytes(b);
        },
        py::arg("length"),
        "Generate cryptographically random bytes.");

    // ── Hybrid KEM ───────────────────────────────────────────────────────────
    m.def("hybrid_keygen",
        []() -> py::dict {
            auto kp = HybridKEM::keygen();
            auto pub_bytes = HybridKEM::serialize_public_key(kp.pub);
            // Serialize secret key (x25519_sec || mlkem_sec with lengths)
            std::vector<uint8_t> sec_bytes;
            auto write_u16 = [&](uint16_t v) {
                sec_bytes.push_back((v>>8)&0xFF); sec_bytes.push_back(v&0xFF);
            };
            write_u16(static_cast<uint16_t>(kp.sec.x25519_sec.size()));
            sec_bytes.insert(sec_bytes.end(),
                kp.sec.x25519_sec.begin(), kp.sec.x25519_sec.end());
            write_u16(static_cast<uint16_t>(kp.sec.mlkem_sec.size()));
            sec_bytes.insert(sec_bytes.end(),
                kp.sec.mlkem_sec.begin(), kp.sec.mlkem_sec.end());

            py::dict d;
            d["pub"] = vec_to_bytes(pub_bytes);
            d["sec"] = vec_to_bytes(sec_bytes);
            return d;
        },
        "Generate hybrid X25519+ML-KEM-1024 keypair. Returns {'pub', 'sec'}.");

    m.def("hybrid_encapsulate",
        [](const py::bytes& pub_bytes) -> py::dict {
            auto pk = HybridKEM::deserialize_public_key(bytes_to_vec(pub_bytes));
            auto [ct, ss] = HybridKEM::encapsulate(pk);
            auto ct_bytes = HybridKEM::serialize_ciphertext(ct);
            py::dict d;
            d["ciphertext"]    = vec_to_bytes(ct_bytes);
            d["shared_secret"] = secure_to_bytes(ss);
            return d;
        },
        py::arg("public_key"),
        "Hybrid KEM encapsulate. Returns {'ciphertext', 'shared_secret'}.");

    m.def("hybrid_decapsulate",
        [](const py::bytes& sec_bytes_py, const py::bytes& ct_bytes_py) -> py::bytes {
            auto sec_bytes = bytes_to_vec(sec_bytes_py);
            const uint8_t* p = sec_bytes.data();
            uint16_t x_len = (uint16_t(p[0])<<8)|p[1]; p += 2;
            HybridSecretKey sec;
            sec.x25519_sec = SecureBuffer(p, p + x_len); p += x_len;
            uint16_t m_len = (uint16_t(p[0])<<8)|p[1]; p += 2;
            sec.mlkem_sec = SecureBuffer(p, p + m_len);
            auto ct = HybridKEM::deserialize_ciphertext(bytes_to_vec(ct_bytes_py));
            auto ss = HybridKEM::decapsulate(sec, ct);
            return secure_to_bytes(ss);
        },
        py::arg("secret_key"), py::arg("ciphertext"),
        "Hybrid KEM decapsulate. Returns shared secret bytes.");

    // ── Anti-fraud ───────────────────────────────────────────────────────────
    m.def("sign_message",
        [](const py::bytes& secret_key, const std::string& sender_id,
           const std::string& recipient_id, uint64_t timestamp_ms,
           const py::bytes& payload) -> py::bytes {
            auto sig = AntiFraudEngine::sign_message(
                bytes_to_secure(secret_key),
                sender_id, recipient_id, timestamp_ms,
                bytes_to_vec(payload));
            return vec_to_bytes(sig);
        },
        py::arg("secret_key"), py::arg("sender_id"), py::arg("recipient_id"),
        py::arg("timestamp_ms"), py::arg("payload"),
        "Sign a message with ML-DSA-65. Returns signature bytes.");

    m.def("verify_message",
        [](const py::bytes& public_key, const std::string& sender_id,
           const std::string& recipient_id, uint64_t timestamp_ms,
           const py::bytes& payload, const py::bytes& signature,
           const std::string& sender_role) -> py::dict {
            SignedMessage msg;
            msg.sender_id    = sender_id;
            msg.recipient_id = recipient_id;
            msg.timestamp_ms = timestamp_ms;
            msg.payload      = bytes_to_vec(payload);
            msg.signature    = bytes_to_vec(signature);
            msg.sender_role  = sender_role;
            auto result = AntiFraudEngine::verify_signed_message(
                bytes_to_vec(public_key), msg);
            py::dict d;
            d["valid"]          = result.valid;
            d["failure_reason"] = result.failure_reason;
            return d;
        },
        py::arg("public_key"), py::arg("sender_id"), py::arg("recipient_id"),
        py::arg("timestamp_ms"), py::arg("payload"), py::arg("signature"),
        py::arg("sender_role") = "verified_user",
        "Verify a signed message. Returns {'valid', 'failure_reason'}.");

    m.def("role_can_send",      &AntiFraudEngine::role_can_send,      py::arg("role"));
    m.def("role_can_send_type", &AntiFraudEngine::role_can_send_type,
          py::arg("role"), py::arg("message_type"));
    m.def("role_is_flagged",    &AntiFraudEngine::role_is_flagged,     py::arg("role"));

    // ── ZK proofs ────────────────────────────────────────────────────────────
    m.def("zk_prove_key_ownership",
        [](const py::bytes& secret_key, const py::bytes& public_key,
           const std::string& context) -> py::bytes {
            auto proof = ZKEngine::prove_key_ownership(
                bytes_to_secure(secret_key),
                bytes_to_vec(public_key), context);
            return vec_to_bytes(ZKEngine::serialize_proof(proof));
        },
        py::arg("secret_key"), py::arg("public_key"), py::arg("context"),
        "Generate a ZK proof of key ownership. Returns serialised proof bytes.");

    m.def("zk_verify_key_ownership",
        [](const py::bytes& proof_bytes, const py::bytes& public_key) -> py::dict {
            auto proof = ZKEngine::deserialize_proof(bytes_to_vec(proof_bytes));
            auto result = ZKEngine::verify_key_ownership(proof, bytes_to_vec(public_key));
            py::dict d;
            d["valid"]          = result.valid;
            d["failure_reason"] = result.failure_reason;
            return d;
        },
        py::arg("proof"), py::arg("public_key"),
        "Verify a ZK key-ownership proof.");
}
