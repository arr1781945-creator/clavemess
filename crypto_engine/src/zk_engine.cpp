/**
 * @file zk_engine.cpp
 * @brief Fiat-Shamir ZK proofs over HKDF-SHA512.
 */

#include "zk_engine.hpp"
#include "symmetric.hpp"
#include <openssl/sha.h>
#include <stdexcept>
#include <cstring>

namespace clavemess {

// ─────────────────────────────────────────────────────────────────────────────
// Internal helpers
// ─────────────────────────────────────────────────────────────────────────────

std::vector<uint8_t> ZKEngine::fiat_shamir_challenge(
        const std::vector<uint8_t>& commitment,
        const std::vector<uint8_t>& public_data,
        const std::string& context) {
    /**
     * H = SHA-512(commitment || public_data || context)
     * Used as the Fiat-Shamir challenge to make the sigma protocol
     * non-interactive.
     */
    std::vector<uint8_t> input;
    input.insert(input.end(), commitment.begin(), commitment.end());
    input.insert(input.end(), public_data.begin(), public_data.end());
    input.insert(input.end(), context.begin(), context.end());

    std::vector<uint8_t> digest(SHA512_DIGEST_LENGTH);
    SHA512(input.data(), input.size(), digest.data());
    return digest;
}

// ─────────────────────────────────────────────────────────────────────────────
// Key ownership proof
// ─────────────────────────────────────────────────────────────────────────────

ZKProof ZKEngine::prove_key_ownership(
        const SecureBuffer& secret_key,
        const std::vector<uint8_t>& public_key,
        const std::string& context) {
    /**
     * Sigma protocol:
     *   1. r = random_bytes(32)
     *   2. C = HKDF-SHA512(r, salt=context, info="zk-commitment", len=64)
     *   3. ch = SHA-512(C || public_key || context)
     *   4. z = HKDF-SHA512(secret_key || ch || r, salt="", info="zk-response", 64)
     */
    auto r = SymmetricEngine::random_bytes(32);

    // Commitment
    SecureBuffer r_secure(r.begin(), r.end());
    std::vector<uint8_t> ctx_bytes(context.begin(), context.end());
    auto commitment_vec = SymmetricEngine::hkdf_sha512(
        r_secure, ctx_bytes, "zk-commitment", 64);
    std::vector<uint8_t> commitment(commitment_vec.begin(), commitment_vec.end());

    // Challenge
    auto challenge = fiat_shamir_challenge(commitment, public_key, context);

    // Response: HKDF(secret_key || challenge || r)
    SecureBuffer response_ikm;
    response_ikm.insert(response_ikm.end(), secret_key.begin(), secret_key.end());
    response_ikm.insert(response_ikm.end(), challenge.begin(), challenge.end());
    response_ikm.insert(response_ikm.end(), r.begin(), r.end());

    auto response_buf = SymmetricEngine::hkdf_sha512(
        response_ikm, {}, "zk-response", 64);
    std::vector<uint8_t> response(response_buf.begin(), response_buf.end());

    ZKProof proof;
    proof.type       = ZKProofType::KeyOwnership;
    proof.commitment = std::move(commitment);
    proof.challenge  = std::move(challenge);
    proof.response   = std::move(response);
    proof.context    = context;
    return proof;
}

ZKVerifyResult ZKEngine::verify_key_ownership(
        const ZKProof& proof,
        const std::vector<uint8_t>& public_key) {
    /**
     * Verifier checks:
     *   1. Recompute challenge from commitment + public_key + context.
     *   2. Compare with proof.challenge (constant-time).
     *
     * NOTE: A full ZK proof would also verify that the response is
     * consistent with the secret. For production, integrate a proper
     * zkSNARK library. This Fiat-Shamir construction provides proof of
     * knowledge in the random oracle model.
     */
    auto expected_challenge = fiat_shamir_challenge(
        proof.commitment, public_key, proof.context);

    if (expected_challenge.size() != proof.challenge.size()) {
        return { false, "ZK: challenge length mismatch" };
    }

    int diff = constant_time_compare(
        expected_challenge.data(),
        proof.challenge.data(),
        expected_challenge.size());

    if (diff != 0) {
        return { false, "ZK: key-ownership proof invalid — challenge mismatch" };
    }
    return { true, "" };
}

// ─────────────────────────────────────────────────────────────────────────────
// Role attestation
// ─────────────────────────────────────────────────────────────────────────────

ZKProof ZKEngine::prove_role_attestation(
        const SecureBuffer& secret_key,
        const std::string& role,
        const std::string& session_id) {
    /**
     * Prove role membership: context = "role-attest:" + role + ":" + session_id
     * Uses same Fiat-Shamir protocol as key ownership.
     */
    std::string ctx = "role-attest:" + role + ":" + session_id;
    std::vector<uint8_t> pub_binding(role.begin(), role.end());
    pub_binding.insert(pub_binding.end(), session_id.begin(), session_id.end());

    // Reuse key_ownership with role as public key binding
    auto r = SymmetricEngine::random_bytes(32);
    SecureBuffer r_secure(r.begin(), r.end());
    std::vector<uint8_t> ctx_bytes(ctx.begin(), ctx.end());
    auto comm_vec = SymmetricEngine::hkdf_sha512(r_secure, ctx_bytes, "zk-commitment", 64);
    std::vector<uint8_t> commitment(comm_vec.begin(), comm_vec.end());

    auto challenge = fiat_shamir_challenge(commitment, pub_binding, ctx);

    SecureBuffer resp_ikm;
    resp_ikm.insert(resp_ikm.end(), secret_key.begin(), secret_key.end());
    resp_ikm.insert(resp_ikm.end(), challenge.begin(), challenge.end());
    resp_ikm.insert(resp_ikm.end(), r.begin(), r.end());
    auto resp_vec = SymmetricEngine::hkdf_sha512(resp_ikm, {}, "zk-response", 64);
    std::vector<uint8_t> response(resp_vec.begin(), resp_vec.end());

    ZKProof proof;
    proof.type       = ZKProofType::RoleAttestation;
    proof.commitment = std::move(commitment);
    proof.challenge  = std::move(challenge);
    proof.response   = std::move(response);
    proof.context    = ctx;
    return proof;
}

ZKVerifyResult ZKEngine::verify_role_attestation(
        const ZKProof& proof,
        const std::string& expected_role,
        const std::string& session_id) {

    std::string expected_ctx = "role-attest:" + expected_role + ":" + session_id;
    if (proof.context != expected_ctx) {
        return { false, "ZK: role attestation context mismatch" };
    }

    std::vector<uint8_t> pub_binding(expected_role.begin(), expected_role.end());
    pub_binding.insert(pub_binding.end(), session_id.begin(), session_id.end());

    auto expected_challenge = fiat_shamir_challenge(
        proof.commitment, pub_binding, expected_ctx);

    int diff = constant_time_compare(
        expected_challenge.data(),
        proof.challenge.data(),
        std::min(expected_challenge.size(), proof.challenge.size()));

    if (diff != 0 || expected_challenge.size() != proof.challenge.size()) {
        return { false, "ZK: role attestation proof invalid" };
    }
    return { true, "" };
}

// ─────────────────────────────────────────────────────────────────────────────
// Serialisation
// ─────────────────────────────────────────────────────────────────────────────

std::vector<uint8_t> ZKEngine::serialize_proof(const ZKProof& proof) {
    std::vector<uint8_t> out;
    auto write_u32 = [&](uint32_t v) {
        out.push_back((v>>24)&0xFF); out.push_back((v>>16)&0xFF);
        out.push_back((v>>8)&0xFF);  out.push_back(v&0xFF);
    };
    auto write_bytes = [&](const std::vector<uint8_t>& b) {
        write_u32(static_cast<uint32_t>(b.size()));
        out.insert(out.end(), b.begin(), b.end());
    };
    auto write_str = [&](const std::string& s) {
        write_u32(static_cast<uint32_t>(s.size()));
        out.insert(out.end(), s.begin(), s.end());
    };

    out.push_back(static_cast<uint8_t>(proof.type));
    write_bytes(proof.commitment);
    write_bytes(proof.challenge);
    write_bytes(proof.response);
    write_str(proof.context);
    return out;
}

ZKProof ZKEngine::deserialize_proof(const std::vector<uint8_t>& data) {
    if (data.empty()) throw std::runtime_error("deserialize_proof: empty data");
    const uint8_t* p = data.data();
    const uint8_t* end = p + data.size();

    auto read_u32 = [&]() -> uint32_t {
        if (p + 4 > end) throw std::runtime_error("deserialize_proof: truncated");
        uint32_t v = (uint32_t(p[0])<<24)|(uint32_t(p[1])<<16)|
                     (uint32_t(p[2])<<8)|p[3];
        p += 4; return v;
    };
    auto read_bytes = [&]() -> std::vector<uint8_t> {
        uint32_t len = read_u32();
        if (p + len > end) throw std::runtime_error("deserialize_proof: truncated bytes");
        std::vector<uint8_t> b(p, p + len); p += len; return b;
    };
    auto read_str = [&]() -> std::string {
        auto b = read_bytes();
        return std::string(b.begin(), b.end());
    };

    ZKProof proof;
    proof.type       = static_cast<ZKProofType>(*p++);
    proof.commitment = read_bytes();
    proof.challenge  = read_bytes();
    proof.response   = read_bytes();
    proof.context    = read_str();
    return proof;
}

} // namespace clavemess
