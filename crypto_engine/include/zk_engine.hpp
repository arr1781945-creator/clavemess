#pragma once
/**
 * @file zk_engine.hpp
 * @brief Zero-knowledge proof abstraction layer.
 *
 * The Clavemess ZK layer allows a sender to prove properties about their
 * encrypted message (e.g. "this message is from a verified user") without
 * revealing plaintext to the server relay.
 *
 * Current implementation: Fiat-Shamir transform over ML-DSA-65 key
 * commitment, yielding a simple zero-knowledge proof of key ownership.
 * More advanced zkSNARK integration (e.g. via libsnark or bellman) can be
 * plugged in by extending ZKProofType.
 *
 * The server is a zero-knowledge relay: it routes encrypted messages and
 * verifies proofs, but never has access to plaintext content.
 */

#include "secure_memory.hpp"
#include <vector>
#include <string>
#include <cstdint>

namespace clavemess {

/**
 * @brief Type tag for the proof system in use.
 */
enum class ZKProofType {
    KeyOwnership,   ///< Prove knowledge of signing secret key (Fiat-Shamir)
    RoleAttestation,///< Prove role membership without revealing identity
};

/**
 * @brief A zero-knowledge proof bundle.
 */
struct ZKProof {
    ZKProofType          type;
    std::vector<uint8_t> commitment;  ///< Commitment to secret (public)
    std::vector<uint8_t> challenge;   ///< Fiat-Shamir challenge (SHA-512)
    std::vector<uint8_t> response;    ///< Prover's response
    std::string          context;     ///< Binding context string
};

/**
 * @brief Verification result.
 */
struct ZKVerifyResult {
    bool        valid;
    std::string failure_reason;
};

/**
 * @brief Stateless zero-knowledge proof engine.
 *
 * Implements a Sigma protocol (commit → challenge → respond) using
 * HKDF-SHA512 for the Fiat-Shamir transform and ML-DSA-65 for
 * commitment generation.
 */
class ZKEngine {
public:
    /**
     * @brief Generate a zero-knowledge proof of signing key ownership.
     *
     * Proves that the prover knows the secret key corresponding to a
     * known public key, without revealing the secret key.
     *
     * Protocol:
     *   1. Generate random nonce r (32 bytes).
     *   2. Commitment C = HKDF-SHA512(r || context).
     *   3. Challenge ch = HKDF-SHA512(C || public_key || context).
     *   4. Response z = HKDF-SHA512(secret_key || ch || r).
     *
     * @param secret_key  Prover's ML-DSA-65 secret key.
     * @param public_key  Corresponding public key (bound in proof).
     * @param context     Binding string (e.g. "session-id:uuid").
     * @return            ZKProof bundle.
     */
    static ZKProof prove_key_ownership(
        const SecureBuffer& secret_key,
        const std::vector<uint8_t>& public_key,
        const std::string& context);

    /**
     * @brief Verify a key-ownership ZK proof.
     *
     * @param proof       The ZKProof bundle from the prover.
     * @param public_key  Claimed public key of the prover.
     * @return            ZKVerifyResult { valid, failure_reason }.
     */
    static ZKVerifyResult verify_key_ownership(
        const ZKProof& proof,
        const std::vector<uint8_t>& public_key);

    /**
     * @brief Generate a role-attestation proof.
     *
     * Proves that the sender's identity is in a given role set without
     * revealing which specific identity they have.
     *
     * @param secret_key  Sender's signing key.
     * @param role        Role string to attest.
     * @param session_id  Session binding.
     * @return            ZKProof.
     */
    static ZKProof prove_role_attestation(
        const SecureBuffer& secret_key,
        const std::string& role,
        const std::string& session_id);

    /**
     * @brief Verify a role-attestation proof.
     */
    static ZKVerifyResult verify_role_attestation(
        const ZKProof& proof,
        const std::string& expected_role,
        const std::string& session_id);

    /**
     * @brief Serialise a ZKProof to bytes.
     */
    static std::vector<uint8_t> serialize_proof(const ZKProof& proof);

    /**
     * @brief Deserialise a ZKProof from bytes.
     */
    static ZKProof deserialize_proof(const std::vector<uint8_t>& data);

private:
    ZKEngine() = delete;

    /**
     * @brief Compute Fiat-Shamir challenge hash.
     * H = SHA-512(commitment || public_data || context)
     */
    static std::vector<uint8_t> fiat_shamir_challenge(
        const std::vector<uint8_t>& commitment,
        const std::vector<uint8_t>& public_data,
        const std::string& context);
};

} // namespace clavemess
