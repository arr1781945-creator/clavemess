#pragma once
/**
 * @file anti_fraud.hpp
 * @brief Per-message ML-DSA-65 anti-fraud signing and verification.
 *
 * Every message in Clavemess carries an ML-DSA-65 signature produced by
 * the sender's signing key. Recipients (and the server relay) verify the
 * signature before delivering or processing the message. An invalid
 * signature means the message is fraudulent — it is rejected immediately
 * and the event is logged to the immutable audit trail.
 *
 * Anti-fraud RBAC matrix:
 *   admin           → can send all message types; can revoke keys
 *   verified_user   → can send text, media, files; signature required
 *   unverified_user → can send text only; messages flagged for review
 *   blocked         → cannot send; read-only or fully ejected
 *
 * NOTE: OS-level screenshots cannot be prevented at the server.
 *       Forensic watermarks embedded into every media item allow tracing
 *       of the leak back to the specific user identity. See anti_screenshot.py
 *       for the server-side watermarking pipeline.
 */

#include "secure_memory.hpp"
#include "pqc_engine.hpp"
#include <vector>
#include <string>
#include <cstdint>
#include <chrono>

namespace clavemess {

// ─────────────────────────────────────────────────────────────────────────────
// Message envelope
// ─────────────────────────────────────────────────────────────────────────────

/**
 * @brief A signed message envelope transmitted over the wire.
 *
 * The signature covers (sender_id || recipient_id || timestamp || payload).
 * The server verifies the signature before routing. The recipient also
 * verifies independently (zero-knowledge relay: server sees ciphertext only).
 */
struct SignedMessage {
    std::string          sender_id;        ///< UUID string
    std::string          recipient_id;     ///< UUID string (or channel UUID)
    uint64_t             timestamp_ms;     ///< Unix epoch milliseconds
    std::vector<uint8_t> payload;          ///< AES-256-GCM ciphertext
    std::vector<uint8_t> signature;        ///< ML-DSA-65 signature
    std::string          sender_role;      ///< "admin"|"verified_user"|…
};

/**
 * @brief Result of signature verification.
 */
struct VerificationResult {
    bool        valid;          ///< true = authentic; false = FRAUD DETECTED
    std::string failure_reason; ///< Non-empty when valid == false
};

// ─────────────────────────────────────────────────────────────────────────────
// AntiFraudEngine
// ─────────────────────────────────────────────────────────────────────────────

/**
 * @brief Stateless anti-fraud operations.
 *
 * Uses ML-DSA-65 (SigAlgorithm::ML_DSA_65) for all signing and
 * verification. The algorithm is fixed at this level — per-user algorithm
 * selection applies to other cryptographic operations only.
 */
class AntiFraudEngine {
public:
    // ── Signing ──────────────────────────────────────────────────────────────

    /**
     * @brief Sign a message payload.
     *
     * Constructs the canonical signing input:
     *   input = sender_id || ":" || recipient_id || ":" ||
     *           timestamp_ms (8 bytes BE) || payload
     * then signs with ML-DSA-65.
     *
     * @param secret_key   Sender's ML-DSA-65 secret key.
     * @param sender_id    Sender UUID.
     * @param recipient_id Recipient UUID.
     * @param timestamp_ms Current Unix epoch milliseconds.
     * @param payload      AES-256-GCM encrypted message bytes.
     * @return             Signature bytes.
     */
    static std::vector<uint8_t> sign_message(
        const SecureBuffer& secret_key,
        const std::string& sender_id,
        const std::string& recipient_id,
        uint64_t timestamp_ms,
        const std::vector<uint8_t>& payload);

    /**
     * @brief Build a complete SignedMessage envelope.
     *
     * Convenience wrapper around sign_message that fills the struct.
     *
     * @param secret_key   Sender's signing secret key.
     * @param sender_id    Sender UUID.
     * @param recipient_id Recipient UUID.
     * @param sender_role  RBAC role string.
     * @param payload      Encrypted payload bytes.
     * @return             Fully signed SignedMessage.
     */
    static SignedMessage create_signed_message(
        const SecureBuffer& secret_key,
        const std::string& sender_id,
        const std::string& recipient_id,
        const std::string& sender_role,
        const std::vector<uint8_t>& payload);

    // ── Verification ─────────────────────────────────────────────────────────

    /**
     * @brief Verify a SignedMessage envelope.
     *
     * Reconstructs the canonical signing input from the envelope fields
     * and verifies the ML-DSA-65 signature against the sender's public key.
     *
     * @param sender_public_key  Sender's ML-DSA-65 public key (from DB/cache).
     * @param msg                Signed message envelope to verify.
     * @return                   VerificationResult { valid, failure_reason }.
     */
    static VerificationResult verify_signed_message(
        const std::vector<uint8_t>& sender_public_key,
        const SignedMessage& msg);

    /**
     * @brief Verify raw signature bytes against canonical input.
     *
     * Lower-level function used when you have already built the signing
     * input externally (e.g. for batch verification).
     */
    static bool verify_raw(
        const std::vector<uint8_t>& sender_public_key,
        const std::vector<uint8_t>& signing_input,
        const std::vector<uint8_t>& signature);

    // ── RBAC policy helpers ───────────────────────────────────────────────────

    /**
     * @brief Return true if the given role is permitted to send messages.
     * Blocked users always return false.
     */
    static bool role_can_send(const std::string& role);

    /**
     * @brief Return true if the role may send the specified message type.
     * @param role         RBAC role string.
     * @param message_type "text" | "media" | "file" | "admin_command"
     */
    static bool role_can_send_type(const std::string& role,
                                    const std::string& message_type);

    /**
     * @brief Return true if messages from this role should be flagged
     *        for additional review (unverified_user).
     */
    static bool role_is_flagged(const std::string& role);

    // ── Canonical input builder ───────────────────────────────────────────────

    /**
     * @brief Build the canonical byte string that is signed and verified.
     * Public so that clients can reproduce it independently.
     */
    static std::vector<uint8_t> build_signing_input(
        const std::string& sender_id,
        const std::string& recipient_id,
        uint64_t timestamp_ms,
        const std::vector<uint8_t>& payload);

private:
    AntiFraudEngine() = delete;
};

} // namespace clavemess
