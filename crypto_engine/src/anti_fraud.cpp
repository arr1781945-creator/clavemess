/**
 * @file anti_fraud.cpp
 * @brief ML-DSA-65 per-message anti-fraud engine.
 */

#include "anti_fraud.hpp"
#include <stdexcept>
#include <cstring>
#include <chrono>

namespace clavemess {

// ─────────────────────────────────────────────────────────────────────────────
// Canonical signing input
// ─────────────────────────────────────────────────────────────────────────────

std::vector<uint8_t> AntiFraudEngine::build_signing_input(
        const std::string& sender_id,
        const std::string& recipient_id,
        uint64_t timestamp_ms,
        const std::vector<uint8_t>& payload) {
    /**
     * Canonical form (length-prefixed to prevent ambiguity):
     *   [4B sender_id_len][sender_id]
     *   [4B recipient_id_len][recipient_id]
     *   [8B timestamp_ms big-endian]
     *   [4B payload_len][payload]
     */
    std::vector<uint8_t> input;

    auto write_u32 = [&](uint32_t v) {
        input.push_back((v >> 24) & 0xFF);
        input.push_back((v >> 16) & 0xFF);
        input.push_back((v >>  8) & 0xFF);
        input.push_back(v & 0xFF);
    };
    auto write_u64 = [&](uint64_t v) {
        for (int i = 56; i >= 0; i -= 8)
            input.push_back((v >> i) & 0xFF);
    };
    auto write_str = [&](const std::string& s) {
        write_u32(static_cast<uint32_t>(s.size()));
        input.insert(input.end(), s.begin(), s.end());
    };
    auto write_bytes = [&](const std::vector<uint8_t>& b) {
        write_u32(static_cast<uint32_t>(b.size()));
        input.insert(input.end(), b.begin(), b.end());
    };

    write_str(sender_id);
    write_str(recipient_id);
    write_u64(timestamp_ms);
    write_bytes(payload);

    return input;
}

// ─────────────────────────────────────────────────────────────────────────────
// Signing
// ─────────────────────────────────────────────────────────────────────────────

std::vector<uint8_t> AntiFraudEngine::sign_message(
        const SecureBuffer& secret_key,
        const std::string& sender_id,
        const std::string& recipient_id,
        uint64_t timestamp_ms,
        const std::vector<uint8_t>& payload) {

    auto signing_input = build_signing_input(
        sender_id, recipient_id, timestamp_ms, payload);

    return PQCEngine::sig_sign(
        SigAlgorithm::ML_DSA_65, secret_key, signing_input);
}

SignedMessage AntiFraudEngine::create_signed_message(
        const SecureBuffer& secret_key,
        const std::string& sender_id,
        const std::string& recipient_id,
        const std::string& sender_role,
        const std::vector<uint8_t>& payload) {

    uint64_t ts = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()
        ).count()
    );

    SignedMessage msg;
    msg.sender_id    = sender_id;
    msg.recipient_id = recipient_id;
    msg.timestamp_ms = ts;
    msg.payload      = payload;
    msg.sender_role  = sender_role;
    msg.signature    = sign_message(secret_key, sender_id, recipient_id, ts, payload);
    return msg;
}

// ─────────────────────────────────────────────────────────────────────────────
// Verification
// ─────────────────────────────────────────────────────────────────────────────

VerificationResult AntiFraudEngine::verify_signed_message(
        const std::vector<uint8_t>& sender_public_key,
        const SignedMessage& msg) {

    // RBAC pre-check: can this role send at all?
    if (!role_can_send(msg.sender_role)) {
        return { false, "FRAUD: sender role '" + msg.sender_role +
                        "' is not permitted to send messages" };
    }

    auto signing_input = build_signing_input(
        msg.sender_id, msg.recipient_id, msg.timestamp_ms, msg.payload);

    bool ok = verify_raw(sender_public_key, signing_input, msg.signature);
    if (!ok) {
        return { false, "FRAUD: ML-DSA-65 signature verification failed — message rejected" };
    }
    return { true, "" };
}

bool AntiFraudEngine::verify_raw(
        const std::vector<uint8_t>& sender_public_key,
        const std::vector<uint8_t>& signing_input,
        const std::vector<uint8_t>& signature) {

    return PQCEngine::sig_verify(
        SigAlgorithm::ML_DSA_65,
        sender_public_key,
        signing_input,
        signature);
}

// ─────────────────────────────────────────────────────────────────────────────
// RBAC policy
// ─────────────────────────────────────────────────────────────────────────────

bool AntiFraudEngine::role_can_send(const std::string& role) {
    /**
     * Policy matrix:
     *   admin           → yes
     *   verified_user   → yes
     *   unverified_user → yes (with flags)
     *   blocked         → NO
     *   <unknown>       → NO (fail-closed)
     */
    if (role == "admin")           return true;
    if (role == "verified_user")   return true;
    if (role == "unverified_user") return true;
    return false; // blocked or unknown
}

bool AntiFraudEngine::role_can_send_type(const std::string& role,
                                          const std::string& message_type) {
    /**
     * Message type permissions:
     *   admin           → text, media, file, admin_command
     *   verified_user   → text, media, file
     *   unverified_user → text only
     *   blocked         → nothing
     */
    if (role == "blocked") return false;

    if (role == "admin") return true; // admin can send any type

    if (role == "verified_user") {
        return message_type == "text" ||
               message_type == "media" ||
               message_type == "file";
    }
    if (role == "unverified_user") {
        return message_type == "text";
    }
    return false; // fail-closed for unknown roles
}

bool AntiFraudEngine::role_is_flagged(const std::string& role) {
    return role == "unverified_user";
}

} // namespace clavemess
