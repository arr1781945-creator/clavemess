/**
 * @file test_anti_fraud.cpp
 * @brief Unit tests for the AntiFraudEngine.
 *
 * Tests ML-DSA-65 message signing/verification and RBAC policy.
 */

#include "anti_fraud.hpp"
#include "pqc_engine.hpp"
#include "secure_memory.hpp"
#include <cassert>
#include <iostream>
#include <string>

using namespace clavemess;

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, name)                                      \
    do {                                                       \
        if (cond) { std::cout << "[PASS] " << name << "\n"; ++g_pass; } \
        else      { std::cerr << "[FAIL] " << name << "\n"; ++g_fail; } \
    } while (0)

// ─────────────────────────────────────────────────────────────────────────────
// Signing and verification
// ─────────────────────────────────────────────────────────────────────────────

void test_sign_verify() {
    auto kp = PQCEngine::sig_keygen(SigAlgorithm::ML_DSA_65);

    std::string sender    = "user-uuid-0001";
    std::string recipient = "user-uuid-0002";
    uint64_t ts           = 1700000000000ULL;
    std::vector<uint8_t> payload = {0xDE, 0xAD, 0xBE, 0xEF};

    auto sig = AntiFraudEngine::sign_message(
        kp.secret_key, sender, recipient, ts, payload);
    CHECK(!sig.empty(), "sign_message returns non-empty signature");

    SignedMessage msg;
    msg.sender_id    = sender;
    msg.recipient_id = recipient;
    msg.timestamp_ms = ts;
    msg.payload      = payload;
    msg.signature    = sig;
    msg.sender_role  = "verified_user";

    auto res = AntiFraudEngine::verify_signed_message(kp.public_key, msg);
    CHECK(res.valid, "verify_signed_message: valid message accepted");
    CHECK(res.failure_reason.empty(), "verify_signed_message: no failure reason on success");
}

void test_tampered_payload() {
    auto kp = PQCEngine::sig_keygen(SigAlgorithm::ML_DSA_65);

    std::vector<uint8_t> payload = {1, 2, 3, 4};
    auto sig = AntiFraudEngine::sign_message(
        kp.secret_key, "A", "B", 12345, payload);

    // Tamper with payload after signing
    payload[0] ^= 0xFF;

    SignedMessage msg;
    msg.sender_id    = "A";
    msg.recipient_id = "B";
    msg.timestamp_ms = 12345;
    msg.payload      = payload;
    msg.signature    = sig;
    msg.sender_role  = "verified_user";

    auto res = AntiFraudEngine::verify_signed_message(kp.public_key, msg);
    CHECK(!res.valid, "tampered payload: fraud detected");
    CHECK(!res.failure_reason.empty(), "tampered payload: failure reason populated");
}

void test_wrong_key() {
    auto kp1 = PQCEngine::sig_keygen(SigAlgorithm::ML_DSA_65);
    auto kp2 = PQCEngine::sig_keygen(SigAlgorithm::ML_DSA_65);

    std::vector<uint8_t> payload = {9, 8, 7};
    auto sig = AntiFraudEngine::sign_message(
        kp1.secret_key, "A", "B", 999, payload);

    SignedMessage msg;
    msg.sender_id    = "A";
    msg.recipient_id = "B";
    msg.timestamp_ms = 999;
    msg.payload      = payload;
    msg.signature    = sig;
    msg.sender_role  = "verified_user";

    // Verify with kp2's public key — should fail
    auto res = AntiFraudEngine::verify_signed_message(kp2.public_key, msg);
    CHECK(!res.valid, "wrong public key: fraud detected");
}

void test_create_signed_message() {
    auto kp = PQCEngine::sig_keygen(SigAlgorithm::ML_DSA_65);
    std::vector<uint8_t> payload = {0xAA, 0xBB};

    auto msg = AntiFraudEngine::create_signed_message(
        kp.secret_key, "sender-1", "recipient-2", "admin", payload);

    CHECK(msg.timestamp_ms > 0, "create_signed_message: timestamp set");
    CHECK(!msg.signature.empty(), "create_signed_message: signature present");
    CHECK(msg.sender_role == "admin", "create_signed_message: role set");

    auto res = AntiFraudEngine::verify_signed_message(kp.public_key, msg);
    CHECK(res.valid, "create_signed_message: verification passes");
}

// ─────────────────────────────────────────────────────────────────────────────
// RBAC policy
// ─────────────────────────────────────────────────────────────────────────────

void test_rbac_policy() {
    CHECK(AntiFraudEngine::role_can_send("admin"),           "admin can send");
    CHECK(AntiFraudEngine::role_can_send("verified_user"),   "verified_user can send");
    CHECK(AntiFraudEngine::role_can_send("unverified_user"), "unverified_user can send");
    CHECK(!AntiFraudEngine::role_can_send("blocked"),        "blocked cannot send");
    CHECK(!AntiFraudEngine::role_can_send("unknown_role"),   "unknown role cannot send");

    // Message type restrictions
    CHECK(AntiFraudEngine::role_can_send_type("admin", "admin_command"),
          "admin can send admin_command");
    CHECK(AntiFraudEngine::role_can_send_type("admin", "media"),
          "admin can send media");
    CHECK(AntiFraudEngine::role_can_send_type("verified_user", "media"),
          "verified_user can send media");
    CHECK(!AntiFraudEngine::role_can_send_type("unverified_user", "media"),
          "unverified_user cannot send media");
    CHECK(AntiFraudEngine::role_can_send_type("unverified_user", "text"),
          "unverified_user can send text");
    CHECK(!AntiFraudEngine::role_can_send_type("blocked", "text"),
          "blocked cannot send text");

    // Flagged
    CHECK(AntiFraudEngine::role_is_flagged("unverified_user"), "unverified flagged");
    CHECK(!AntiFraudEngine::role_is_flagged("verified_user"),  "verified not flagged");
    CHECK(!AntiFraudEngine::role_is_flagged("admin"),          "admin not flagged");
}

void test_blocked_role_rejected() {
    auto kp = PQCEngine::sig_keygen(SigAlgorithm::ML_DSA_65);
    std::vector<uint8_t> payload = {1};
    auto sig = AntiFraudEngine::sign_message(
        kp.secret_key, "A", "B", 1, payload);

    SignedMessage msg;
    msg.sender_id = "A"; msg.recipient_id = "B";
    msg.timestamp_ms = 1; msg.payload = payload;
    msg.signature = sig;
    msg.sender_role = "blocked";

    auto res = AntiFraudEngine::verify_signed_message(kp.public_key, msg);
    CHECK(!res.valid, "blocked role: message rejected at RBAC pre-check");
}

// ─────────────────────────────────────────────────────────────────────────────
// Canonical input consistency
// ─────────────────────────────────────────────────────────────────────────────

void test_canonical_input() {
    std::vector<uint8_t> p = {1, 2};
    auto a = AntiFraudEngine::build_signing_input("S", "R", 100, p);
    auto b = AntiFraudEngine::build_signing_input("S", "R", 100, p);
    bool eq = (a == b);
    CHECK(eq, "build_signing_input is deterministic");

    auto c = AntiFraudEngine::build_signing_input("S", "R", 101, p);
    CHECK(a != c, "different timestamp → different canonical input");

    auto d = AntiFraudEngine::build_signing_input("S2", "R", 100, p);
    CHECK(a != d, "different sender → different canonical input");
}

// ─────────────────────────────────────────────────────────────────────────────
// main
// ─────────────────────────────────────────────────────────────────────────────

int main() {
    std::cout << "=== Anti-Fraud Engine Tests ===\n\n";
    secure_memory_init(131072, 16);

    test_sign_verify();
    test_tampered_payload();
    test_wrong_key();
    test_create_signed_message();
    test_rbac_policy();
    test_blocked_role_rejected();
    test_canonical_input();

    std::cout << "\n=== Results: " << g_pass << " passed, "
              << g_fail << " failed ===\n";
    return g_fail == 0 ? 0 : 1;
}
