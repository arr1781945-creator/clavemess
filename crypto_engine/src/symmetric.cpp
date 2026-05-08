/**
 * @file symmetric.cpp
 * @brief AES-256-GCM, ChaCha20-Poly1305, and HKDF-SHA512 via OpenSSL 3.x EVP.
 */

#include "symmetric.hpp"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/core_names.h>
#include <stdexcept>
#include <cstring>

namespace clavemess {

// ─────────────────────────────────────────────────────────────────────────────
// RNG
// ─────────────────────────────────────────────────────────────────────────────

std::vector<uint8_t> SymmetricEngine::random_bytes(std::size_t length) {
    /**
     * RAND_bytes returns 1 on success. The PRNG is automatically seeded
     * from OS entropy (/dev/urandom, getrandom) by OpenSSL 3.x.
     */
    std::vector<uint8_t> buf(length);
    if (RAND_bytes(buf.data(), static_cast<int>(length)) != 1) {
        throw std::runtime_error("RAND_bytes failed — PRNG not seeded");
    }
    return buf;
}

// ─────────────────────────────────────────────────────────────────────────────
// AES-256-GCM
// ─────────────────────────────────────────────────────────────────────────────

AES256GCMResult SymmetricEngine::aes256gcm_encrypt(
        const SecureBuffer& key,
        const std::vector<uint8_t>& plaintext,
        const std::vector<uint8_t>& aad) {

    if (key.size() != AES256GCM_KEY_LEN) {
        throw std::runtime_error("aes256gcm_encrypt: key must be 32 bytes");
    }

    AES256GCMResult result;
    result.nonce = random_bytes(AES256GCM_NONCE_LEN);
    result.ciphertext.resize(plaintext.size());
    result.tag.resize(AES256GCM_TAG_LEN);

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw std::runtime_error("EVP_CIPHER_CTX_new failed");

    auto cleanup = [&]() { EVP_CIPHER_CTX_free(ctx); };

    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) {
        cleanup(); throw std::runtime_error("EVP_EncryptInit_ex (cipher) failed");
    }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN,
                             AES256GCM_NONCE_LEN, nullptr) != 1) {
        cleanup(); throw std::runtime_error("EVP_CTRL_GCM_SET_IVLEN failed");
    }
    if (EVP_EncryptInit_ex(ctx, nullptr, nullptr,
                            key.data(), result.nonce.data()) != 1) {
        cleanup(); throw std::runtime_error("EVP_EncryptInit_ex (key/iv) failed");
    }
    if (!aad.empty()) {
        int outl = 0;
        if (EVP_EncryptUpdate(ctx, nullptr, &outl,
                               aad.data(), static_cast<int>(aad.size())) != 1) {
            cleanup(); throw std::runtime_error("EVP_EncryptUpdate (AAD) failed");
        }
    }

    int outl = 0;
    if (!plaintext.empty()) {
        if (EVP_EncryptUpdate(ctx, result.ciphertext.data(), &outl,
                               plaintext.data(),
                               static_cast<int>(plaintext.size())) != 1) {
            cleanup(); throw std::runtime_error("EVP_EncryptUpdate (data) failed");
        }
    }

    int finl = 0;
    if (EVP_EncryptFinal_ex(ctx, result.ciphertext.data() + outl, &finl) != 1) {
        cleanup(); throw std::runtime_error("EVP_EncryptFinal_ex failed");
    }

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG,
                             AES256GCM_TAG_LEN, result.tag.data()) != 1) {
        cleanup(); throw std::runtime_error("EVP_CTRL_GCM_GET_TAG failed");
    }

    cleanup();
    return result;
}

SecureBuffer SymmetricEngine::aes256gcm_decrypt(
        const SecureBuffer& key,
        const std::vector<uint8_t>& nonce,
        const std::vector<uint8_t>& ciphertext,
        const std::vector<uint8_t>& tag,
        const std::vector<uint8_t>& aad) {

    if (key.size() != AES256GCM_KEY_LEN)
        throw std::runtime_error("aes256gcm_decrypt: key must be 32 bytes");
    if (nonce.size() != AES256GCM_NONCE_LEN)
        throw std::runtime_error("aes256gcm_decrypt: nonce must be 12 bytes");
    if (tag.size() != AES256GCM_TAG_LEN)
        throw std::runtime_error("aes256gcm_decrypt: tag must be 16 bytes");

    SecureBuffer plaintext(ciphertext.size());

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw std::runtime_error("EVP_CIPHER_CTX_new failed");
    auto cleanup = [&]() { EVP_CIPHER_CTX_free(ctx); };

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) {
        cleanup(); throw std::runtime_error("EVP_DecryptInit_ex (cipher) failed");
    }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN,
                             AES256GCM_NONCE_LEN, nullptr) != 1) {
        cleanup(); throw std::runtime_error("EVP_CTRL_GCM_SET_IVLEN failed");
    }
    if (EVP_DecryptInit_ex(ctx, nullptr, nullptr,
                            key.data(), nonce.data()) != 1) {
        cleanup(); throw std::runtime_error("EVP_DecryptInit_ex (key/iv) failed");
    }

    // Set expected tag before decryption
    std::vector<uint8_t> tag_copy(tag); // EVP_CTRL needs non-const
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG,
                             AES256GCM_TAG_LEN, tag_copy.data()) != 1) {
        cleanup(); throw std::runtime_error("EVP_CTRL_GCM_SET_TAG failed");
    }

    if (!aad.empty()) {
        int outl = 0;
        if (EVP_DecryptUpdate(ctx, nullptr, &outl,
                               aad.data(), static_cast<int>(aad.size())) != 1) {
            cleanup(); throw std::runtime_error("EVP_DecryptUpdate (AAD) failed");
        }
    }

    int outl = 0;
    if (!ciphertext.empty()) {
        if (EVP_DecryptUpdate(ctx, plaintext.data(), &outl,
                               ciphertext.data(),
                               static_cast<int>(ciphertext.size())) != 1) {
            cleanup(); throw std::runtime_error("EVP_DecryptUpdate (data) failed");
        }
    }

    int finl = 0;
    int rc = EVP_DecryptFinal_ex(ctx, plaintext.data() + outl, &finl);
    cleanup();

    if (rc != 1) {
        // Authentication failure — zero output buffer before throwing
        secure_zero(plaintext.data(), plaintext.size());
        throw std::runtime_error("AES-256-GCM authentication failed — message tampered");
    }
    return plaintext;
}

// ─────────────────────────────────────────────────────────────────────────────
// ChaCha20-Poly1305
// ─────────────────────────────────────────────────────────────────────────────

ChaChaResult SymmetricEngine::chacha20poly1305_encrypt(
        const SecureBuffer& key,
        const std::vector<uint8_t>& plaintext,
        const std::vector<uint8_t>& aad) {

    if (key.size() != CHACHA_KEY_LEN)
        throw std::runtime_error("chacha20poly1305_encrypt: key must be 32 bytes");

    ChaChaResult result;
    result.nonce = random_bytes(CHACHA_NONCE_LEN);
    result.ciphertext.resize(plaintext.size());
    result.tag.resize(CHACHA_TAG_LEN);

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw std::runtime_error("EVP_CIPHER_CTX_new failed");
    auto cleanup = [&]() { EVP_CIPHER_CTX_free(ctx); };

    if (EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(),
                            nullptr, nullptr, nullptr) != 1) {
        cleanup(); throw std::runtime_error("chacha20poly1305: EncryptInit failed");
    }
    if (EVP_EncryptInit_ex(ctx, nullptr, nullptr,
                            key.data(), result.nonce.data()) != 1) {
        cleanup(); throw std::runtime_error("chacha20poly1305: EncryptInit key/iv failed");
    }

    int outl = 0;
    if (!aad.empty()) {
        EVP_EncryptUpdate(ctx, nullptr, &outl,
                          aad.data(), static_cast<int>(aad.size()));
    }
    if (!plaintext.empty()) {
        EVP_EncryptUpdate(ctx, result.ciphertext.data(), &outl,
                          plaintext.data(), static_cast<int>(plaintext.size()));
    }
    int finl = 0;
    EVP_EncryptFinal_ex(ctx, result.ciphertext.data() + outl, &finl);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, CHACHA_TAG_LEN, result.tag.data());

    cleanup();
    return result;
}

SecureBuffer SymmetricEngine::chacha20poly1305_decrypt(
        const SecureBuffer& key,
        const std::vector<uint8_t>& nonce,
        const std::vector<uint8_t>& ciphertext,
        const std::vector<uint8_t>& tag,
        const std::vector<uint8_t>& aad) {

    if (key.size() != CHACHA_KEY_LEN)
        throw std::runtime_error("chacha20poly1305_decrypt: key must be 32 bytes");

    SecureBuffer plaintext(ciphertext.size());
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw std::runtime_error("EVP_CIPHER_CTX_new failed");
    auto cleanup = [&]() { EVP_CIPHER_CTX_free(ctx); };

    EVP_DecryptInit_ex(ctx, EVP_chacha20_poly1305(), nullptr, nullptr, nullptr);
    EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce.data());

    std::vector<uint8_t> tag_copy(tag);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, CHACHA_TAG_LEN, tag_copy.data());

    int outl = 0;
    if (!aad.empty()) {
        EVP_DecryptUpdate(ctx, nullptr, &outl,
                          aad.data(), static_cast<int>(aad.size()));
    }
    if (!ciphertext.empty()) {
        EVP_DecryptUpdate(ctx, plaintext.data(), &outl,
                          ciphertext.data(), static_cast<int>(ciphertext.size()));
    }
    int finl = 0;
    int rc = EVP_DecryptFinal_ex(ctx, plaintext.data() + outl, &finl);
    cleanup();

    if (rc != 1) {
        secure_zero(plaintext.data(), plaintext.size());
        throw std::runtime_error("ChaCha20-Poly1305 authentication failed");
    }
    return plaintext;
}

// ─────────────────────────────────────────────────────────────────────────────
// HKDF-SHA512
// ─────────────────────────────────────────────────────────────────────────────

SecureBuffer SymmetricEngine::hkdf_sha512(
        const SecureBuffer& ikm,
        const std::vector<uint8_t>& salt,
        const std::string& info,
        std::size_t length) {

    if (length == 0 || length > HKDF_SHA512_LEN * 255) {
        throw std::runtime_error("hkdf_sha512: invalid output length");
    }

    SecureBuffer okm(length);

    EVP_KDF* kdf = EVP_KDF_fetch(nullptr, "HKDF", nullptr);
    if (!kdf) throw std::runtime_error("EVP_KDF_fetch(HKDF) failed");

    EVP_KDF_CTX* kctx = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf);
    if (!kctx) throw std::runtime_error("EVP_KDF_CTX_new failed");

    OSSL_PARAM params[6];
    int param_idx = 0;

    const char* digest = "SHA512";
    params[param_idx++] = OSSL_PARAM_construct_utf8_string(
        OSSL_KDF_PARAM_DIGEST, const_cast<char*>(digest), 0);
    params[param_idx++] = OSSL_PARAM_construct_octet_string(
        OSSL_KDF_PARAM_KEY,
        const_cast<uint8_t*>(ikm.data()), ikm.size());
    if (!salt.empty()) {
        params[param_idx++] = OSSL_PARAM_construct_octet_string(
            OSSL_KDF_PARAM_SALT,
            const_cast<uint8_t*>(salt.data()), salt.size());
    }
    if (!info.empty()) {
        params[param_idx++] = OSSL_PARAM_construct_octet_string(
            OSSL_KDF_PARAM_INFO,
            const_cast<char*>(info.data()), info.size());
    }
    params[param_idx] = OSSL_PARAM_END;

    int rc = EVP_KDF_derive(kctx, okm.data(), length, params);
    EVP_KDF_CTX_free(kctx);

    if (rc != 1) {
        throw std::runtime_error("HKDF-SHA512 derivation failed");
    }
    return okm;
}

} // namespace clavemess
