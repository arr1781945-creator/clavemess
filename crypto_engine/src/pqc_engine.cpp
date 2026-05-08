/**
 * @file pqc_engine.cpp
 * @brief liboqs 0.15.0 KEM and signature implementation.
 */

#include "pqc_engine.hpp"
#include <stdexcept>
#include <cstring>
#include <oqs/oqs.h>

namespace clavemess {

// ─────────────────────────────────────────────────────────────────────────────
// Algorithm name maps
// ─────────────────────────────────────────────────────────────────────────────

const char* PQCEngine::kem_algo_name(KEMAlgorithm algo) {
    switch (algo) {
        case KEMAlgorithm::ML_KEM_512:              return OQS_KEM_alg_ml_kem_512;
        case KEMAlgorithm::ML_KEM_768:              return OQS_KEM_alg_ml_kem_768;
        case KEMAlgorithm::ML_KEM_1024:             return OQS_KEM_alg_ml_kem_1024;
        case KEMAlgorithm::FrodoKEM_640_AES:        return OQS_KEM_alg_frodokem_640_aes;
        case KEMAlgorithm::FrodoKEM_976_AES:        return OQS_KEM_alg_frodokem_976_aes;
        case KEMAlgorithm::FrodoKEM_1344_AES:       return OQS_KEM_alg_frodokem_1344_aes;
        case KEMAlgorithm::eFrodoKEM_640_AES:       return OQS_KEM_alg_frodokem_640_aes; // efrodo uses same strings in older liboqs; map accordingly
        case KEMAlgorithm::eFrodoKEM_976_AES:       return OQS_KEM_alg_frodokem_976_aes;
        case KEMAlgorithm::eFrodoKEM_1344_AES:      return OQS_KEM_alg_frodokem_1344_aes;
        case KEMAlgorithm::BIKE_L1:                 return OQS_KEM_alg_bike_l1;
        case KEMAlgorithm::BIKE_L3:                 return OQS_KEM_alg_bike_l3;
        case KEMAlgorithm::BIKE_L5:                 return OQS_KEM_alg_bike_l5;
        case KEMAlgorithm::HQC_128:                 return OQS_KEM_alg_hqc_128;
        case KEMAlgorithm::HQC_192:                 return OQS_KEM_alg_hqc_192;
        case KEMAlgorithm::HQC_256:                 return OQS_KEM_alg_hqc_256;
        case KEMAlgorithm::ClassicMcEliece_348864:  return OQS_KEM_alg_classic_mceliece_348864;
        case KEMAlgorithm::ClassicMcEliece_460896:  return OQS_KEM_alg_classic_mceliece_460896;
        case KEMAlgorithm::ClassicMcEliece_6688128: return OQS_KEM_alg_classic_mceliece_6688128;
        default: throw std::runtime_error("Unknown KEM algorithm");
    }
}

const char* PQCEngine::sig_algo_name(SigAlgorithm algo) {
    switch (algo) {
        case SigAlgorithm::ML_DSA_44:            return OQS_SIG_alg_ml_dsa_44;
        case SigAlgorithm::ML_DSA_65:            return OQS_SIG_alg_ml_dsa_65;
        case SigAlgorithm::ML_DSA_87:            return OQS_SIG_alg_ml_dsa_87;
        case SigAlgorithm::Falcon_512:           return OQS_SIG_alg_falcon_512;
        case SigAlgorithm::Falcon_1024:          return OQS_SIG_alg_falcon_1024;
        case SigAlgorithm::SLH_DSA_SHA2_128f:    return OQS_SIG_alg_slh_dsa_sha2_128f;
        case SigAlgorithm::SLH_DSA_SHA2_192f:    return OQS_SIG_alg_slh_dsa_sha2_192f;
        case SigAlgorithm::SLH_DSA_SHA2_256f:    return OQS_SIG_alg_slh_dsa_sha2_256f;
        case SigAlgorithm::MAYO_1:               return OQS_SIG_alg_mayo_1;
        case SigAlgorithm::MAYO_2:               return OQS_SIG_alg_mayo_2;
        case SigAlgorithm::MAYO_3:               return OQS_SIG_alg_mayo_3;
        case SigAlgorithm::MAYO_5:               return OQS_SIG_alg_mayo_5;
        case SigAlgorithm::CROSS_R_SDP_1_fast:   return OQS_SIG_alg_cross_rsdp_128_fast;
        case SigAlgorithm::OV_Is:                return OQS_SIG_alg_uov_ov_is;
        case SigAlgorithm::SNOVA_24_5_4:         return OQS_SIG_alg_snova_24_5_4;
        default: throw std::runtime_error("Unknown signature algorithm");
    }
}

bool PQCEngine::kem_is_enabled(KEMAlgorithm algo) {
    return OQS_KEM_alg_is_enabled(kem_algo_name(algo)) == OQS_SUCCESS;
}

bool PQCEngine::sig_is_enabled(SigAlgorithm algo) {
    return OQS_SIG_alg_is_enabled(sig_algo_name(algo)) == OQS_SUCCESS;
}

// ─────────────────────────────────────────────────────────────────────────────
// KEM operations
// ─────────────────────────────────────────────────────────────────────────────

KEMKeyPair PQCEngine::kem_keygen(KEMAlgorithm algo) {
    /**
     * Allocate a liboqs KEM context, generate a keypair, copy into
     * SecureBuffer, then free the context. The secret key buffer is
     * automatically zeroed when KEMKeyPair is destroyed.
     */
    const char* name = kem_algo_name(algo);
    OQS_KEM* kem = OQS_KEM_new(name);
    if (!kem) {
        throw std::runtime_error(
            std::string("OQS_KEM_new failed for ") + name);
    }

    KEMKeyPair kp;
    kp.algorithm = algo;
    kp.public_key.resize(kem->length_public_key);
    kp.secret_key.resize(kem->length_secret_key);

    OQS_STATUS rc = OQS_KEM_keypair(kem,
        kp.public_key.data(),
        kp.secret_key.data());

    OQS_KEM_free(kem);

    if (rc != OQS_SUCCESS) {
        throw std::runtime_error(
            std::string("OQS_KEM_keypair failed for ") + name);
    }
    return kp;
}

KEMEncapResult PQCEngine::kem_encapsulate(KEMAlgorithm algo,
                                            const std::vector<uint8_t>& public_key) {
    const char* name = kem_algo_name(algo);
    OQS_KEM* kem = OQS_KEM_new(name);
    if (!kem) throw std::runtime_error(std::string("OQS_KEM_new failed for ") + name);

    if (public_key.size() != kem->length_public_key) {
        OQS_KEM_free(kem);
        throw std::runtime_error("kem_encapsulate: public key length mismatch");
    }

    KEMEncapResult result;
    result.ciphertext.resize(kem->length_ciphertext);
    result.shared_secret.resize(kem->length_shared_secret);

    OQS_STATUS rc = OQS_KEM_encaps(kem,
        result.ciphertext.data(),
        result.shared_secret.data(),
        public_key.data());

    OQS_KEM_free(kem);

    if (rc != OQS_SUCCESS) {
        throw std::runtime_error(std::string("OQS_KEM_encaps failed for ") + name);
    }
    return result;
}

SecureBuffer PQCEngine::kem_decapsulate(KEMAlgorithm algo,
                                         const SecureBuffer& secret_key,
                                         const std::vector<uint8_t>& ciphertext) {
    const char* name = kem_algo_name(algo);
    OQS_KEM* kem = OQS_KEM_new(name);
    if (!kem) throw std::runtime_error(std::string("OQS_KEM_new failed for ") + name);

    if (secret_key.size() != kem->length_secret_key) {
        OQS_KEM_free(kem);
        throw std::runtime_error("kem_decapsulate: secret key length mismatch");
    }
    if (ciphertext.size() != kem->length_ciphertext) {
        OQS_KEM_free(kem);
        throw std::runtime_error("kem_decapsulate: ciphertext length mismatch");
    }

    SecureBuffer shared_secret(kem->length_shared_secret);

    OQS_STATUS rc = OQS_KEM_decaps(kem,
        shared_secret.data(),
        ciphertext.data(),
        secret_key.data());

    OQS_KEM_free(kem);

    if (rc != OQS_SUCCESS) {
        throw std::runtime_error(std::string("OQS_KEM_decaps failed for ") + name);
    }
    return shared_secret;
}

// ─────────────────────────────────────────────────────────────────────────────
// Signature operations
// ─────────────────────────────────────────────────────────────────────────────

SigKeyPair PQCEngine::sig_keygen(SigAlgorithm algo) {
    const char* name = sig_algo_name(algo);
    OQS_SIG* sig = OQS_SIG_new(name);
    if (!sig) throw std::runtime_error(std::string("OQS_SIG_new failed for ") + name);

    SigKeyPair kp;
    kp.algorithm = algo;
    kp.public_key.resize(sig->length_public_key);
    kp.secret_key.resize(sig->length_secret_key);

    OQS_STATUS rc = OQS_SIG_keypair(sig,
        kp.public_key.data(),
        kp.secret_key.data());

    OQS_SIG_free(sig);

    if (rc != OQS_SUCCESS) {
        throw std::runtime_error(std::string("OQS_SIG_keypair failed for ") + name);
    }
    return kp;
}

std::vector<uint8_t> PQCEngine::sig_sign(
        SigAlgorithm algo,
        const SecureBuffer& secret_key,
        const std::vector<uint8_t>& message) {

    const char* name = sig_algo_name(algo);
    OQS_SIG* sig = OQS_SIG_new(name);
    if (!sig) throw std::runtime_error(std::string("OQS_SIG_new failed for ") + name);

    std::vector<uint8_t> signature(sig->length_signature);
    std::size_t sig_len = 0;

    OQS_STATUS rc = OQS_SIG_sign(sig,
        signature.data(), &sig_len,
        message.data(), message.size(),
        secret_key.data());

    OQS_SIG_free(sig);

    if (rc != OQS_SUCCESS) {
        throw std::runtime_error(std::string("OQS_SIG_sign failed for ") + name);
    }
    signature.resize(sig_len);
    return signature;
}

bool PQCEngine::sig_verify(
        SigAlgorithm algo,
        const std::vector<uint8_t>& public_key,
        const std::vector<uint8_t>& message,
        const std::vector<uint8_t>& signature) {

    const char* name = sig_algo_name(algo);
    OQS_SIG* sig = OQS_SIG_new(name);
    if (!sig) throw std::runtime_error(std::string("OQS_SIG_new failed for ") + name);

    OQS_STATUS rc = OQS_SIG_verify(sig,
        message.data(), message.size(),
        signature.data(), signature.size(),
        public_key.data());

    OQS_SIG_free(sig);
    return rc == OQS_SUCCESS;
}

} // namespace clavemess
