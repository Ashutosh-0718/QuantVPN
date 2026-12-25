// crypto/kem/ml_kem.hpp - ML-KEM-512/768/1024 (FIPS 203) via liboqs. NOTE: decapsulation uses implicit rejection:
// a tampered ciphertext yields a pseudo-random secret, NOT an error.
#pragma once
#include <cstdint>
#include <vector>
#include "crypto/crypto_provider/algorithms.hpp"
namespace qvpn::crypto {
constexpr size_t kMlKem768PublicKeySize = 1184, kMlKem768SecretKeySize = 2400,
                 kMlKem768CiphertextSize = 1088, kMlKem768SharedSecretSize = 32;
struct MlKemKeyPair { std::vector<uint8_t> public_key; std::vector<uint8_t> secret_key; };
struct MlKemEncapsulateResult { std::vector<uint8_t> ciphertext; std::vector<uint8_t> shared_secret; };
// Generic operations; every size is validated against the registry (and the registry against liboqs) first.
class MlKem {
public:
    static MlKemKeyPair GenerateKeyPair(MlKemLevel level);
    static MlKemEncapsulateResult Encapsulate(MlKemLevel level, const std::vector<uint8_t>& public_key);
    static std::vector<uint8_t> Decapsulate(MlKemLevel level, const std::vector<uint8_t>& secret_key, const std::vector<uint8_t>& ciphertext);
};
// The original single-level API (kept: ML-KEM-768 is the default and the Phase 1-12 tests use it).
class MlKem768 {
public:
    static MlKemKeyPair GenerateKeyPair() { return MlKem::GenerateKeyPair(MlKemLevel::k768); }
    static MlKemEncapsulateResult Encapsulate(const std::vector<uint8_t>& pk) { return MlKem::Encapsulate(MlKemLevel::k768, pk); }
    static std::vector<uint8_t> Decapsulate(const std::vector<uint8_t>& sk, const std::vector<uint8_t>& ct) { return MlKem::Decapsulate(MlKemLevel::k768, sk, ct); }
};
}  // namespace qvpn::crypto
