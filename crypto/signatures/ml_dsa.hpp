// crypto/signatures/ml_dsa.hpp - ML-DSA-44/65/87 (FIPS 204) via liboqs. Context-string API; randomized signing.
#pragma once
#include <cstdint>
#include <vector>
#include "crypto/crypto_provider/algorithms.hpp"
namespace qvpn::crypto {
constexpr size_t kMlDsa65PublicKeySize = 1952, kMlDsa65SecretKeySize = 4032, kMlDsa65SignatureSize = 3309;
struct MlDsaKeyPair { std::vector<uint8_t> public_key; std::vector<uint8_t> secret_key; };
class MlDsa {
public:
    static MlDsaKeyPair GenerateKeyPair(MlDsaLevel level);
    static std::vector<uint8_t> Sign(MlDsaLevel level, const std::vector<uint8_t>& secret_key, const std::vector<uint8_t>& message,
                                     const std::vector<uint8_t>& context);
    // Returns false (never throws) for any invalid/forged/wrong-length signature.
    // Throws CryptoError for a wrong-length public key or a context longer than 255 bytes.
    static bool Verify(MlDsaLevel level, const std::vector<uint8_t>& public_key, const std::vector<uint8_t>& message,
                       const std::vector<uint8_t>& context, const std::vector<uint8_t>& signature);
};
// The original single-level API (ML-DSA-65 is the default).
class MlDsa65 {
public:
    static MlDsaKeyPair GenerateKeyPair() { return MlDsa::GenerateKeyPair(MlDsaLevel::k65); }
    static std::vector<uint8_t> Sign(const std::vector<uint8_t>& sk, const std::vector<uint8_t>& m, const std::vector<uint8_t>& ctx) { return MlDsa::Sign(MlDsaLevel::k65, sk, m, ctx); }
    static bool Verify(const std::vector<uint8_t>& pk, const std::vector<uint8_t>& m, const std::vector<uint8_t>& ctx, const std::vector<uint8_t>& sig) { return MlDsa::Verify(MlDsaLevel::k65, pk, m, ctx, sig); }
};
}  // namespace qvpn::crypto
