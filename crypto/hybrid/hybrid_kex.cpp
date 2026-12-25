#include "crypto/hybrid/hybrid_kex.hpp"
#include <cstring>
#include "common/error.hpp"
#include "crypto/kdf/hkdf.hpp"
#include "crypto/symmetric/key_utils.hpp"
namespace qvpn::crypto {
namespace {
std::vector<uint8_t> B(const char* s) { return std::vector<uint8_t>(s, s + std::strlen(s)); }
void Append(std::vector<uint8_t>& dst, const std::vector<uint8_t>& src) { dst.insert(dst.end(), src.begin(), src.end()); }
}  // namespace
SessionKeys DeriveHybridSessionKeys(const std::vector<uint8_t>& mlkem_ss, const std::vector<uint8_t>& x_ss,
                                    const HybridHandshakeContext& ctx) {
    if (mlkem_ss.size() != 32) throw qvpn::CryptoError("hybrid: ML-KEM shared secret must be 32 bytes");
    if (x_ss.size() != 32) throw qvpn::CryptoError("hybrid: X25519 shared secret must be 32 bytes");
    if (ctx.ml_kem_public_key.empty() || ctx.ml_kem_ciphertext.empty() ||
        ctx.client_x25519_public_key.size() != 32 || ctx.server_x25519_public_key.size() != 32)
        throw qvpn::CryptoError("hybrid: incomplete handshake context");
    std::vector<uint8_t> combined = mlkem_ss; Append(combined, x_ss);
    auto salt = B("qvpn-phase8-hybrid-hkdf-salt-v1");
    auto info = [&](const char* label) {
        std::vector<uint8_t> i = B(label);
        Append(i, ctx.ml_kem_public_key); Append(i, ctx.ml_kem_ciphertext);
        Append(i, ctx.client_x25519_public_key); Append(i, ctx.server_x25519_public_key);
        return i;
    };
    SessionKeys keys{HkdfSha384(combined, salt, info("qvpn-phase8-hybrid-c2s-v1"), 32),
                     HkdfSha384(combined, salt, info("qvpn-phase8-hybrid-s2c-v1"), 32)};
    SecureZero(combined);
    return keys;
}
}  // namespace qvpn::crypto
