#include "crypto/kem/x25519_kex.hpp"
#include <openssl/evp.h>
#include <memory>
#include "common/error.hpp"
namespace qvpn::crypto {
namespace {
struct PkeyDel { void operator()(EVP_PKEY* p) const { EVP_PKEY_free(p); } };
struct CtxDel { void operator()(EVP_PKEY_CTX* p) const { EVP_PKEY_CTX_free(p); } };
using Pkey = std::unique_ptr<EVP_PKEY, PkeyDel>;
using PCtx = std::unique_ptr<EVP_PKEY_CTX, CtxDel>;
}  // namespace
X25519KeyPair GenerateX25519KeyPair() {
    PCtx ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr));
    if (!ctx || EVP_PKEY_keygen_init(ctx.get()) != 1) throw qvpn::CryptoError("X25519 keygen init failed");
    EVP_PKEY* raw = nullptr;
    if (EVP_PKEY_keygen(ctx.get(), &raw) != 1) throw qvpn::CryptoError("X25519 keygen failed");
    Pkey key(raw);
    X25519KeyPair kp; kp.private_key.resize(kX25519KeySize); kp.public_key.resize(kX25519KeySize);
    size_t a = kp.private_key.size(), b = kp.public_key.size();
    if (EVP_PKEY_get_raw_private_key(key.get(), kp.private_key.data(), &a) != 1 ||
        EVP_PKEY_get_raw_public_key(key.get(), kp.public_key.data(), &b) != 1 ||
        a != kX25519KeySize || b != kX25519KeySize) throw qvpn::CryptoError("X25519 key export failed");
    return kp;
}
std::vector<uint8_t> ComputeX25519SharedSecret(const std::vector<uint8_t>& priv, const std::vector<uint8_t>& peer) {
    if (priv.size() != kX25519KeySize) throw qvpn::CryptoError("X25519 private key must be 32 bytes");
    if (peer.size() != kX25519KeySize) throw qvpn::CryptoError("X25519 public key must be 32 bytes");
    Pkey k(EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, priv.data(), priv.size()));
    Pkey p(EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, peer.data(), peer.size()));
    if (!k || !p) throw qvpn::CryptoError("X25519 key import failed");
    PCtx ctx(EVP_PKEY_CTX_new(k.get(), nullptr));
    if (!ctx || EVP_PKEY_derive_init(ctx.get()) != 1 || EVP_PKEY_derive_set_peer(ctx.get(), p.get()) != 1)
        throw qvpn::CryptoError("X25519 derive init failed");
    size_t len = kX25519KeySize; std::vector<uint8_t> out(len);
    if (EVP_PKEY_derive(ctx.get(), out.data(), &len) != 1 || len != kX25519KeySize)
        throw qvpn::CryptoError("X25519 derive failed");
    uint8_t acc = 0; for (uint8_t b : out) acc |= b;
    if (acc == 0) throw qvpn::CryptoError("X25519 produced an all-zero shared secret (low-order point)");
    return out;
}
}  // namespace qvpn::crypto
