#include "crypto/hash/hash.hpp"
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <memory>
#include "common/error.hpp"
namespace qvpn::crypto {
std::vector<uint8_t> Sha384(const std::vector<uint8_t>& data) {
    std::vector<uint8_t> out(kSha384Size);
    unsigned int len = 0;
    if (EVP_Digest(data.data(), data.size(), out.data(), &len, EVP_sha384(), nullptr) != 1 || len != kSha384Size)
        throw qvpn::CryptoError("SHA-384 failed");
    return out;
}
std::vector<uint8_t> HmacSha384(const std::vector<uint8_t>& key, const std::vector<uint8_t>& data) {
    std::unique_ptr<EVP_MAC, decltype(&EVP_MAC_free)> mac(EVP_MAC_fetch(nullptr, "HMAC", nullptr), &EVP_MAC_free);
    if (!mac) throw qvpn::CryptoError("HMAC not available");
    std::unique_ptr<EVP_MAC_CTX, decltype(&EVP_MAC_CTX_free)> ctx(EVP_MAC_CTX_new(mac.get()), &EVP_MAC_CTX_free);
    if (!ctx) throw qvpn::CryptoError("HMAC ctx failed");
    char digest[] = "SHA384";
    OSSL_PARAM params[] = {OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, digest, 0), OSSL_PARAM_construct_end()};
    if (EVP_MAC_init(ctx.get(), key.data(), key.size(), params) != 1) throw qvpn::CryptoError("HMAC init failed");
    if (EVP_MAC_update(ctx.get(), data.data(), data.size()) != 1) throw qvpn::CryptoError("HMAC update failed");
    std::vector<uint8_t> out(kSha384Size);
    size_t len = 0;
    if (EVP_MAC_final(ctx.get(), out.data(), &len, out.size()) != 1 || len != kSha384Size)
        throw qvpn::CryptoError("HMAC final failed");
    return out;
}
bool ConstantTimeEquals(const std::vector<uint8_t>& a, const std::vector<uint8_t>& b) {
    if (a.size() != b.size()) return false;
    if (a.empty()) return true;
    return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}
}  // namespace qvpn::crypto
