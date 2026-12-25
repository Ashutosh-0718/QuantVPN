#include "crypto/kdf/hkdf.hpp"
#include <openssl/core_names.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <memory>
#include <string>
#include "crypto/crypto_provider/algorithms.hpp"
#include "common/error.hpp"
namespace qvpn::crypto {
namespace {
struct KdfDel { void operator()(EVP_KDF* k) const { EVP_KDF_free(k); } };
struct KctxDel { void operator()(EVP_KDF_CTX* k) const { EVP_KDF_CTX_free(k); } };
}  // namespace
std::vector<uint8_t> Hkdf(uint16_t kdf_id, const std::vector<uint8_t>& ikm, const std::vector<uint8_t>& salt,
                          const std::vector<uint8_t>& info, size_t out_len) {
    auto kinfo = FindKdf(kdf_id);
    if (!kinfo) throw qvpn::CryptoError("unknown KDF id");
    if (ikm.empty()) throw qvpn::CryptoError("HKDF input keying material is empty");
    if (out_len == 0 || out_len > 255 * kinfo->digest_size) throw qvpn::CryptoError("HKDF output length out of range");
    std::unique_ptr<EVP_KDF, KdfDel> kdf(EVP_KDF_fetch(nullptr, "HKDF", nullptr));
    if (!kdf) throw qvpn::CryptoError("HKDF not available");
    std::unique_ptr<EVP_KDF_CTX, KctxDel> ctx(EVP_KDF_CTX_new(kdf.get()));
    if (!ctx) throw qvpn::CryptoError("HKDF ctx failed");
    std::string digest_name = kinfo->digest;
    // RFC 5869 section 2.2: an absent salt is HashLen zero bytes. State that explicitly instead of handing OpenSSL a
    // zero-length octet string: newer OpenSSL releases (seen with 4.0.x) reject a null/empty salt parameter, older ones accepted it.
    // The result is identical to what 3.x produced for an empty salt (HMAC zero-pads its key anyway).
    const std::vector<uint8_t> zero_salt(kinfo->digest_size, 0);
    const std::vector<uint8_t>& salt_used = salt.empty() ? zero_salt : salt;
    // Never pass a null data pointer with length 0 (an empty std::vector may have data() == nullptr).
    static uint8_t kNonNull = 0;
    uint8_t* info_ptr = info.empty() ? &kNonNull : const_cast<uint8_t*>(info.data());
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest_name.data(), 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, const_cast<uint8_t*>(ikm.data()), ikm.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, const_cast<uint8_t*>(salt_used.data()), salt_used.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, info_ptr, info.size()),
        OSSL_PARAM_construct_end()};
    std::vector<uint8_t> out(out_len);
    if (EVP_KDF_derive(ctx.get(), out.data(), out.size(), params) != 1) throw qvpn::CryptoError("HKDF derive failed");
    return out;
}
std::vector<uint8_t> HkdfSha384(const std::vector<uint8_t>& ikm, const std::vector<uint8_t>& salt,
                                const std::vector<uint8_t>& info, size_t out_len) {
    return Hkdf(kKdfHkdfSha384Id, ikm, salt, info, out_len);
}
}  // namespace qvpn::crypto
