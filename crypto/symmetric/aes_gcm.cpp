#include "crypto/symmetric/aes_gcm.hpp"
#include <openssl/evp.h>
#include <memory>
#include "common/error.hpp"
#include "crypto/symmetric/key_utils.hpp"
namespace qvpn::crypto {
namespace {
struct CtxDel { void operator()(EVP_CIPHER_CTX* c) const { EVP_CIPHER_CTX_free(c); } };
using Ctx = std::unique_ptr<EVP_CIPHER_CTX, CtxDel>;
Ctx NewCtx() { Ctx c(EVP_CIPHER_CTX_new()); if (!c) throw qvpn::CryptoError("EVP_CIPHER_CTX_new failed"); return c; }
}  // namespace
AesGcm::AesGcm(const std::vector<uint8_t>& key) : key_(key) {
    if (key_.size() != kAes256KeySize) throw qvpn::CryptoError("AES-256-GCM requires a 32-byte key");
}
AesGcm::~AesGcm() { SecureZero(key_); }
std::vector<uint8_t> AesGcm::Encrypt(const std::array<uint8_t, kGcmNonceSize>& nonce,
                                     const std::vector<uint8_t>& pt, const std::vector<uint8_t>& aad) const {
    Ctx c = NewCtx();
    if (EVP_EncryptInit_ex(c.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_GCM_SET_IVLEN, kGcmNonceSize, nullptr) != 1 ||
        EVP_EncryptInit_ex(c.get(), nullptr, nullptr, key_.data(), nonce.data()) != 1)
        throw qvpn::CryptoError("AES-GCM encrypt init failed");
    int len = 0;
    if (!aad.empty() && EVP_EncryptUpdate(c.get(), nullptr, &len, aad.data(), static_cast<int>(aad.size())) != 1)
        throw qvpn::CryptoError("AES-GCM AAD failed");
    std::vector<uint8_t> out(pt.size() + kGcmTagSize);
    int total = 0;
    if (!pt.empty()) {
        if (EVP_EncryptUpdate(c.get(), out.data(), &len, pt.data(), static_cast<int>(pt.size())) != 1)
            throw qvpn::CryptoError("AES-GCM encrypt failed");
        total = len;
    }
    if (EVP_EncryptFinal_ex(c.get(), out.data() + total, &len) != 1) throw qvpn::CryptoError("AES-GCM final failed");
    total += len;
    if (EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_GCM_GET_TAG, kGcmTagSize, out.data() + total) != 1)
        throw qvpn::CryptoError("AES-GCM get tag failed");
    out.resize(static_cast<size_t>(total) + kGcmTagSize);
    return out;
}
std::vector<uint8_t> AesGcm::Decrypt(const std::array<uint8_t, kGcmNonceSize>& nonce,
                                     const std::vector<uint8_t>& in, const std::vector<uint8_t>& aad) const {
    if (in.size() < kGcmTagSize) throw qvpn::CryptoError("ciphertext shorter than the authentication tag");
    size_t ct_len = in.size() - kGcmTagSize;
    Ctx c = NewCtx();
    if (EVP_DecryptInit_ex(c.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_GCM_SET_IVLEN, kGcmNonceSize, nullptr) != 1 ||
        EVP_DecryptInit_ex(c.get(), nullptr, nullptr, key_.data(), nonce.data()) != 1)
        throw qvpn::CryptoError("AES-GCM decrypt init failed");
    int len = 0;
    if (!aad.empty() && EVP_DecryptUpdate(c.get(), nullptr, &len, aad.data(), static_cast<int>(aad.size())) != 1)
        throw qvpn::CryptoError("AES-GCM AAD failed");
    std::vector<uint8_t> out(ct_len); int total = 0;
    if (ct_len > 0) {
        if (EVP_DecryptUpdate(c.get(), out.data(), &len, in.data(), static_cast<int>(ct_len)) != 1)
            throw qvpn::CryptoError("AES-GCM decrypt failed");
        total = len;
    }
    std::vector<uint8_t> tag(in.begin() + static_cast<long>(ct_len), in.end());
    if (EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_GCM_SET_TAG, kGcmTagSize, tag.data()) != 1)
        throw qvpn::CryptoError("AES-GCM set tag failed");
    if (EVP_DecryptFinal_ex(c.get(), out.data() + total, &len) != 1)
        throw qvpn::CryptoError("AES-GCM tag verification failed");
    out.resize(static_cast<size_t>(total) + static_cast<size_t>(len));
    return out;
}
}  // namespace qvpn::crypto
