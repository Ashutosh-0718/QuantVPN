#include "crypto/symmetric/aead.hpp"
#include "crypto/crypto_provider/algorithms.hpp"
#include <openssl/evp.h>
#include <memory>
#include "common/error.hpp"
#include "crypto/symmetric/key_utils.hpp"
namespace qvpn::crypto {
namespace {
struct CtxDel { void operator()(EVP_CIPHER_CTX* c) const { EVP_CIPHER_CTX_free(c); } };
using Ctx = std::unique_ptr<EVP_CIPHER_CTX, CtxDel>;
const EVP_CIPHER* Evp(uint16_t id) { return id == kCipherChaCha20Poly1305Id ? EVP_chacha20_poly1305() : EVP_aes_256_gcm(); }
Ctx NewCtx() { Ctx c(EVP_CIPHER_CTX_new()); if (!c) throw qvpn::CryptoError("EVP_CIPHER_CTX_new failed"); return c; }
}  // namespace
Aead::Aead(uint16_t id, const std::vector<uint8_t>& key) : id_(id), key_(key) {
    auto info = FindCipher(id);
    if (!info) throw qvpn::CryptoError("unknown AEAD cipher id");
    if (key_.size() != info->key_size) throw qvpn::CryptoError(std::string(info->name) + " requires a 32-byte key");
}
Aead::~Aead() { SecureZero(key_); }
std::vector<uint8_t> Aead::Encrypt(const std::array<uint8_t, 12>& nonce,
                                     const std::vector<uint8_t>& pt, const std::vector<uint8_t>& aad) const {
    Ctx c = NewCtx();
    if (EVP_EncryptInit_ex(c.get(), Evp(id_), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr) != 1 ||
        EVP_EncryptInit_ex(c.get(), nullptr, nullptr, key_.data(), nonce.data()) != 1)
        throw qvpn::CryptoError("AEAD encrypt init failed");
    int len = 0;
    if (!aad.empty() && EVP_EncryptUpdate(c.get(), nullptr, &len, aad.data(), static_cast<int>(aad.size())) != 1)
        throw qvpn::CryptoError("AEAD AAD failed");
    std::vector<uint8_t> out(pt.size() + 16);
    int total = 0;
    if (!pt.empty()) {
        if (EVP_EncryptUpdate(c.get(), out.data(), &len, pt.data(), static_cast<int>(pt.size())) != 1)
            throw qvpn::CryptoError("AEAD encrypt failed");
        total = len;
    }
    if (EVP_EncryptFinal_ex(c.get(), out.data() + total, &len) != 1) throw qvpn::CryptoError("AEAD final failed");
    total += len;
    if (EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_AEAD_GET_TAG, 16, out.data() + total) != 1)
        throw qvpn::CryptoError("AEAD get tag failed");
    out.resize(static_cast<size_t>(total) + 16);
    return out;
}
std::vector<uint8_t> Aead::Decrypt(const std::array<uint8_t, 12>& nonce,
                                     const std::vector<uint8_t>& in, const std::vector<uint8_t>& aad) const {
    if (in.size() < 16) throw qvpn::CryptoError("ciphertext shorter than the authentication tag");
    size_t ct_len = in.size() - 16;
    Ctx c = NewCtx();
    if (EVP_DecryptInit_ex(c.get(), Evp(id_), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr) != 1 ||
        EVP_DecryptInit_ex(c.get(), nullptr, nullptr, key_.data(), nonce.data()) != 1)
        throw qvpn::CryptoError("AEAD decrypt init failed");
    int len = 0;
    if (!aad.empty() && EVP_DecryptUpdate(c.get(), nullptr, &len, aad.data(), static_cast<int>(aad.size())) != 1)
        throw qvpn::CryptoError("AEAD AAD failed");
    std::vector<uint8_t> out(ct_len); int total = 0;
    if (ct_len > 0) {
        if (EVP_DecryptUpdate(c.get(), out.data(), &len, in.data(), static_cast<int>(ct_len)) != 1)
            throw qvpn::CryptoError("AEAD decrypt failed");
        total = len;
    }
    std::vector<uint8_t> tag(in.begin() + static_cast<long>(ct_len), in.end());
    if (EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_AEAD_SET_TAG, 16, tag.data()) != 1)
        throw qvpn::CryptoError("AEAD set tag failed");
    if (EVP_DecryptFinal_ex(c.get(), out.data() + total, &len) != 1)
        throw qvpn::CryptoError("AEAD tag verification failed");
    out.resize(static_cast<size_t>(total) + static_cast<size_t>(len));
    return out;
}
}  // namespace qvpn::crypto
