// crypto/symmetric/aes_gcm.hpp — AES-256-GCM via OpenSSL EVP. Output = ciphertext || 16-byte tag.
#pragma once
#include <array>
#include <cstdint>
#include <vector>
namespace qvpn::crypto {
constexpr size_t kAes256KeySize = 32, kGcmNonceSize = 12, kGcmTagSize = 16;
class AesGcm {
public:
    explicit AesGcm(const std::vector<uint8_t>& key32);
    ~AesGcm();
    AesGcm(const AesGcm&) = delete; AesGcm& operator=(const AesGcm&) = delete;
    std::vector<uint8_t> Encrypt(const std::array<uint8_t, kGcmNonceSize>& nonce,
                                 const std::vector<uint8_t>& plaintext, const std::vector<uint8_t>& aad) const;
    // Throws CryptoError on any failure (bad tag, short input).
    std::vector<uint8_t> Decrypt(const std::array<uint8_t, kGcmNonceSize>& nonce,
                                 const std::vector<uint8_t>& ct_and_tag, const std::vector<uint8_t>& aad) const;
private:
    std::vector<uint8_t> key_;
};
}  // namespace qvpn::crypto
