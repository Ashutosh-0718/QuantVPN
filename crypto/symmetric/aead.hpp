// crypto/symmetric/aead.hpp - negotiated AEAD (AES-256-GCM or ChaCha20-Poly1305) via OpenSSL EVP.
// Both: 32-byte key, 12-byte nonce, 16-byte tag; output = ciphertext || tag. The caller owns nonce uniqueness
// (SecureChannel: IV || 64-bit counter, one key per direction and epoch).
#pragma once
#include <array>
#include <cstdint>
#include <vector>
namespace qvpn::crypto {
constexpr size_t kAeadNonceSize = 12, kAeadTagSize = 16, kAeadKeySize = 32;
class Aead {
public:
    Aead(uint16_t cipher_id, const std::vector<uint8_t>& key);   // throws CryptoError for an unknown cipher / wrong key size
    ~Aead();
    Aead(const Aead&) = delete; Aead& operator=(const Aead&) = delete;
    std::vector<uint8_t> Encrypt(const std::array<uint8_t, 12>& nonce, const std::vector<uint8_t>& plaintext, const std::vector<uint8_t>& aad) const;
    // Throws CryptoError on any failure (bad tag, short input).
    std::vector<uint8_t> Decrypt(const std::array<uint8_t, 12>& nonce, const std::vector<uint8_t>& ct_and_tag, const std::vector<uint8_t>& aad) const;
    uint16_t cipher_id() const { return id_; }
private:
    uint16_t id_;
    std::vector<uint8_t> key_;
};
}  // namespace qvpn::crypto
