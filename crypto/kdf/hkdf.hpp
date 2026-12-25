// crypto/kdf/hkdf.hpp — HKDF-SHA-384 (RFC 5869) via OpenSSL EVP_KDF.
#pragma once
#include <cstdint>
#include <vector>
namespace qvpn::crypto {
// Negotiated KDF: kdf_id from the registry (HKDF-SHA-384 = 0x0001, HKDF-SHA-512 = 0x0002).
std::vector<uint8_t> Hkdf(uint16_t kdf_id, const std::vector<uint8_t>& ikm, const std::vector<uint8_t>& salt,
                          const std::vector<uint8_t>& info, size_t out_len);
std::vector<uint8_t> HkdfSha384(const std::vector<uint8_t>& ikm, const std::vector<uint8_t>& salt,
                                const std::vector<uint8_t>& info, size_t out_len);
}  // namespace qvpn::crypto
