// crypto/hash/hash.hpp - SHA-384, HMAC-SHA-384 and constant-time comparison (OpenSSL).
#pragma once
#include <cstdint>
#include <vector>
namespace qvpn::crypto {
constexpr size_t kSha384Size = 48;
std::vector<uint8_t> Sha384(const std::vector<uint8_t>& data);
std::vector<uint8_t> HmacSha384(const std::vector<uint8_t>& key, const std::vector<uint8_t>& data);
// Compares in time independent of WHERE the inputs differ (length mismatch returns false immediately).
bool ConstantTimeEquals(const std::vector<uint8_t>& a, const std::vector<uint8_t>& b);
}  // namespace qvpn::crypto
