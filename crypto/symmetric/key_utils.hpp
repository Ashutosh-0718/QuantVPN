// crypto/symmetric/key_utils.hpp — randomness, hex, zeroization.
#pragma once
#include <cstdint>
#include <string>
#include <vector>
namespace qvpn::crypto {
std::vector<uint8_t> GenerateRandomBytes(size_t n);
std::vector<uint8_t> HexToBytes(const std::string& hex);
std::string BytesToHex(const std::vector<uint8_t>& bytes);
void SecureZero(std::vector<uint8_t>& v);
}  // namespace qvpn::crypto
