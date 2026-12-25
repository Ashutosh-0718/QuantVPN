// crypto/kem/x25519_kex.hpp — X25519 (RFC 7748) via OpenSSL EVP. Plain DH interface.
#pragma once
#include <cstdint>
#include <vector>
namespace qvpn::crypto {
constexpr size_t kX25519KeySize = 32;
struct X25519KeyPair { std::vector<uint8_t> private_key; std::vector<uint8_t> public_key; };
X25519KeyPair GenerateX25519KeyPair();
// Throws CryptoError on wrong sizes or an all-zero result (low-order peer point).
std::vector<uint8_t> ComputeX25519SharedSecret(const std::vector<uint8_t>& private_key,
                                               const std::vector<uint8_t>& peer_public_key);
}  // namespace qvpn::crypto
