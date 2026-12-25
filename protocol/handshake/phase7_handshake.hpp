// Phase 7 (SUPERSEDED by Phase 8): ML-KEM-768 + ML-DSA-65 server authentication.
#pragma once
#include <cstdint>
#include <optional>
#include <vector>
namespace qvpn::protocol {
constexpr size_t kP7ClientHelloSize = 13, kP7ServerHelloSize = 14 + 1184 + 3309, kP7ClientResponseSize = 10 + 1088;
struct P7ServerHelloFields { std::vector<uint8_t> ml_kem_public_key; std::vector<uint8_t> ml_dsa_signature; };
const std::vector<uint8_t>& P7ServerAuthContext();
std::vector<uint8_t> BuildP7ClientHello();
bool ParseP7ClientHello(const std::vector<uint8_t>& msg);
std::vector<uint8_t> BuildP7ServerHello(const std::vector<uint8_t>& kem_pub, const std::vector<uint8_t>& sig);
std::optional<P7ServerHelloFields> ParseP7ServerHello(const std::vector<uint8_t>& msg);
std::vector<uint8_t> BuildP7ClientResponse(const std::vector<uint8_t>& ciphertext);
std::optional<std::vector<uint8_t>> ParseP7ClientResponse(const std::vector<uint8_t>& msg);
}  // namespace qvpn::protocol
