// Phase 6 (SUPERSEDED by Phase 8): unauthenticated ML-KEM-768, 3 messages.
#pragma once
#include <cstdint>
#include <optional>
#include <vector>
namespace qvpn::protocol {
constexpr size_t kP6ClientHelloSize = 13, kP6ServerHelloSize = 14 + 1184, kP6ClientResponseSize = 10 + 1088;
std::vector<uint8_t> BuildP6ClientHello();
bool ParseP6ClientHello(const std::vector<uint8_t>& msg);
std::vector<uint8_t> BuildP6ServerHello(const std::vector<uint8_t>& kem_pub);
std::optional<std::vector<uint8_t>> ParseP6ServerHello(const std::vector<uint8_t>& msg);
std::vector<uint8_t> BuildP6ClientResponse(const std::vector<uint8_t>& ciphertext);
std::optional<std::vector<uint8_t>> ParseP6ClientResponse(const std::vector<uint8_t>& msg);
}  // namespace qvpn::protocol
