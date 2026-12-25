// Phase 5 (SUPERSEDED by Phase 8): unauthenticated X25519 hello/ack. Kept for the baseline test.
#pragma once
#include <cstdint>
#include <optional>
#include <vector>
namespace qvpn::protocol {
constexpr size_t kP5ClientHelloSize = 13 + 32, kP5ServerAckSize = 11 + 32;
std::vector<uint8_t> BuildP5ClientHello(const std::vector<uint8_t>& client_pub);
std::optional<std::vector<uint8_t>> ParseP5ClientHello(const std::vector<uint8_t>& msg);
std::vector<uint8_t> BuildP5ServerAck(const std::vector<uint8_t>& server_pub);
std::optional<std::vector<uint8_t>> ParseP5ServerAck(const std::vector<uint8_t>& msg);
}  // namespace qvpn::protocol
