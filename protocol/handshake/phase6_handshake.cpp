#include "protocol/handshake/phase6_handshake.hpp"
#include "protocol/handshake/wire_util.hpp"
namespace qvpn::protocol {
using namespace detail;
std::vector<uint8_t> BuildP6ClientHello() { return Cat("qvpn-p6-hello", {}); }
bool ParseP6ClientHello(const std::vector<uint8_t>& m) { return Strip("qvpn-p6-hello", 0, m).has_value(); }
std::vector<uint8_t> BuildP6ServerHello(const std::vector<uint8_t>& k) { return Cat("qvpn-p6-pubkey", k); }
std::optional<std::vector<uint8_t>> ParseP6ServerHello(const std::vector<uint8_t>& m) { return Strip("qvpn-p6-pubkey", 1184, m); }
std::vector<uint8_t> BuildP6ClientResponse(const std::vector<uint8_t>& c) { return Cat("qvpn-p6-ct", c); }
std::optional<std::vector<uint8_t>> ParseP6ClientResponse(const std::vector<uint8_t>& m) { return Strip("qvpn-p6-ct", 1088, m); }
}  // namespace qvpn::protocol
