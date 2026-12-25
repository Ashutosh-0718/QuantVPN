#include "protocol/handshake/phase5_handshake.hpp"
#include "protocol/handshake/wire_util.hpp"
namespace qvpn::protocol {
using namespace detail;
std::vector<uint8_t> BuildP5ClientHello(const std::vector<uint8_t>& p) { return Cat("qvpn-p5-hello", p); }
std::optional<std::vector<uint8_t>> ParseP5ClientHello(const std::vector<uint8_t>& m) { return Strip("qvpn-p5-hello", 32, m); }
std::vector<uint8_t> BuildP5ServerAck(const std::vector<uint8_t>& p) { return Cat("qvpn-p5-ack", p); }
std::optional<std::vector<uint8_t>> ParseP5ServerAck(const std::vector<uint8_t>& m) { return Strip("qvpn-p5-ack", 32, m); }
}  // namespace qvpn::protocol
