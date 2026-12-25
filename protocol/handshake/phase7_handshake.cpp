#include "protocol/handshake/phase7_handshake.hpp"
#include "protocol/handshake/wire_util.hpp"
namespace qvpn::protocol {
using namespace detail;
const std::vector<uint8_t>& P7ServerAuthContext() {
    static const std::string s = "qvpn-phase7-server-auth-v1";
    static const std::vector<uint8_t> v(s.begin(), s.end()); return v; }
std::vector<uint8_t> BuildP7ClientHello() { return Cat("qvpn-p7-hello", {}); }
bool ParseP7ClientHello(const std::vector<uint8_t>& m) { return Strip("qvpn-p7-hello", 0, m).has_value(); }
std::vector<uint8_t> BuildP7ServerHello(const std::vector<uint8_t>& k, const std::vector<uint8_t>& s) {
    std::vector<uint8_t> body = k; body.insert(body.end(), s.begin(), s.end()); return Cat("qvpn-p7-pubkey", body); }
std::optional<P7ServerHelloFields> ParseP7ServerHello(const std::vector<uint8_t>& m) {
    auto b = Strip("qvpn-p7-pubkey", 1184 + 3309, m); if (!b) return std::nullopt;
    P7ServerHelloFields f; f.ml_kem_public_key.assign(b->begin(), b->begin() + 1184); f.ml_dsa_signature.assign(b->begin() + 1184, b->end());
    return f; }
std::vector<uint8_t> BuildP7ClientResponse(const std::vector<uint8_t>& c) { return Cat("qvpn-p7-ct", c); }
std::optional<std::vector<uint8_t>> ParseP7ClientResponse(const std::vector<uint8_t>& m) { return Strip("qvpn-p7-ct", 1088, m); }
}  // namespace qvpn::protocol
