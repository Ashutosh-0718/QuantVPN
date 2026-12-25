#include "protocol/handshake/phase8_handshake.hpp"
#include "protocol/handshake/wire_util.hpp"
namespace qvpn::protocol {
using namespace detail;
const std::vector<uint8_t>& P8ServerAuthContext() {
    static const std::string s = "qvpn-phase8-server-auth-v1";
    static const std::vector<uint8_t> v(s.begin(), s.end()); return v; }
std::vector<uint8_t> BuildP8ClientHello(const std::vector<uint8_t>& p) { return Cat("qvpn-p8-hello", p); }
std::optional<std::vector<uint8_t>> ParseP8ClientHello(const std::vector<uint8_t>& m) { return Strip("qvpn-p8-hello", 32, m); }
std::vector<uint8_t> BuildP8ServerHello(const std::vector<uint8_t>& x, const std::vector<uint8_t>& k, const std::vector<uint8_t>& s) {
    std::vector<uint8_t> body = x; body.insert(body.end(), k.begin(), k.end()); body.insert(body.end(), s.begin(), s.end());
    return Cat("qvpn-p8-pubkey", body); }
std::optional<P8ServerHelloFields> ParseP8ServerHello(const std::vector<uint8_t>& m) {
    auto b = Strip("qvpn-p8-pubkey", 32 + 1184 + 3309, m); if (!b) return std::nullopt;
    P8ServerHelloFields f;
    f.server_x25519_public_key.assign(b->begin(), b->begin() + 32);
    f.ml_kem_public_key.assign(b->begin() + 32, b->begin() + 32 + 1184);
    f.ml_dsa_signature.assign(b->begin() + 32 + 1184, b->end());
    return f; }
std::vector<uint8_t> BuildP8ClientResponse(const std::vector<uint8_t>& c) { return Cat("qvpn-p8-ct", c); }
std::optional<std::vector<uint8_t>> ParseP8ClientResponse(const std::vector<uint8_t>& m) { return Strip("qvpn-p8-ct", 1088, m); }
}  // namespace qvpn::protocol
