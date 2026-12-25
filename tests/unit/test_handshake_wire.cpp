#include "protocol/handshake/phase5_handshake.hpp"
#include "protocol/handshake/phase6_handshake.hpp"
#include "protocol/handshake/phase7_handshake.hpp"
#include "protocol/handshake/phase8_handshake.hpp"
#include "test_helpers/check.hpp"
using namespace qvpn::protocol;
using Bytes = std::vector<uint8_t>;
// Every parser must reject: truncation, extension, bit flips in the prefix, empty input.
template <typename Parse>
static void Hostile(const Bytes& good, Parse parse) {
    CHECK(parse(good));
    CHECK(!parse(Bytes{}));
    CHECK(!parse(Bytes(good.begin(), good.end() - 1)));
    Bytes longer = good; longer.push_back(0);
    CHECK(!parse(longer));
    Bytes bad = good; bad[0] ^= 1;
    CHECK(!parse(bad));
}
int main() {
    Bytes x(32, 0x11), kem(1184, 0x22), ct(1088, 0x33), sig(3309, 0x44);
    // ---- phase 5
    auto p5h = BuildP5ClientHello(x); CHECK(p5h.size() == kP5ClientHelloSize);
    Hostile(p5h, [](const Bytes& b) { return ParseP5ClientHello(b).has_value(); });
    CHECK(*ParseP5ClientHello(p5h) == x);
    auto p5a = BuildP5ServerAck(x); CHECK(p5a.size() == kP5ServerAckSize);
    Hostile(p5a, [](const Bytes& b) { return ParseP5ServerAck(b).has_value(); });
    // ---- phase 6
    auto p6h = BuildP6ClientHello(); CHECK(p6h.size() == kP6ClientHelloSize);
    Hostile(p6h, [](const Bytes& b) { return ParseP6ClientHello(b); });
    auto p6s = BuildP6ServerHello(kem); CHECK(p6s.size() == kP6ServerHelloSize);
    Hostile(p6s, [](const Bytes& b) { return ParseP6ServerHello(b).has_value(); });
    CHECK(*ParseP6ServerHello(p6s) == kem);
    auto p6r = BuildP6ClientResponse(ct); CHECK(p6r.size() == kP6ClientResponseSize);
    Hostile(p6r, [](const Bytes& b) { return ParseP6ClientResponse(b).has_value(); });
    // ---- phase 7
    auto p7h = BuildP7ClientHello(); CHECK(p7h.size() == kP7ClientHelloSize);
    auto p7s = BuildP7ServerHello(kem, sig); CHECK(p7s.size() == kP7ServerHelloSize);
    Hostile(p7s, [](const Bytes& b) { return ParseP7ServerHello(b).has_value(); });
    auto p7f = ParseP7ServerHello(p7s); CHECK(p7f->ml_kem_public_key == kem && p7f->ml_dsa_signature == sig);
    auto p7r = BuildP7ClientResponse(ct); CHECK(p7r.size() == kP7ClientResponseSize);
    Hostile(p7r, [](const Bytes& b) { return ParseP7ClientResponse(b).has_value(); });
    // ---- phase 8
    auto p8h = BuildP8ClientHello(x); CHECK(p8h.size() == kP8ClientHelloSize);
    Hostile(p8h, [](const Bytes& b) { return ParseP8ClientHello(b).has_value(); });
    CHECK(*ParseP8ClientHello(p8h) == x);
    auto p8s = BuildP8ServerHello(x, kem, sig); CHECK(p8s.size() == kP8ServerHelloSize);
    Hostile(p8s, [](const Bytes& b) { return ParseP8ServerHello(b).has_value(); });
    auto p8f = ParseP8ServerHello(p8s);
    CHECK(p8f->server_x25519_public_key == x && p8f->ml_kem_public_key == kem && p8f->ml_dsa_signature == sig);
    auto p8r = BuildP8ClientResponse(ct); CHECK(p8r.size() == kP8ClientResponseSize);
    Hostile(p8r, [](const Bytes& b) { return ParseP8ClientResponse(b).has_value(); });
    CHECK(*ParseP8ClientResponse(p8r) == ct);
    CHECK(!P8ServerAuthContext().empty() && P8ServerAuthContext() != P7ServerAuthContext());
    // ---- message confusion: a message from one phase/type is never accepted as another
    CHECK(!ParseP8ClientHello(p5h));
    CHECK(!ParseP8ServerHello(p7s));
    CHECK(!ParseP7ServerHello(p8s));
    CHECK(!ParseP8ClientResponse(p7r));
    CHECK(!ParseP7ClientResponse(p8r));
    CHECK(!ParseP6ClientResponse(p8r));
    // same-size, different-type messages (ServerHello x25519 field vs ClientResponse) can't be confused either
    CHECK(!ParseP8ClientResponse(p8s));
    TEST_PASS("handshake_wire");
}
