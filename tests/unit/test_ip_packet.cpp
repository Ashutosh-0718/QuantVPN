#include <random>
#include "common/error.hpp"
#include "network/ip_packet.hpp"
#include "test_helpers/check.hpp"
#include "test_helpers/raw_packet_utils.hpp"
using namespace qvpn::network;
using Bytes = std::vector<uint8_t>;
using qvpn::testutil::BuildIpv4Udp;
int main() {
    // ---- address parsing is strict ----
    CHECK(ParseIpv4Address("10.8.0.1").value() == 0x0A080001);
    CHECK(ParseIpv4Address("255.255.255.255").value() == 0xFFFFFFFFu);
    for (const char* bad : {"", "10.8.0", "10.8.0.1.2", "256.1.1.1", "10.8.0.-1", "10.8.0.1 ", " 10.8.0.1", "a.b.c.d", "10.8.0.1x", "10..0.1", "0x0a.8.0.1"})
        CHECK(!ParseIpv4Address(bad).has_value());

    // ---- header parsing ----
    Bytes good = BuildIpv4Udp("10.8.0.2", "1.2.3.4", 1000, 53, {1, 2, 3});
    auto h = ParseIpv4(good);
    CHECK(h && h->src == 0x0A080002 && h->dst == 0x01020304 && h->protocol == 17 && h->total_length == good.size() && h->ihl_bytes == 20);
    { Bytes b = good; b[0] = 0x65; CHECK(!ParseIpv4(b)); }                         // IPv6-looking / version != 4
    { Bytes b = good; b[0] = 0x44; CHECK(!ParseIpv4(b)); }                         // header length 16 < 20
    { Bytes b = good; b[0] = 0x4F; CHECK(!ParseIpv4(b)); }                         // header length 60 > packet
    { Bytes b = good; b[3] = uint8_t(b[3] + 1); CHECK(!ParseIpv4(b)); }            // total length too big
    { Bytes b = good; b[3] = uint8_t(b[3] - 1); CHECK(!ParseIpv4(b)); }            // total length too small
    { Bytes b = good; b.push_back(0); CHECK(!ParseIpv4(b)); }                      // trailing byte
    CHECK(!ParseIpv4({}));
    CHECK(!ParseIpv4(Bytes(19, 0x45)));
    for (size_t n = 0; n < good.size(); ++n) CHECK(!ParseIpv4(Bytes(good.begin(), good.begin() + n)));   // every truncation
    { Bytes b(70000, 0); b[0] = 0x45; CHECK(!ParseIpv4(b)); }

    // ---- server ingress: source must be inside the VPN subnet ----
    auto srv = MakeServerIngressFilter("10.8.0.1", 24);
    auto pk = [&](const char* src, const char* dst = "8.8.8.8") { return BuildIpv4Udp(src, dst, 1, 2, {9}); };
    CHECK(srv(pk("10.8.0.2")) == PacketVerdict::kAccept);
    CHECK(srv(pk("10.8.0.254")) == PacketVerdict::kAccept);
    CHECK(srv(pk("10.8.1.2")) == PacketVerdict::kBadSource);          // outside the /24
    CHECK(srv(pk("10.7.255.255")) == PacketVerdict::kBadSource);
    CHECK(srv(pk("192.168.1.5")) == PacketVerdict::kBadSource);       // spoofed LAN address
    CHECK(srv(pk("8.8.8.8")) == PacketVerdict::kBadSource);
    CHECK(srv(pk("0.0.0.0")) == PacketVerdict::kBadSource);
    CHECK(srv(pk("10.8.0.1")) == PacketVerdict::kBadSource);          // claims to be the server
    CHECK(srv(pk("10.8.0.0")) == PacketVerdict::kBadSource);          // network address
    CHECK(srv(pk("10.8.0.255")) == PacketVerdict::kBadSource);        // broadcast address
    CHECK(srv(pk("127.0.0.1")) == PacketVerdict::kBadSource);
    CHECK(srv(Bytes(10, 0x45)) == PacketVerdict::kMalformed);
    { Bytes v6(40, 0); v6[0] = 0x60; CHECK(srv(v6) == PacketVerdict::kMalformed); }
    // destination is NOT restricted on the server (clients talk to the Internet)
    CHECK(srv(pk("10.8.0.2", "203.0.113.9")) == PacketVerdict::kAccept);
    auto srv30 = MakeServerIngressFilter("10.9.9.1", 30);             // /30: only .2 is usable
    CHECK(srv30(pk("10.9.9.2")) == PacketVerdict::kAccept);
    CHECK(srv30(pk("10.9.9.3")) == PacketVerdict::kBadSource && srv30(pk("10.9.9.0")) == PacketVerdict::kBadSource && srv30(pk("10.9.9.4")) == PacketVerdict::kBadSource);
    CHECK_THROWS(MakeServerIngressFilter("10.8.0.1", 0), qvpn::ConfigError);
    CHECK_THROWS(MakeServerIngressFilter("10.8.0.1", 31), qvpn::ConfigError);
    CHECK_THROWS(MakeServerIngressFilter("nonsense", 24), qvpn::ConfigError);

    // ---- client ingress: destination must be our tunnel address ----
    auto cli = MakeClientIngressFilter("10.8.0.2");
    CHECK(cli(pk("1.2.3.4", "10.8.0.2")) == PacketVerdict::kAccept);   // Internet source is fine on the client
    CHECK(cli(pk("1.2.3.4", "10.8.0.3")) == PacketVerdict::kBadDestination);
    CHECK(cli(pk("1.2.3.4", "8.8.8.8")) == PacketVerdict::kBadDestination);
    CHECK(cli(pk("1.2.3.4", "255.255.255.255")) == PacketVerdict::kBadDestination);
    CHECK(cli(Bytes(3, 1)) == PacketVerdict::kMalformed);
    CHECK_THROWS(MakeClientIngressFilter("10.8.0"), qvpn::ConfigError);

    // ---- hostile input: random bytes never crash and are never accepted by the server filter unless they happen to be valid ----
    std::mt19937_64 rng(3);
    int accepted = 0;
    for (int i = 0; i < 100000; ++i) {
        Bytes b(rng() % 80);
        for (auto& x : b) x = uint8_t(rng());
        if (srv(b) == PacketVerdict::kAccept) ++accepted;
        cli(b);
    }
    CHECK(accepted == 0);   // a random packet must pass version, IHL, exact total length AND a source inside 10.8.0.0/24
    for (int i = 0; i < 20000; ++i) { Bytes m = good; m[rng() % m.size()] ^= uint8_t(1 + rng() % 255); srv(m); cli(m); }
    TEST_PASS("ip_packet");
}
