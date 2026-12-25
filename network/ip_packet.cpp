#include "network/ip_packet.hpp"
#include <cstdio>
#include "common/error.hpp"
namespace qvpn::network {
namespace {
uint32_t Be32(const uint8_t* p) { return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | p[3]; }
}  // namespace
std::optional<Ipv4Header> ParseIpv4(const std::vector<uint8_t>& p) {
    if (p.size() < 20 || p.size() > 65535) return std::nullopt;
    if ((p[0] >> 4) != 4) return std::nullopt;
    Ipv4Header h;
    h.ihl_bytes = static_cast<uint8_t>((p[0] & 0x0f) * 4);
    if (h.ihl_bytes < 20 || h.ihl_bytes > p.size()) return std::nullopt;
    h.total_length = static_cast<uint16_t>((p[2] << 8) | p[3]);
    if (h.total_length != p.size()) return std::nullopt;
    h.protocol = p[9];
    h.src = Be32(&p[12]);
    h.dst = Be32(&p[16]);
    return h;
}
std::optional<uint32_t> ParseIpv4Address(const std::string& s) {
    unsigned a, b, c, d; char tail;
    if (std::sscanf(s.c_str(), "%u.%u.%u.%u%c", &a, &b, &c, &d, &tail) != 4) return std::nullopt;
    if (a > 255 || b > 255 || c > 255 || d > 255) return std::nullopt;
    for (char ch : s) if (!((ch >= '0' && ch <= '9') || ch == '.')) return std::nullopt;
    return (a << 24) | (b << 16) | (c << 8) | d;
}
const char* PacketVerdictName(PacketVerdict v) {
    switch (v) {
        case PacketVerdict::kAccept: return "accepted";
        case PacketVerdict::kMalformed: return "malformed IPv4 packet";
        case PacketVerdict::kBadSource: return "source address outside the VPN subnet";
        case PacketVerdict::kBadDestination: return "destination is not this host's tunnel address";
    }
    return "?";
}
PacketFilter MakeServerIngressFilter(const std::string& own_address, int prefix_len) {
    auto own = ParseIpv4Address(own_address);
    if (!own || prefix_len < 1 || prefix_len > 30) throw qvpn::ConfigError("invalid tunnel address/prefix for packet validation (prefix must be 1-30)");
    const uint32_t mask = ~uint32_t(0) << (32 - prefix_len);
    const uint32_t net = *own & mask, bcast = net | ~mask, self = *own;
    return [=](const std::vector<uint8_t>& pkt) {
        auto h = ParseIpv4(pkt);
        if (!h) return PacketVerdict::kMalformed;
        if ((h->src & mask) != net || h->src == self || h->src == net || h->src == bcast) return PacketVerdict::kBadSource;
        return PacketVerdict::kAccept;
    };
}
PacketFilter MakeClientIngressFilter(const std::string& own_address) {
    auto own = ParseIpv4Address(own_address);
    if (!own) throw qvpn::ConfigError("invalid tunnel address for packet validation");
    const uint32_t self = *own;
    return [=](const std::vector<uint8_t>& pkt) {
        auto h = ParseIpv4(pkt);
        if (!h) return PacketVerdict::kMalformed;
        if (h->dst != self) return PacketVerdict::kBadDestination;
        return PacketVerdict::kAccept;
    };
}
}  // namespace qvpn::network
