// network/ip_packet.hpp - strict validation of the IPv4 packets that come OUT of the encrypted tunnel.
//
// Authenticated does not mean well-behaved: a decrypted packet is attacker-influenced data if the peer is buggy or
// compromised. Before a packet is written into the local TUN we check that it is a well-formed IPv4 header and that
// its addresses fit the tunnel's addressing plan:
//   server side: the source must be inside the VPN subnet (and not the server's own / network / broadcast address),
//                so a client cannot inject packets that claim to come from somewhere else (spoofing);
//   client side: the destination must be the client's own tunnel address.
// This is defence in depth; the firewall script adds the same source rule in the kernel's forward path.
#pragma once
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>
namespace qvpn::network {
struct Ipv4Header {
    uint32_t src = 0, dst = 0;   // host byte order
    uint8_t protocol = 0, ihl_bytes = 0;
    uint16_t total_length = 0;
};
// Strict: version 4, 20 <= header length <= packet size, total_length == packet size, no fragment/option tricks needed.
std::optional<Ipv4Header> ParseIpv4(const std::vector<uint8_t>& packet);
std::optional<uint32_t> ParseIpv4Address(const std::string& dotted);   // exactly "a.b.c.d", each 0-255

enum class PacketVerdict { kAccept, kMalformed, kBadSource, kBadDestination };
const char* PacketVerdictName(PacketVerdict v);
using PacketFilter = std::function<PacketVerdict(const std::vector<uint8_t>&)>;

// Server ingress: source must be in subnet/prefix and not equal to `own_address`, the network or the broadcast address.
PacketFilter MakeServerIngressFilter(const std::string& own_address, int prefix_len);
// Client ingress: destination must equal `own_address`.
PacketFilter MakeClientIngressFilter(const std::string& own_address);
}  // namespace qvpn::network
