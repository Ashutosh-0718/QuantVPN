// network/udp/socket_address.hpp - IPv4 endpoint value type.
#pragma once
#include <netinet/in.h>
#include <cstdint>
#include <string>
namespace qvpn::network {
class SocketAddress {
public:
    SocketAddress() = default;
    static SocketAddress Resolve(const std::string& host, uint16_t port);
    static SocketAddress FromSockaddrIn(const sockaddr_in& addr);
    const sockaddr_in& Raw() const { return addr_; }
    std::string ToString() const;
    uint16_t Port() const;
    bool operator==(const SocketAddress& other) const;
    bool operator!=(const SocketAddress& other) const { return !(*this == other); }
private:
    sockaddr_in addr_{};
};
}  // namespace qvpn::network
