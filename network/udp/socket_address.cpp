#include "network/udp/socket_address.hpp"
#include <arpa/inet.h>
#include <netdb.h>
#include <cstring>
#include "common/error.hpp"
namespace qvpn::network {
SocketAddress SocketAddress::Resolve(const std::string& host, uint16_t port) {
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    addrinfo* res = nullptr;
    int rc = getaddrinfo(host.c_str(), nullptr, &hints, &res);
    if (rc != 0 || res == nullptr) throw qvpn::NetworkError("could not resolve '" + host + "': " + gai_strerror(rc));
    SocketAddress out;
    std::memcpy(&out.addr_, res->ai_addr, sizeof(sockaddr_in));
    out.addr_.sin_port = htons(port);
    freeaddrinfo(res);
    return out;
}
SocketAddress SocketAddress::FromSockaddrIn(const sockaddr_in& addr) { SocketAddress a; a.addr_ = addr; return a; }
std::string SocketAddress::ToString() const {
    char buf[INET_ADDRSTRLEN] = {0};
    inet_ntop(AF_INET, &addr_.sin_addr, buf, sizeof(buf));
    return std::string(buf) + ":" + std::to_string(Port());
}
uint16_t SocketAddress::Port() const { return ntohs(addr_.sin_port); }
bool SocketAddress::operator==(const SocketAddress& o) const {
    return addr_.sin_addr.s_addr == o.addr_.sin_addr.s_addr && addr_.sin_port == o.addr_.sin_port;
}
}  // namespace qvpn::network
