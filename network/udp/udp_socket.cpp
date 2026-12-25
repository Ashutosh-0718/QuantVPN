#include "network/udp/udp_socket.hpp"
#include <arpa/inet.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cerrno>
#include <cstring>
#include <utility>
#include "common/error.hpp"
namespace qvpn::network {
namespace {
std::string Err() { return std::strerror(errno); }
}
UdpSocket UdpSocket::CreateBound(uint16_t port) {
    int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) throw qvpn::NetworkError("socket(): " + Err());
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    a.sin_port = htons(port);
    if (::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) < 0) {
        std::string e = Err(); ::close(fd);
        throw qvpn::NetworkError("bind() on port " + std::to_string(port) + ": " + e);
    }
    return UdpSocket(fd);
}
UdpSocket UdpSocket::CreateEphemeral() { return CreateBound(0); }
UdpSocket::UdpSocket(UdpSocket&& o) noexcept : fd_(o.fd_) { o.fd_ = -1; }
UdpSocket& UdpSocket::operator=(UdpSocket&& o) noexcept {
    if (this != &o) { Close(); fd_ = o.fd_; o.fd_ = -1; }
    return *this;
}
UdpSocket::~UdpSocket() { Close(); }
void UdpSocket::Close() { if (fd_ >= 0) { ::close(fd_); fd_ = -1; } }
void UdpSocket::SendTo(const SocketAddress& dest, const std::vector<uint8_t>& data) {
    if (fd_ < 0) throw qvpn::NetworkError("send on closed socket");
    if (data.size() > kMaxDatagramSize) throw qvpn::NetworkError("datagram too large");
    for (;;) {
        ssize_t n = ::sendto(fd_, data.data(), data.size(), 0, reinterpret_cast<const sockaddr*>(&dest.Raw()), sizeof(sockaddr_in));
        if (n >= 0) return;
        if (errno == EINTR) continue;
        throw qvpn::NetworkError("sendto(): " + Err());
    }
}
std::optional<Datagram> UdpSocket::ReceiveFrom(int timeout_ms) {
    if (fd_ < 0) throw qvpn::NetworkError("receive on closed socket");
    pollfd p{fd_, POLLIN, 0};
    int rc = ::poll(&p, 1, timeout_ms);
    if (rc < 0) { if (errno == EINTR) return std::nullopt; throw qvpn::NetworkError("poll(): " + Err()); }
    if (rc == 0) return std::nullopt;
    std::vector<uint8_t> buf(65536);
    sockaddr_in src{};
    socklen_t len = sizeof(src);
    for (;;) {
        ssize_t n = ::recvfrom(fd_, buf.data(), buf.size(), 0, reinterpret_cast<sockaddr*>(&src), &len);
        if (n >= 0) { buf.resize(static_cast<size_t>(n)); return Datagram{std::move(buf), SocketAddress::FromSockaddrIn(src)}; }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) return std::nullopt;
        throw qvpn::NetworkError("recvfrom(): " + Err());
    }
}
uint16_t UdpSocket::LocalPort() const {
    sockaddr_in a{};
    socklen_t l = sizeof(a);
    if (::getsockname(fd_, reinterpret_cast<sockaddr*>(&a), &l) < 0) throw qvpn::NetworkError("getsockname(): " + Err());
    return ntohs(a.sin_port);
}
}  // namespace qvpn::network
