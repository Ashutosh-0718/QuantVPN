// network/udp/udp_socket.hpp - RAII UDP socket.
#pragma once
#include <cstdint>
#include <optional>
#include <vector>
#include "network/udp/socket_address.hpp"
namespace qvpn::network {
struct Datagram {
    std::vector<uint8_t> data;
    SocketAddress sender;
};
class UdpSocket {
public:
    static constexpr size_t kMaxDatagramSize = 65507;
    static UdpSocket CreateBound(uint16_t port);  // 0.0.0.0:port (0 = ephemeral)
    static UdpSocket CreateEphemeral();
    UdpSocket(UdpSocket&& other) noexcept;
    UdpSocket& operator=(UdpSocket&& other) noexcept;
    UdpSocket(const UdpSocket&) = delete;
    UdpSocket& operator=(const UdpSocket&) = delete;
    ~UdpSocket();
    void SendTo(const SocketAddress& dest, const std::vector<uint8_t>& data);
    // nullopt on timeout or EINTR (so signal handlers can stop loops).
    std::optional<Datagram> ReceiveFrom(int timeout_ms);
    uint16_t LocalPort() const;
    int RawFd() const { return fd_; }
    void Close();
private:
    explicit UdpSocket(int fd) : fd_(fd) {}
    int fd_ = -1;
};
}  // namespace qvpn::network
