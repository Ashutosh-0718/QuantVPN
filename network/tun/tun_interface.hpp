// network/tun/tun_interface.hpp - RAII Linux TUN device (needs root / CAP_NET_ADMIN).
#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <vector>
namespace qvpn::network {
constexpr int kDefaultTunMtu = 1400;
class TunInterface {
public:
    static TunInterface Create(const std::string& name_hint);
    TunInterface(TunInterface&& other) noexcept;
    TunInterface& operator=(TunInterface&& other) noexcept;
    TunInterface(const TunInterface&) = delete;
    TunInterface& operator=(const TunInterface&) = delete;
    ~TunInterface();
    const std::string& Name() const { return name_; }
    int RawFd() const { return fd_; }
    void SetIPv4Address(const std::string& address, int prefix_len);
    void SetMtu(int mtu);
    void SetUp();
    // One IP packet, or nullopt on timeout/EINTR.
    std::optional<std::vector<uint8_t>> Read(int timeout_ms);
    void Write(const std::vector<uint8_t>& packet);
    void Close();
private:
    TunInterface(int fd, std::string name) : fd_(fd), name_(std::move(name)) {}
    int fd_ = -1;
    std::string name_;
};
}  // namespace qvpn::network
