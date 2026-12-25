#include "network/tun/tun_interface.hpp"
#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/if_tun.h>
#include <net/if.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cerrno>
#include <cstring>
#include <utility>
#include "common/error.hpp"
namespace qvpn::network {
namespace {
std::string Err() { return std::strerror(errno); }
// Short-lived AF_INET socket used only for interface ioctls.
struct CtlSocket {
    int fd;
    CtlSocket() : fd(::socket(AF_INET, SOCK_DGRAM, 0)) { if (fd < 0) throw qvpn::NetworkError("ioctl socket: " + Err()); }
    ~CtlSocket() { ::close(fd); }
};
}  // namespace
TunInterface TunInterface::Create(const std::string& name_hint) {
    int fd = ::open("/dev/net/tun", O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        std::string e = Err();
        throw qvpn::NetworkError("cannot open /dev/net/tun (" + e + "). Creating a TUN device requires root or CAP_NET_ADMIN, and the tun kernel module.");
    }
    ifreq ifr{};
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
    if (!name_hint.empty()) std::strncpy(ifr.ifr_name, name_hint.c_str(), IFNAMSIZ - 1);
    if (::ioctl(fd, TUNSETIFF, &ifr) < 0) {
        std::string e = Err(); ::close(fd);
        throw qvpn::NetworkError("TUNSETIFF failed (" + e + "). Are you root / do you have CAP_NET_ADMIN?");
    }
    return TunInterface(fd, ifr.ifr_name);
}
TunInterface::TunInterface(TunInterface&& o) noexcept : fd_(o.fd_), name_(std::move(o.name_)) { o.fd_ = -1; }
TunInterface& TunInterface::operator=(TunInterface&& o) noexcept {
    if (this != &o) { Close(); fd_ = o.fd_; name_ = std::move(o.name_); o.fd_ = -1; }
    return *this;
}
TunInterface::~TunInterface() { Close(); }
void TunInterface::Close() { if (fd_ >= 0) { ::close(fd_); fd_ = -1; } }
void TunInterface::SetIPv4Address(const std::string& address, int prefix_len) {
    if (prefix_len < 0 || prefix_len > 32) throw qvpn::NetworkError("invalid prefix length");
    CtlSocket s;
    ifreq ifr{};
    std::strncpy(ifr.ifr_name, name_.c_str(), IFNAMSIZ - 1);
    auto* sin = reinterpret_cast<sockaddr_in*>(&ifr.ifr_addr);
    sin->sin_family = AF_INET;
    if (inet_pton(AF_INET, address.c_str(), &sin->sin_addr) != 1) throw qvpn::NetworkError("invalid IPv4 address: " + address);
    if (::ioctl(s.fd, SIOCSIFADDR, &ifr) < 0) throw qvpn::NetworkError("SIOCSIFADDR: " + Err());
    uint32_t mask = prefix_len == 0 ? 0 : htonl(~uint32_t(0) << (32 - prefix_len));
    sin->sin_addr.s_addr = mask;
    if (::ioctl(s.fd, SIOCSIFNETMASK, &ifr) < 0) throw qvpn::NetworkError("SIOCSIFNETMASK: " + Err());
}
void TunInterface::SetMtu(int mtu) {
    if (mtu < 576 || mtu > 9000) throw qvpn::NetworkError("MTU out of range (576..9000)");
    CtlSocket s;
    ifreq ifr{};
    std::strncpy(ifr.ifr_name, name_.c_str(), IFNAMSIZ - 1);
    ifr.ifr_mtu = mtu;
    if (::ioctl(s.fd, SIOCSIFMTU, &ifr) < 0) throw qvpn::NetworkError("SIOCSIFMTU: " + Err());
}
void TunInterface::SetUp() {
    CtlSocket s;
    ifreq ifr{};
    std::strncpy(ifr.ifr_name, name_.c_str(), IFNAMSIZ - 1);
    if (::ioctl(s.fd, SIOCGIFFLAGS, &ifr) < 0) throw qvpn::NetworkError("SIOCGIFFLAGS: " + Err());
    ifr.ifr_flags |= (IFF_UP | IFF_RUNNING);
    if (::ioctl(s.fd, SIOCSIFFLAGS, &ifr) < 0) throw qvpn::NetworkError("SIOCSIFFLAGS: " + Err());
}
std::optional<std::vector<uint8_t>> TunInterface::Read(int timeout_ms) {
    pollfd p{fd_, POLLIN, 0};
    int rc = ::poll(&p, 1, timeout_ms);
    if (rc < 0) { if (errno == EINTR) return std::nullopt; throw qvpn::NetworkError("poll(tun): " + Err()); }
    if (rc == 0) return std::nullopt;
    std::vector<uint8_t> buf(65536);
    for (;;) {
        ssize_t n = ::read(fd_, buf.data(), buf.size());
        if (n >= 0) { buf.resize(static_cast<size_t>(n)); return buf; }
        if (errno == EINTR) continue;
        if (errno == EAGAIN) return std::nullopt;
        throw qvpn::NetworkError("read(tun): " + Err());
    }
}
void TunInterface::Write(const std::vector<uint8_t>& packet) {
    for (;;) {
        ssize_t n = ::write(fd_, packet.data(), packet.size());
        if (n >= 0) return;
        if (errno == EINTR) continue;
        throw qvpn::NetworkError("write(tun): " + Err());
    }
}
}  // namespace qvpn::network
