#include "common/error.hpp"
#include "network/tun/tun_interface.hpp"
#include "test_helpers/check.hpp"
using namespace qvpn::network;
int main() {
    try {
        auto tun = TunInterface::Create("qvtest0");
        CHECK(!tun.Name().empty());
        tun.SetIPv4Address("10.99.0.1", 24);
        tun.SetMtu(1400);
        tun.SetUp();
        CHECK_THROWS(tun.SetMtu(10), qvpn::NetworkError);
        CHECK_THROWS(tun.SetIPv4Address("not-an-ip", 24), qvpn::NetworkError);
        CHECK_THROWS(tun.SetIPv4Address("10.99.0.1", 33), qvpn::NetworkError);
        CHECK(tun.RawFd() >= 0);
        TunInterface moved = std::move(tun);
        CHECK(tun.RawFd() == -1 && moved.RawFd() >= 0);
    } catch (const qvpn::NetworkError& e) {
        std::printf("cannot create TUN here: %s\n", e.what());
        TEST_SKIP("no CAP_NET_ADMIN or /dev/net/tun");
    }
    TEST_PASS("tun_interface");
}
