#include "common/error.hpp"
#include "network/udp/socket_address.hpp"
#include "test_helpers/check.hpp"
using qvpn::network::SocketAddress;
int main() {
    auto a = SocketAddress::Resolve("127.0.0.1", 5000);
    CHECK(a.ToString() == "127.0.0.1:5000");
    CHECK(a.Port() == 5000);
    CHECK(a == SocketAddress::Resolve("127.0.0.1", 5000));
    CHECK(a != SocketAddress::Resolve("127.0.0.1", 5001));
    CHECK(a != SocketAddress::Resolve("127.0.0.2", 5000));
    auto b = SocketAddress::FromSockaddrIn(a.Raw());
    CHECK(a == b);
    CHECK_THROWS(SocketAddress::Resolve("host.invalid", 1), qvpn::NetworkError);
    TEST_PASS("socket_address");
}
