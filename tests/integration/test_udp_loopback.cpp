#include <atomic>
#include <thread>
#include "network/udp/udp_socket.hpp"
#include "test_helpers/check.hpp"
using namespace qvpn::network;
int main() {
    auto server = UdpSocket::CreateBound(0);
    auto client = UdpSocket::CreateEphemeral();
    std::atomic<bool> stop{false};
    std::thread echo([&] {
        while (!stop) {
            auto dg = server.ReceiveFrom(50);
            if (dg) server.SendTo(dg->sender, dg->data);
        }
    });
    auto dest = SocketAddress::Resolve("127.0.0.1", server.LocalPort());
    for (size_t size : {size_t(1), size_t(16), size_t(512), size_t(1400), size_t(8000)}) {
        std::vector<uint8_t> msg(size);
        for (size_t i = 0; i < size; ++i) msg[i] = static_cast<uint8_t>(i * 7 + size);
        client.SendTo(dest, msg);
        auto reply = client.ReceiveFrom(2000);
        CHECK(reply.has_value());
        CHECK(reply->data == msg);
        CHECK(reply->sender == dest);
    }
    stop = true;
    echo.join();
    TEST_PASS("udp_loopback");
}
