#include <pthread.h>
#include <signal.h>
#include <chrono>
#include <thread>
#include "common/error.hpp"
#include "network/udp/udp_socket.hpp"
#include "test_helpers/check.hpp"
using namespace qvpn::network;
static void Noop(int) {}
int main() {
    auto a = UdpSocket::CreateBound(0);
    auto b = UdpSocket::CreateEphemeral();
    auto dest = SocketAddress::Resolve("127.0.0.1", a.LocalPort());
    b.SendTo(dest, {1, 2, 3, 4});
    auto dg = a.ReceiveFrom(1000);
    CHECK(dg.has_value());
    CHECK((dg->data == std::vector<uint8_t>{1, 2, 3, 4}));
    CHECK(dg->sender.Port() == b.LocalPort());
    // timeout
    auto t0 = std::chrono::steady_clock::now();
    CHECK(!a.ReceiveFrom(50).has_value());
    CHECK(std::chrono::steady_clock::now() - t0 >= std::chrono::milliseconds(40));
    // oversize
    CHECK_THROWS(b.SendTo(dest, std::vector<uint8_t>(UdpSocket::kMaxDatagramSize + 1)), qvpn::NetworkError);
    // move semantics
    UdpSocket c = std::move(a);
    CHECK(a.RawFd() == -1 && c.RawFd() >= 0);
    // port already in use
    CHECK_THROWS(UdpSocket::CreateBound(c.LocalPort()), qvpn::NetworkError);
    // Regression (Phase 2): a signal during poll() must NOT throw; it returns nullopt so the
    // caller's loop can observe its stop flag.
    struct sigaction sa{}; sa.sa_handler = Noop; sigemptyset(&sa.sa_mask); sa.sa_flags = 0;
    sigaction(SIGUSR1, &sa, nullptr);
    pthread_t self = pthread_self();
    std::thread killer([&] { std::this_thread::sleep_for(std::chrono::milliseconds(100)); pthread_kill(self, SIGUSR1); });
    auto s0 = std::chrono::steady_clock::now();
    bool threw = false;
    try { (void)c.ReceiveFrom(3000); } catch (...) { threw = true; }
    killer.join();
    CHECK(!threw);
    CHECK(std::chrono::steady_clock::now() - s0 < std::chrono::milliseconds(2500));
    TEST_PASS("udp_socket");
}
