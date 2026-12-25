// Real kernel TUN + real UDP sockets + the real bridge loop + Session (incl. a re-key under traffic). Self-skips (77) without CAP_NET_ADMIN.
#include <arpa/inet.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <set>
#include <thread>
#include "common/error.hpp"
#include "crypto/symmetric/key_utils.hpp"
#include "network/tun/tun_interface.hpp"
#include "network/tun_udp_bridge.hpp"
#include "session/session.hpp"
#include "test_helpers/check.hpp"
#include "test_helpers/raw_packet_utils.hpp"
using namespace qvpn;
using namespace qvpn::network;
using protocol::PacketType;
using Bytes = std::vector<uint8_t>;

static session::ChannelKeys Keys(uint64_t sid, const Bytes& send, const Bytes& recv, const Bytes& siv, const Bytes& riv) {
    session::ChannelKeys k; k.rekey_secret = Bytes(48, 0x5A); k.session_id = sid; k.send_key = send; k.recv_key = recv;
    std::copy(siv.begin(), siv.end(), k.send_iv.begin()); std::copy(riv.begin(), riv.end(), k.recv_iv.begin());
    return k;
}
static uint64_t NowMs() { return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count()); }
static session::SessionConfig Cfg(bool client) { session::SessionConfig c; c.is_client = client; return c; }
static bool Contains(const Bytes& hay, const Bytes& needle) { return std::search(hay.begin(), hay.end(), needle.begin(), needle.end()) != hay.end(); }
static Bytes RecvPayload(int fd, int timeout_ms) {
    pollfd p{fd, POLLIN, 0};
    if (poll(&p, 1, timeout_ms) <= 0) return {};
    Bytes b(2048);
    ssize_t n = recv(fd, b.data(), b.size(), 0);
    b.resize(n > 0 ? static_cast<size_t>(n) : 0);
    return b;
}
int main() {
    logging::Logger::Instance().SetLevel(logging::Level::kError);
    try {
        auto tun = TunInterface::Create("qvbr0");
        tun.SetIPv4Address("10.77.0.1", 24); tun.SetMtu(1400); tun.SetUp();

        auto bridge_sock = UdpSocket::CreateBound(0), peer_sock = UdpSocket::CreateBound(0);
        auto bridge_addr = SocketAddress::Resolve("127.0.0.1", bridge_sock.LocalPort());
        auto peer_addr = SocketAddress::Resolve("127.0.0.1", peer_sock.LocalPort());
        const uint64_t sid = 0xA1B2C3D4E5F60718ULL;
        Bytes k1 = crypto::GenerateRandomBytes(32), k2 = crypto::GenerateRandomBytes(32), iv1 = crypto::GenerateRandomBytes(4), iv2 = crypto::GenerateRandomBytes(4);
        session::Session bridge_chan(Keys(sid, k1, k2, iv1, iv2), Cfg(false), NowMs), peer_chan(Keys(sid, k2, k1, iv2, iv1), Cfg(true), NowMs);
        std::atomic<bool> stop{false}, no_rekey{false};
        BridgeExit exit_reason = BridgeExit::kStopRequested;
        std::thread bridge([&] { exit_reason = RunTunUdpBridge(tun, bridge_sock, peer_addr, bridge_chan, stop, no_rekey, logging::Logger::Instance()); });

        int app = socket(AF_INET, SOCK_DGRAM, 0);
        sockaddr_in local{}; local.sin_family = AF_INET; inet_pton(AF_INET, "10.77.0.1", &local.sin_addr);
        CHECK(bind(app, reinterpret_cast<sockaddr*>(&local), sizeof(local)) == 0);
        socklen_t ll = sizeof(local); getsockname(app, reinterpret_cast<sockaddr*>(&local), &ll);
        const uint16_t app_port = ntohs(local.sin_port);
        auto inject = [&](const Bytes& payload, const std::string& src = "10.77.0.2") {
            return qvpn::testutil::BuildIpv4Udp(src, "10.77.0.1", 9999, app_port, payload);
        };

        // ---- 1. outbound: app -> kernel -> TUN -> bridge -> encrypted UDP -> peer
        Bytes secret = {'h','e','l','l','o','-','t','h','r','o','u','g','h','-','t','u','n'};
        sockaddr_in dst{}; dst.sin_family = AF_INET; dst.sin_port = htons(9); inet_pton(AF_INET, "10.77.0.2", &dst.sin_addr);
        CHECK(sendto(app, secret.data(), secret.size(), 0, reinterpret_cast<sockaddr*>(&dst), sizeof(dst)) >= 0);
        bool got_out = false;
        std::set<uint64_t> seen_seqs;
        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(4);
        while (!got_out && std::chrono::steady_clock::now() < deadline) {
            auto dg = peer_sock.ReceiveFrom(200);   // other kernel-originated packets (IPv6 ND...) may come first
            if (!dg) continue;
            CHECK(!Contains(dg->data, secret));      // plaintext never on the wire
            CHECK(dg->data[0] == protocol::kProtocolVersion && dg->data[1] == 5);  // current version, DATA
            auto r = peer_chan.Open(dg->data);
            CHECK(r.status == session::OpenStatus::kOk);
            if ((r.payload[0] >> 4) == 4 && r.payload[9] == 17 && Contains(r.payload, secret)) got_out = true;
        }
        CHECK(got_out);

        // ---- 2. inbound: peer -> encrypted UDP -> bridge -> TUN -> kernel -> app
        Bytes reply = {'r','e','p','l','y'};
        auto wire = peer_chan.Protect(PacketType::kData, inject(reply));
        peer_sock.SendTo(bridge_addr, wire);
        CHECK(RecvPayload(app, 3000) == reply);

        // ---- 3. REPLAY through the real stack: the identical datagram again is dropped, not delivered twice
        peer_sock.SendTo(bridge_addr, wire);
        peer_sock.SendTo(bridge_addr, wire);
        CHECK(RecvPayload(app, 600).empty());

        // ---- 4. tampered ciphertext / tampered header are dropped
        Bytes t1 = peer_chan.Protect(PacketType::kData, inject({'t','1'}));
        t1[25] ^= 1;
        peer_sock.SendTo(bridge_addr, t1);
        Bytes t2 = peer_chan.Protect(PacketType::kData, inject({'t','2'}));
        t2[19] ^= 1;                                   // low byte of the sequence number (authenticated)
        peer_sock.SendTo(bridge_addr, t2);
        CHECK(RecvPayload(app, 600).empty());

        // ---- 5. valid packet for a DIFFERENT session id is dropped
        {
            session::SecureChannel other(Keys(sid ^ 1, k2, k1, iv2, iv1));
            peer_sock.SendTo(bridge_addr, other.Protect(PacketType::kData, inject({'o'})));
            CHECK(RecvPayload(app, 600).empty());
        }
        // ---- 6. valid ciphertext from a NON-peer source is dropped
        {
            auto attacker = UdpSocket::CreateBound(0);
            attacker.SendTo(bridge_addr, peer_chan.Protect(PacketType::kData, inject({'s'})));
            CHECK(RecvPayload(app, 600).empty());
        }
        // ---- 7. runts, garbage, handshake-type packets: dropped, bridge unaffected
        peer_sock.SendTo(bridge_addr, Bytes(5, 0xAA));
        peer_sock.SendTo(bridge_addr, Bytes(64, 0xAA));
        { Bytes hs(100, 0); hs[0] = 1; hs[1] = 4; peer_sock.SendTo(bridge_addr, hs); }
        CHECK(RecvPayload(app, 400).empty());

        // ---- 8. reordered delivery inside the window works (later packet first, then the earlier one)
        Bytes early = peer_chan.Protect(PacketType::kData, inject({'e','a','r','l','y'}));
        Bytes late = peer_chan.Protect(PacketType::kData, inject({'l','a','t','e'}));
        peer_sock.SendTo(bridge_addr, late);
        CHECK(RecvPayload(app, 3000) == (Bytes{'l','a','t','e'}));
        peer_sock.SendTo(bridge_addr, early);
        CHECK(RecvPayload(app, 3000) == (Bytes{'e','a','r','l','y'}));

        // ---- 9. KEEPALIVE is accepted silently; the bridge is still alive afterwards
        peer_sock.SendTo(bridge_addr, peer_chan.Protect(PacketType::kKeepalive, {}));
        Bytes again = {'a','l','i','v','e'};
        peer_sock.SendTo(bridge_addr, peer_chan.Protect(PacketType::kData, inject(again)));
        CHECK(RecvPayload(app, 3000) == again);

        // ---- 10. authenticated CLOSE ends the bridge with kPeerClosed; a FORGED close does not
        { Bytes forged = peer_chan.Protect(PacketType::kData, {1}); forged[1] = 8; peer_sock.SendTo(bridge_addr, forged); }
        std::this_thread::sleep_for(std::chrono::milliseconds(400));
        peer_sock.SendTo(bridge_addr, peer_chan.Protect(PacketType::kClose, {}));
        bridge.join();
        CHECK(exit_reason == BridgeExit::kPeerClosed);
        CHECK(bridge_chan.TotalStats().replayed >= 2 && bridge_chan.TotalStats().auth_failed >= 3 && bridge_chan.TotalStats().wrong_session >= 1);

        // ---- 11. local stop sends an authenticated CLOSE to the peer
        {
            session::Session b2(Keys(7, k1, k2, iv1, iv2), Cfg(false), NowMs), p2(Keys(7, k2, k1, iv2, iv1), Cfg(true), NowMs);
            std::atomic<bool> stop2{false};
            BridgeExit r2 = BridgeExit::kPeerClosed;
            std::thread t([&] { r2 = RunTunUdpBridge(tun, bridge_sock, peer_addr, b2, stop2, no_rekey, logging::Logger::Instance()); });
            std::this_thread::sleep_for(std::chrono::milliseconds(300));
            stop2 = true; t.join();
            CHECK(r2 == BridgeExit::kStopRequested);
            bool got_close = false;
            while (auto dg = peer_sock.ReceiveFrom(300)) { auto o = p2.Open(dg->data); if (o.status == session::OpenStatus::kOk && o.type == PacketType::kClose) got_close = true; }
            CHECK(got_close);
        }
        // ---- 12. RE-KEY UNDER TRAFFIC through the real stack: manual re-key on the bridge side, traffic keeps flowing
        {
            session::Session b3(Keys(9, k1, k2, iv1, iv2), Cfg(false), NowMs), p3(Keys(9, k2, k1, iv2, iv1), Cfg(true), NowMs);
            std::atomic<bool> stop3{false}, rk3{false};
            BridgeExit r3 = BridgeExit::kPeerClosed;
            std::thread t([&] { r3 = RunTunUdpBridge(tun, bridge_sock, peer_addr, b3, stop3, rk3, logging::Logger::Instance()); });
            while (peer_sock.ReceiveFrom(50)) {}                        // drain leftovers
            auto pump = [&](int ms) {                                   // peer side event loop, driven by the test
                const auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
                while (std::chrono::steady_clock::now() < end) {
                    for (auto& p : p3.Poll()) peer_sock.SendTo(bridge_addr, p);
                    if (auto dg = peer_sock.ReceiveFrom(50)) {
                        auto o = p3.Open(dg->data);
                        for (auto& r : o.replies) peer_sock.SendTo(bridge_addr, r);
                    }
                }
            };
            Bytes before = {'b','e','f','o','r','e'}, after = {'a','f','t','e','r','!'};
            peer_sock.SendTo(bridge_addr, p3.Protect(PacketType::kData, inject(before)));
            CHECK(RecvPayload(app, 3000) == before);
            rk3 = true;
            const auto limit = std::chrono::steady_clock::now() + std::chrono::seconds(6);
            while (p3.completed_rekeys() < 1 && std::chrono::steady_clock::now() < limit) pump(100);
            CHECK(p3.completed_rekeys() == 1 && p3.epoch() == 1);
            peer_sock.SendTo(bridge_addr, p3.Protect(PacketType::kData, inject(after)));   // now under epoch 1
            Bytes got = RecvPayload(app, 3000);
            CHECK(got == after);
            // traffic in the other direction is protected under the new epoch as well
            Bytes down = {'d','o','w','n','n','e','w'};
            CHECK(sendto(app, down.data(), down.size(), 0, reinterpret_cast<sockaddr*>(&dst), sizeof(dst)) >= 0);
            bool got_down = false;
            const auto lim2 = std::chrono::steady_clock::now() + std::chrono::seconds(4);
            while (!got_down && std::chrono::steady_clock::now() < lim2) {
                auto dg = peer_sock.ReceiveFrom(200);
                if (!dg) continue;
                CHECK(!Contains(dg->data, down));
                CHECK(session::SecureChannel::PeekEpoch(dg->data).value_or(99) == 1);
                auto o = p3.Open(dg->data);
                if (o.status == session::OpenStatus::kOk && o.type == PacketType::kData && Contains(o.payload, down)) got_down = true;
            }
            CHECK(got_down);
            stop3 = true; t.join();
            CHECK(r3 == BridgeExit::kStopRequested);
            CHECK(b3.epoch() == 1 && b3.completed_rekeys() == 1 && b3.status() == session::SessionStatus::kActive);
        }
        // ---- 13. inner-packet validation: only packets with a source inside the VPN subnet reach the TUN
        {
            session::Session b4(Keys(11, k1, k2, iv1, iv2), Cfg(false), NowMs), p4(Keys(11, k2, k1, iv2, iv1), Cfg(true), NowMs);
            std::atomic<bool> stop4{false}, rk4{false};
            BridgeOptions opts; opts.inbound_filter = MakeServerIngressFilter("10.77.0.1", 24);
            std::thread t([&] { RunTunUdpBridge(tun, bridge_sock, peer_addr, b4, stop4, rk4, logging::Logger::Instance(), opts); });
            while (peer_sock.ReceiveFrom(50)) {}
            auto send = [&](const Bytes& ip) { peer_sock.SendTo(bridge_addr, p4.Protect(PacketType::kData, ip)); };
            Bytes ok = {'v','a','l','i','d'};
            send(inject(ok, "10.77.0.2"));
            CHECK(RecvPayload(app, 3000) == ok);                                  // legitimate client address
            send(inject({'s','p','o','o','f'}, "10.99.0.5"));                      // spoofed source outside the subnet
            send(inject({'s','e','l','f'}, "10.77.0.1"));                          // claims to be the server
            { Bytes trunc = inject({'t','r','u','n','c'}, "10.77.0.2"); trunc.pop_back(); send(trunc); }   // length mismatch
            send(Bytes{0x60, 0, 0, 0});                                            // not IPv4
            CHECK(RecvPayload(app, 700).empty());
            send(inject(ok, "10.77.0.3"));                                         // still alive afterwards
            CHECK(RecvPayload(app, 3000) == ok);
            stop4 = true; t.join();
        }
        close(app);
    } catch (const qvpn::NetworkError& e) {
        std::printf("cannot run TUN test here: %s\n", e.what());
        TEST_SKIP("no CAP_NET_ADMIN or /dev/net/tun");
    }
    TEST_PASS("tun_secure_bridge");
}
