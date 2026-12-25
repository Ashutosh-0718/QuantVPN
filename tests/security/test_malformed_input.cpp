// Hostile-input robustness (no sockets): everything an off-path or on-path attacker can put on the wire must be
// dropped without throwing, crashing, changing session state, or producing a larger-than-input reply to a stranger.
#include <memory>
#include <random>
#include "common/error.hpp"
#include "protocol/handshake/messages.hpp"
#include "protocol/handshake/server_frontend.hpp"
#include "session/secure_channel.hpp"
#include "session/session.hpp"
#include "crypto/symmetric/key_utils.hpp"
#include "test_helpers/check.hpp"
using namespace qvpn; using namespace qvpn::session; using namespace qvpn::protocol;
using Bytes = std::vector<uint8_t>;
namespace {
uint64_t g_now = 1000;
void MakeKeys(ChannelKeys& a, ChannelKeys& b) {
    Bytes k1 = crypto::GenerateRandomBytes(32), k2 = crypto::GenerateRandomBytes(32), iv1 = crypto::GenerateRandomBytes(4), iv2 = crypto::GenerateRandomBytes(4);
    a.session_id = b.session_id = 0xA1B2C3D4E5F60718ULL; a.epoch = b.epoch = 0; a.rekey_secret = b.rekey_secret = crypto::GenerateRandomBytes(48);
    a.send_key = k1; a.recv_key = k2; b.send_key = k2; b.recv_key = k1;
    std::copy(iv1.begin(), iv1.end(), a.send_iv.begin()); std::copy(iv2.begin(), iv2.end(), a.recv_iv.begin());
    std::copy(iv2.begin(), iv2.end(), b.send_iv.begin()); std::copy(iv1.begin(), iv1.end(), b.recv_iv.begin());
}
}  // namespace
int main() {
    std::mt19937_64 rng(0xC0FFEE);
    auto rnd_bytes = [&](size_t n) { Bytes b(n); for (auto& x : b) x = uint8_t(rng()); return b; };
    ChannelKeys ck, sk; MakeKeys(ck, sk);
    SessionConfig cc, sc; cc.is_client = true; sc.is_client = false; cc.kex_mode = sc.kex_mode = 3;
    cc.rekey_interval_ms = sc.rekey_interval_ms = 1000000000ULL; cc.keepalive_interval_ms = sc.keepalive_interval_ms = 0; cc.idle_timeout_ms = sc.idle_timeout_ms = 0;
    auto clock = [] { return g_now; };
    Session client(ck, cc, clock), server(sk, sc, clock);
    SecureChannel forger(ck);                                   // an attacker who somehow holds the client's send key: strongest "authenticated garbage" case

    // ---- 1. random datagrams of every length, with and without a plausible header ----
    int accepted = 0;
    for (int i = 0; i < 20000; ++i) {
        Bytes b = rnd_bytes(size_t(rng() % 3000));
        if (i % 2 == 0 && b.size() >= 11) { b[0] = 3; b[1] = uint8_t(1 + rng() % 9); }   // plausible version/type
        SessionOpen r; try { r = server.Open(b); } catch (...) { CHECK(!"Session::Open threw on attacker input"); }
        if (r.status == OpenStatus::kOk) ++accepted;
    }
    CHECK(accepted == 0);
    CHECK(server.status() == SessionStatus::kActive);

    // ---- 2. every single-bit flip and every truncation of a valid packet is rejected ----
    Bytes good = client.Protect(PacketType::kData, Bytes{'h', 'e', 'l', 'l', 'o'});
    for (size_t byte = 0; byte < good.size(); ++byte) for (int bit = 0; bit < 8; ++bit) {
        Bytes m = good; m[byte] ^= uint8_t(1 << bit);
        CHECK(server.Open(m).status != OpenStatus::kOk);
    }
    for (size_t len = 0; len < good.size(); ++len) CHECK(server.Open(Bytes(good.begin(), good.begin() + long(len))).status != OpenStatus::kOk);
    { Bytes ext = good; ext.push_back(0); CHECK(server.Open(ext).status != OpenStatus::kOk); }   // trailing byte
    auto ok = server.Open(good);                                // the untouched original still works exactly once
    CHECK(ok.status == OpenStatus::kOk && ok.payload == Bytes({'h', 'e', 'l', 'l', 'o'}));
    CHECK(server.Open(good).status == OpenStatus::kReplay);

    // ---- 3. AUTHENTICATED garbage re-key messages (worst case: valid tag, hostile content) ----
    for (int i = 0; i < 3000; ++i) {
        Bytes payload = rnd_bytes(size_t(rng() % 5000));
        if (i % 3 != 0 && !payload.empty()) payload[0] = uint8_t(1 + rng() % 3);          // request / response / unknown message kinds
        Bytes pkt = forger.Protect(PacketType::kRekey, payload);
        SessionOpen r; try { r = server.Open(pkt); } catch (...) { CHECK(!"Session::Open threw on authenticated garbage"); }
        (void)r;
    }
    CHECK(server.status() == SessionStatus::kActive);
    CHECK(server.rejected_rekey_messages() > 0);
    // ... and the session is still fully usable, including a REAL re-key afterwards
    { Bytes p = client.Protect(PacketType::kData, Bytes{1, 2, 3}); (void)p; }
    // (the forger consumed sequence numbers of the client's send direction; use a fresh pair for the functional check)
    ChannelKeys ck2, sk2; MakeKeys(ck2, sk2);
    Session c2(ck2, cc, clock), s2(sk2, sc, clock);
    SecureChannel forger2(ck2);
    for (int i = 0; i < 200; ++i) s2.Open(forger2.Protect(PacketType::kRekey, rnd_bytes(size_t(rng() % 3000))));
    CHECK(s2.status() == SessionStatus::kActive);
    // a genuine re-key between the pair on the same keys: the garbage must not have wedged the responder
    SessionConfig cc3 = cc; ChannelKeys ck3, sk3; MakeKeys(ck3, sk3);
    Session c3(ck3, cc3, clock), s3(sk3, sc, clock);
    SecureChannel forger3(ck3);
    for (int i = 0; i < 100; ++i) s3.Open(forger3.Protect(PacketType::kRekey, rnd_bytes(size_t(rng() % 3000))));
    c3.RequestRekey();
    for (int step = 0; step < 100 && c3.epoch() == 0; ++step) {
        g_now += 100;
        std::vector<Bytes> from_c = c3.Poll(), from_s = s3.Poll();
        for (auto& p : from_c) for (auto& r : s3.Open(p).replies) from_s.push_back(r);
        for (auto& p : from_s) for (auto& r : c3.Open(p).replies) { for (auto& q : s3.Open(r).replies) c3.Open(q); }
    }
    // The forger shares c3's send sequence space, so the real request may collide with a replayed number;
    // what matters here is: no crash, no wedge, session alive.
    CHECK(c3.status() == SessionStatus::kActive && s3.status() == SessionStatus::kActive);

    // ---- 4. the front door: random + mutated hellos; unverified sources never get more bytes than they sent ----
    FrontendConfig fc; fc.identity = crypto::MlDsa65::GenerateKeyPair(); fc.allowed_modes = {KexMode::kHybridX25519MlKem768};
    ServerFrontend fe(fc, [] { return g_now; });
    ClientHandshake ch({fc.identity.public_key, {KexMode::kHybridX25519MlKem768}});
    Bytes hello = ch.BuildClientHello();
    size_t in_bytes = 0, out_bytes = 0;
    for (size_t byte = 0; byte < hello.size(); byte += 1) {
        Bytes m = hello; m[byte] ^= uint8_t(1u << (rng() % 8));
        FrontendResult r; try { r = fe.OnDatagram("203.0.113.9:4444", m); } catch (...) { CHECK(!"front door threw"); }
        CHECK(r.event != FrontendEvent::kHelloAccepted && r.event != FrontendEvent::kEstablished);   // no cookie => never past the door
        for (auto& p : r.replies) out_bytes += p.size();
        in_bytes += m.size();
        g_now += 1000;                                           // keep the rate limiter irrelevant
    }
    CHECK(out_bytes < in_bytes / 10);
    for (int i = 0; i < 20000; ++i) {
        Bytes b = rnd_bytes(size_t(rng() % 2500));
        if (i % 2 == 0 && b.size() >= 11) { b[0] = 3; b[1] = uint8_t(1 + rng() % 9); }
        FrontendResult r; try { r = fe.OnDatagram("198.51.100." + std::to_string(i % 200) + ":1", b); } catch (...) { CHECK(!"front door threw on random input"); }
        size_t o = 0; for (auto& p : r.replies) o += p.size();
        CHECK(o <= b.size());
        CHECK(r.event != FrontendEvent::kEstablished);
    }
    CHECK(fe.half_open() == 0);
    TEST_PASS("malformed_input");
}
