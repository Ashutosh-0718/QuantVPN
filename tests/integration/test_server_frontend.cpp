// The server's unauthenticated front door: cookies, amplification bound, rate limits, half-open cap, timeouts,
// hostile input. Fake clock, no sockets. Each defence has a test that FAILS when the defence is removed
// (see scripts/mutation_check_frontend.sh, which proves it).
#include <functional>
#include <map>
#include <memory>
#include <random>
#include "common/error.hpp"
#include "protocol/handshake/messages.hpp"
#include "protocol/handshake/server_frontend.hpp"
#include "session/session.hpp"
#include "test_helpers/check.hpp"
using namespace qvpn;
using namespace qvpn::protocol;
using Bytes = std::vector<uint8_t>;
namespace {
uint64_t g_now = 100000;
crypto::MlDsaKeyPair& Identity() { static auto k = crypto::MlDsa65::GenerateKeyPair(); return k; }
std::unique_ptr<ServerFrontend> MakeFrontend(const std::function<void(FrontendConfig&)>& tweak = {}) {
    FrontendConfig fc;
    fc.identity = Identity();
    fc.allowed_modes = {KexMode::kHybridX25519MlKem768};
    if (tweak) tweak(fc);
    return std::make_unique<ServerFrontend>(fc, [] { return g_now; });
}
ClientHandshake MakeClient(std::vector<KexMode> modes = {KexMode::kHybridX25519MlKem768}) {
    return ClientHandshake({Identity().public_key, std::move(modes)});
}
size_t Total(const FrontendResult& r) { size_t n = 0; for (auto& p : r.replies) n += p.size(); return n; }
// hello -> Retry -> hello+cookie for `src`; returns the cookie-carrying hello.
Bytes GetVerifiedHello(ServerFrontend& fe, ClientHandshake& c, const std::string& src) {
    Bytes hello = c.BuildClientHello();
    auto r = fe.OnDatagram(src, hello);
    CHECK(r.event == FrontendEvent::kRetrySent && r.replies.size() == 1);
    Bytes again;
    CHECK(c.ProcessRetry(r.replies[0], &again) == HsError::kNone);
    return again;
}
Bytes WithCookie(const Bytes& hello, const Bytes& cookie) {
    auto ch = ParseClientHello(hello); CHECK(ch);
    ch->cookie = cookie;
    return SerializeClientHello(*ch);
}
Bytes CookieOf(const Bytes& hello) { auto ch = ParseClientHello(hello); CHECK(ch); return ch->cookie; }
}  // namespace

int main() {
    // ---- 1. first hello: only a small Retry comes back, nothing is kept ----
    {
        auto fe = MakeFrontend(); auto c = MakeClient();
        Bytes hello = c.BuildClientHello();
        CHECK(hello.size() >= kMinClientHelloSize);
        auto r = fe->OnDatagram("203.0.113.5:4000", hello);
        CHECK(r.event == FrontendEvent::kRetrySent);
        CHECK(r.replies.size() == 1 && r.replies[0].size() == kRetrySize && kRetrySize == 74);   // exactly one 74-byte reply (no amplification)
        CHECK(Total(r) * 3 < hello.size());
        CHECK(fe->half_open() == 0 && fe->stats().hellos_accepted == 0);
        CHECK(!r.established);
    }
    // ---- 2. full handshake through the front door ----
    {
        auto fe = MakeFrontend(); auto c = MakeClient(); const std::string src = "203.0.113.5:4000";
        Bytes hello2 = GetVerifiedHello(*fe, c, src);
        auto r = fe->OnDatagram(src, hello2);
        CHECK(r.event == FrontendEvent::kHelloAccepted && r.replies.size() == 1 && fe->half_open() == 1);
        // a retransmitted identical hello gets the identical ServerHello (idempotent), no second handshake
        auto r2 = fe->OnDatagram(src, hello2);
        CHECK(r2.event == FrontendEvent::kHelloAccepted && r2.replies == r.replies && fe->half_open() == 1);
        Bytes finish;
        CHECK(c.ProcessServerHello(r.replies[0], &finish) == HsError::kNone);
        // finish from a different source is ignored
        CHECK(fe->OnDatagram("203.0.113.6:4000", finish).event == FrontendEvent::kDropped);
        auto r3 = fe->OnDatagram(src, finish);
        CHECK(r3.event == FrontendEvent::kEstablished && r3.established && r3.replies.size() == 1 && fe->half_open() == 0);
        CHECK(c.ProcessServerConfirm(r3.replies[0]) == HsError::kNone && c.Established());
        auto ck = c.TakeChannelKeys();
        CHECK(ck.send_key == r3.established->keys.recv_key && ck.recv_key == r3.established->keys.send_key);
        CHECK(r3.established->session_id == c.SessionId() && r3.established->source == src);
        // bad finish does not kill the pending handshake
        auto c2 = MakeClient(); const std::string src2 = "203.0.113.7:1";
        Bytes h = GetVerifiedHello(*fe, c2, src2);
        auto sh = fe->OnDatagram(src2, h); Bytes fin; CHECK(c2.ProcessServerHello(sh.replies[0], &fin) == HsError::kNone);
        Bytes bad = fin; bad.back() ^= 1;
        CHECK(fe->OnDatagram(src2, bad).event == FrontendEvent::kRejected && fe->half_open() == 1);
        CHECK(fe->OnDatagram(src2, fin).event == FrontendEvent::kEstablished);
    }
    // ---- 3. the cookie is bound to the source address:port (spoofer / other host cannot reuse it) ----
    {
        auto fe = MakeFrontend(); auto c = MakeClient();
        Bytes hello2 = GetVerifiedHello(*fe, c, "203.0.113.5:4000");
        auto r = fe->OnDatagram("198.51.100.77:4000", hello2);                 // same bytes, different source IP
        CHECK(r.event == FrontendEvent::kRetrySent && fe->half_open() == 0);
        r = fe->OnDatagram("203.0.113.5:4001", hello2);                        // different port
        CHECK(r.event == FrontendEvent::kRetrySent && fe->half_open() == 0);
        CHECK(fe->OnDatagram("203.0.113.5:4000", hello2).event == FrontendEvent::kHelloAccepted);
    }
    // ---- 4. the cookie is bound to the client random ----
    {
        auto fe = MakeFrontend(); auto c1 = MakeClient(), c2 = MakeClient(); const std::string src = "203.0.113.5:4000";
        Bytes cookie1 = CookieOf(GetVerifiedHello(*fe, c1, src));
        Bytes other = WithCookie(c2.BuildClientHello(), cookie1);              // another client's hello carrying c1's cookie
        auto r = fe->OnDatagram(src, other);
        CHECK(r.event == FrontendEvent::kRetrySent && fe->half_open() == 0);
    }
    // ---- 5. forged / mangled / random cookies never pass ----
    {
        auto fe = MakeFrontend(); auto c = MakeClient(); const std::string src = "203.0.113.5:4000";
        Bytes good = GetVerifiedHello(*fe, c, src); Bytes cookie = CookieOf(good);
        for (size_t i = 0; i < cookie.size(); ++i) {
            Bytes bad = cookie; bad[i] ^= 0x80;
            CHECK(fe->OnDatagram(src, WithCookie(good, bad)).event == FrontendEvent::kRetrySent);
        }
        std::mt19937_64 rng(5);
        for (int i = 0; i < 200; ++i) {
            Bytes rnd(kCookieSize); for (auto& b : rnd) b = uint8_t(rng());
            CHECK(fe->OnDatagram(src, WithCookie(good, rnd)).event == FrontendEvent::kRetrySent);
        }
        CHECK(fe->half_open() == 0 && fe->stats().hellos_accepted == 0);
    }
    // ---- 6. cookies expire: valid for 1-2 rotation periods, never longer ----
    {
        const uint64_t P = 10000;
        auto probe = [&](uint64_t wait_ms, bool poll_first, uint64_t pre_wait_ms = 0) {
            auto fe = MakeFrontend(); auto c = MakeClient(); const std::string src = "203.0.113.5:4000";
            g_now += pre_wait_ms;                                              // the front end has been running for a while
            Bytes hello2 = GetVerifiedHello(*fe, c, src);
            g_now += wait_ms;
            if (poll_first) fe->Poll();
            return fe->OnDatagram(src, hello2).event;
        };
        CHECK(probe(P / 2, false) == FrontendEvent::kHelloAccepted);            // fresh
        CHECK(probe(P + P / 10, false) == FrontendEvent::kHelloAccepted);       // one rotation later: previous secret still honoured
        CHECK(probe(P + P / 10, true) == FrontendEvent::kHelloAccepted);
        CHECK(probe(2 * P + P / 10, false) == FrontendEvent::kRetrySent);       // expired
        CHECK(probe(2 * P + P / 10, true) == FrontendEvent::kRetrySent);
        CHECK(probe(5 * P, true) == FrontendEvent::kRetrySent);
        // a cookie issued late in a front end's life is still good for a full period: secrets rotate on schedule
        CHECK(probe(P - P / 10, false, P + P / 2) == FrontendEvent::kHelloAccepted);
        CHECK(probe(P + P / 10, false, P + P / 2) == FrontendEvent::kHelloAccepted);
        CHECK(probe(2 * P + P / 10, false, P + P / 2) == FrontendEvent::kRetrySent);
        // after a LONG idle gap a single rotation step must not resurrect an old cookie (both secrets are replaced)
        CHECK(probe(2 * P + P / 2, true) == FrontendEvent::kRetrySent);
        CHECK(probe(100 * P, false) == FrontendEvent::kRetrySent);
    }
    // ---- 7. per-source rate limit (only for sources that passed the cookie) ----
    {
        auto fe = MakeFrontend([](FrontendConfig& f) { f.global_rate = 1000; f.global_burst = 1000; f.max_half_open = 100; });
        auto c = MakeClient(); const std::string src = "203.0.113.5:4000";
        Bytes h = GetVerifiedHello(*fe, c, src);
        int accepted = 0, limited = 0;
        for (int i = 0; i < 10; ++i) { auto r = fe->OnDatagram(src, h); (r.event == FrontendEvent::kHelloAccepted ? accepted : limited) += r.event == FrontendEvent::kHelloAccepted || r.event == FrontendEvent::kRateLimited; }
        CHECK(accepted == 3 && limited == 7);                                    // burst of 3, then nothing without time passing
        g_now += 2000;                                                           // 1/s refill
        CHECK(fe->OnDatagram(src, h).event == FrontendEvent::kHelloAccepted);
        CHECK(fe->OnDatagram(src, h).event == FrontendEvent::kHelloAccepted);
        CHECK(fe->OnDatagram(src, h).event == FrontendEvent::kRateLimited);
        // the unverified path is NOT rate limited (spoofed sources must not be able to burn a real source's budget)
        auto c2 = MakeClient(); Bytes cold = c2.BuildClientHello();
        for (int i = 0; i < 50; ++i) CHECK(fe->OnDatagram(src, cold).event == FrontendEvent::kRetrySent);
    }
    // ---- 8. global rate limit ----
    {
        auto fe = MakeFrontend([](FrontendConfig& f) { f.global_rate = 5; f.global_burst = 10; f.max_half_open = 1000; });
        int accepted = 0, limited = 0;
        for (int i = 0; i < 25; ++i) {
            auto c = MakeClient(); const std::string src = "203.0.113." + std::to_string(i + 1) + ":5000";
            Bytes h = GetVerifiedHello(*fe, c, src);
            auto r = fe->OnDatagram(src, h);
            if (r.event == FrontendEvent::kHelloAccepted) ++accepted; else if (r.event == FrontendEvent::kRateLimited) ++limited;
        }
        CHECK(accepted == 10 && limited == 15);
    }
    // ---- 9. half-open cap, and freeing a slot by timeout ----
    {
        auto fe = MakeFrontend([](FrontendConfig& f) { f.max_half_open = 2; });
        std::vector<ClientHandshake> cs; for (int i = 0; i < 4; ++i) cs.push_back(MakeClient());
        std::vector<Bytes> hs; for (int i = 0; i < 4; ++i) hs.push_back(GetVerifiedHello(*fe, cs[i], "203.0.113." + std::to_string(i + 1) + ":1"));
        CHECK(fe->OnDatagram("203.0.113.1:1", hs[0]).event == FrontendEvent::kHelloAccepted);
        CHECK(fe->OnDatagram("203.0.113.2:1", hs[1]).event == FrontendEvent::kHelloAccepted);
        CHECK(fe->OnDatagram("203.0.113.3:1", hs[2]).event == FrontendEvent::kBusy);
        CHECK(fe->half_open() == 2 && fe->stats().busy == 1);
        // a retransmission from a source that already has a slot does not need a new one
        g_now += 1000;
        CHECK(fe->OnDatagram("203.0.113.1:1", hs[0]).event == FrontendEvent::kHelloAccepted);
    }
    // ---- 10. half-open handshakes time out ----
    {
        auto fe = MakeFrontend([](FrontendConfig& f) { f.max_half_open = 1; f.handshake_timeout_ms = 10000; f.cookie_rotation_ms = 1000000; });
        auto c1 = MakeClient(), c2 = MakeClient();
        Bytes h1 = GetVerifiedHello(*fe, c1, "203.0.113.1:1"), h2 = GetVerifiedHello(*fe, c2, "203.0.113.2:1");
        CHECK(fe->OnDatagram("203.0.113.1:1", h1).event == FrontendEvent::kHelloAccepted);
        g_now += 9000; fe->Poll(); CHECK(fe->half_open() == 1);
        CHECK(fe->OnDatagram("203.0.113.2:1", h2).event == FrontendEvent::kBusy);
        g_now += 1500; fe->Poll();
        CHECK(fe->half_open() == 0 && fe->stats().timed_out == 1);
        CHECK(fe->OnDatagram("203.0.113.2:1", h2).event == FrontendEvent::kHelloAccepted);
    }
    // ---- 11. amplification bound: an unverified source never receives more than one 74-byte datagram per datagram ----
    {
        auto fe = MakeFrontend(); size_t in = 0, out = 0;
        for (int i = 0; i < 100; ++i) {
            auto c = MakeClient(); Bytes h = c.BuildClientHello();
            auto r = fe->OnDatagram("192.0.2." + std::to_string(i + 1) + ":9", h);
            CHECK(r.replies.size() == 1);
            in += h.size(); out += Total(r);
        }
        CHECK(out * 3 <= in);
    }
    // ---- 12. hostile input ----
    {
        auto fe = MakeFrontend(); std::mt19937_64 rng(11); size_t in = 0, out = 0;
        for (int i = 0; i < 30000; ++i) {
            Bytes b(size_t(rng() % 2400)); for (auto& x : b) x = uint8_t(rng());
            if (i % 2 == 0 && b.size() >= 10) { b[0] = kProtocolVersion; b[1] = uint8_t(1 + rng() % 9); }
            auto r = fe->OnDatagram("198.51.100." + std::to_string(i % 250) + ":7", b);
            CHECK(r.event != FrontendEvent::kEstablished && r.event != FrontendEvent::kHelloAccepted);
            in += b.size(); out += Total(r);
        }
        CHECK(fe->half_open() == 0);
        CHECK(out * 20 < in);
    }
    // ---- 13. other modes ----
    {   // cookie disabled (documented as unsafe): hello is accepted at once
        auto fe = MakeFrontend([](FrontendConfig& f) { f.require_cookie = false; });
        auto c = MakeClient();
        CHECK(fe->OnDatagram("203.0.113.5:4000", c.BuildClientHello()).event == FrontendEvent::kHelloAccepted);
    }
    {   // no common suite: rejected cleanly, no slot kept
        auto fe = MakeFrontend(); auto c = MakeClient({KexMode::kMlKem768});
        Bytes h = GetVerifiedHello(*fe, c, "203.0.113.5:4000");
        CHECK(fe->OnDatagram("203.0.113.5:4000", h).event == FrontendEvent::kRejected && fe->half_open() == 0);
    }
    // ---- 14. wire format: padding and cookie rules ----
    {
        auto c = MakeClient(); Bytes h = c.BuildClientHello();
        CHECK(h.size() == kMinClientHelloSize && ParseClientHello(h));
        CHECK(!ParseClientHello(Bytes(h.begin(), h.end() - 1)));                 // too short (unpadded)
        { Bytes b = h; b.back() = 1; CHECK(!ParseClientHello(b)); }              // non-zero padding
        { Bytes b = h; b.push_back(0); CHECK(!ParseClientHello(b)); }            // only the canonical padding length is valid
        auto ch = ParseClientHello(h); ch->cookie = Bytes(5, 1);
        CHECK_THROWS(SerializeClientHello(*ch), qvpn::ProtocolError);
        Retry rt; rt.cookie = Bytes(kCookieSize, 7); Bytes w = SerializeRetry(rt);
        CHECK(w.size() == 74 && ParseRetry(w));
        for (size_t n = 0; n < w.size(); ++n) CHECK(!ParseRetry(Bytes(w.begin(), w.begin() + long(n))));
        { Bytes b = w; b.push_back(0); CHECK(!ParseRetry(b)); }
        { Bytes b = w; b[1] = 1; CHECK(!ParseRetry(b)); }
    }
    // ---- 15. client side of Retry ----
    {
        auto fe = MakeFrontend(); auto c = MakeClient(); Bytes h = c.BuildClientHello();
        auto r = fe->OnDatagram("203.0.113.5:4000", h); Bytes nh;
        Bytes garbage(kRetrySize, 3);
        CHECK(c.ProcessRetry(garbage, &nh) != HsError::kNone);
        auto other = MakeClient(); Bytes oh = other.BuildClientHello();
        auto ro = fe->OnDatagram("203.0.113.5:4000", oh);
        CHECK(c.ProcessRetry(ro.replies[0], &nh) == HsError::kBadSession);       // an answer to somebody else's hello
        CHECK(c.ProcessRetry(r.replies[0], &nh) == HsError::kNone);
        CHECK(c.ProcessRetry(r.replies[0], &nh) == HsError::kWrongState);        // the same cookie again is pointless
        CHECK(c.BuildClientHello() == nh);
        auto parsed = ParseClientHello(nh); CHECK(parsed && parsed->cookie.size() == kCookieSize);
        CHECK(parsed->random == ParseClientHello(h)->random && parsed->x25519_key_share == ParseClientHello(h)->x25519_key_share);
    }
    TEST_PASS("server_frontend");
}
