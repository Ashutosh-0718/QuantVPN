// Session manager + re-key protocol, driven by a deterministic fake clock and a simulated network that can
// drop, reorder, replay and forge packets. No sockets, no sleeping: hours of session time run in milliseconds.
#include <algorithm>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <random>
#include <string>
#include "common/error.hpp"
#include "crypto/kem/ml_kem.hpp"
#include "crypto/kem/x25519_kex.hpp"
#include "crypto/symmetric/key_utils.hpp"
#include "protocol/serialization/byte_io.hpp"
#include "session/session.hpp"
#include "test_helpers/check.hpp"
using namespace qvpn;
using namespace qvpn::session;
using protocol::PacketType;
using Bytes = std::vector<uint8_t>;

namespace {
constexpr uint8_t kTypeRekey = 6, kTypeKeepalive = 7;

void MakeKeys(ChannelKeys& a, ChannelKeys& b, uint16_t epoch, uint64_t sid = 0x1122334455667788ULL) {
    Bytes k1 = crypto::GenerateRandomBytes(32), k2 = crypto::GenerateRandomBytes(32);
    Bytes iv1 = crypto::GenerateRandomBytes(4), iv2 = crypto::GenerateRandomBytes(4);
    Bytes secret = crypto::GenerateRandomBytes(48);
    a.session_id = b.session_id = sid;
    a.epoch = b.epoch = epoch;
    a.rekey_secret = b.rekey_secret = secret;
    a.send_key = k1; a.recv_key = k2; b.send_key = k2; b.recv_key = k1;
    std::copy(iv1.begin(), iv1.end(), a.send_iv.begin()); std::copy(iv2.begin(), iv2.end(), a.recv_iv.begin());
    std::copy(iv2.begin(), iv2.end(), b.send_iv.begin()); std::copy(iv1.begin(), iv1.end(), b.recv_iv.begin());
}

// Two Sessions (client "c", server "s") on a fake clock joined by an in-memory network.
struct Sim {
    uint64_t now = 1000;
    std::unique_ptr<Session> c, s;
    ChannelKeys ck, sk;                        // the initial keys, kept so tests can play "peer with stolen/old keys"
    std::deque<Bytes> to_c, to_s;
    std::vector<Bytes> log_c2s, log_s2c;       // everything that was put on the wire (before loss)
    std::vector<Bytes> got_c, got_s;           // data payloads delivered to the applications
    std::function<bool(bool from_client, const Bytes&)> drop;
    std::map<OpenStatus, int> status_c, status_s;

    explicit Sim(const std::function<void(SessionConfig&, SessionConfig&)>& tweak = {}, uint16_t epoch = 0) {
        MakeKeys(ck, sk, epoch);
        SessionConfig cc, sc;
        cc.is_client = true; sc.is_client = false;
        cc.kex_mode = sc.kex_mode = 3;
        cc.rekey_interval_ms = sc.rekey_interval_ms = 1000000000ULL;   // off unless a test turns it on
        if (tweak) tweak(cc, sc);
        c = std::make_unique<Session>(ck, cc, [this] { return now; });
        s = std::make_unique<Session>(sk, sc, [this] { return now; });
    }
    void Send(bool from_client, const std::vector<Bytes>& pkts) {
        for (const auto& p : pkts) {
            (from_client ? log_c2s : log_s2c).push_back(p);
            if (drop && drop(from_client, p)) continue;
            (from_client ? to_s : to_c).push_back(p);
        }
    }
    void Pump() {
        for (int guard = 0; guard < 10000 && (!to_c.empty() || !to_s.empty()); ++guard) {
            if (!to_s.empty()) { Bytes p = std::move(to_s.front()); to_s.pop_front(); Deliver(false, p); }
            if (!to_c.empty()) { Bytes p = std::move(to_c.front()); to_c.pop_front(); Deliver(true, p); }
        }
    }
    SessionOpen Deliver(bool to_client, const Bytes& p) {
        auto r = (to_client ? c : s)->Open(p);
        (to_client ? status_c : status_s)[r.status]++;
        if (r.status == OpenStatus::kOk && r.type == PacketType::kData) (to_client ? got_c : got_s).push_back(r.payload);
        Send(to_client, r.replies);
        return r;
    }
    void PollBoth() { Send(true, c->Poll()); Send(false, s->Poll()); }
    void Tick(uint64_t ms) { now += ms; PollBoth(); Pump(); }
    void Run(uint64_t total_ms, uint64_t step = 100) { for (uint64_t t = 0; t < total_ms; t += step) Tick(step); }
    Bytes Data(bool from_client, const Bytes& payload) {
        Bytes w = (from_client ? c : s)->Protect(PacketType::kData, payload);
        Send(from_client, {w});
        Pump();
        return w;
    }
    static bool Has(const std::vector<Bytes>& v, const Bytes& x) { return std::find(v.begin(), v.end(), x) != v.end(); }
};
Bytes Payload(uint32_t n) { return Bytes{uint8_t(n), uint8_t(n >> 8), uint8_t(n >> 16), uint8_t(n >> 24), 'p'}; }
bool BothAt(Sim& sim, uint16_t epoch) { return sim.c->epoch() == epoch && sim.s->epoch() == epoch && !sim.c->rekey_in_progress() && !sim.s->rekey_in_progress(); }
int CountType(const std::vector<Bytes>& v, uint8_t type) { int n = 0; for (auto& p : v) if (p.size() > 1 && p[1] == type) ++n; return n; }

// A hand-built channel that holds one side's keys: "an authenticated peer behaving badly" or "an attacker with stolen keys".
std::unique_ptr<SecureChannel> Evil(const ChannelKeys& k, uint64_t first_seq = 1000) { auto ch = std::make_unique<SecureChannel>(k); ch->SetNextSendSequenceForTesting(first_seq); return ch; }
Bytes RequestPayload(uint16_t new_epoch, bool x25519 = true) {
    protocol::ByteWriter w;
    w.U8(1); w.U16(new_epoch);
    if (x25519) { auto x = crypto::GenerateX25519KeyPair(); w.U16(32); w.Bytes(x.public_key); } else { w.U16(0); }
    w.Bytes(crypto::MlKem768::GenerateKeyPair().public_key);
    return w.Take();
}

void TestBasics() {
    Sim sim;
    CHECK(sim.c->status() == SessionStatus::kActive && sim.c->epoch() == 0 && sim.c->session_id() == 0x1122334455667788ULL);
    sim.Data(true, Payload(1)); sim.Data(false, Payload(2));
    CHECK(sim.got_s.size() == 1 && sim.got_s[0] == Payload(1) && sim.got_c.size() == 1 && sim.got_c[0] == Payload(2));
    CHECK_THROWS(sim.c->Protect(PacketType::kRekey, {}), qvpn::ProtocolError);          // re-key packets are produced internally only
    CHECK_THROWS(sim.c->Protect(PacketType::kServerHello, {}), qvpn::ProtocolError);
    CHECK(sim.c->Protect(PacketType::kKeepalive, {}).size() > 0);
    CHECK(!sim.c->rekey_in_progress() && sim.c->completed_rekeys() == 0);
    // constructor validation
    auto good = [&](const std::function<void(SessionConfig&)>& f) {
        ChannelKeys a, b; MakeKeys(a, b, 0);
        SessionConfig cfg; cfg.is_client = true; f(cfg);
        Session x(a, cfg, [] { return uint64_t(0); });
    };
    good([](SessionConfig&) {});
    CHECK_THROWS(good([](SessionConfig& c) { c.rekey_interval_ms = 0; }), qvpn::ProtocolError);
    CHECK_THROWS(good([](SessionConfig& c) { c.rekey_after_packets = 0; }), qvpn::ProtocolError);
    CHECK_THROWS(good([](SessionConfig& c) { c.session_lifetime_ms = 0; }), qvpn::ProtocolError);
    CHECK_THROWS(good([](SessionConfig& c) { c.kex_mode = 0x7777; }), qvpn::ProtocolError);
    { ChannelKeys a, b; MakeKeys(a, b, 0); a.rekey_secret.clear(); SessionConfig cfg;
      CHECK_THROWS(Session(a, cfg, [] { return uint64_t(0); }), qvpn::ProtocolError); }
    { ChannelKeys a, b; MakeKeys(a, b, 0); SessionConfig cfg; CHECK_THROWS(Session(a, cfg, nullptr), qvpn::ProtocolError); }
}

void TestManualRekeyBothDirections() {
    for (bool client_initiates : {true, false}) {
        Sim sim;
        for (uint32_t i = 0; i < 5; ++i) sim.Data(true, Payload(i));
        (client_initiates ? sim.c : sim.s)->RequestRekey();
        sim.Tick(0);
        CHECK(BothAt(sim, 1));
        CHECK(sim.c->completed_rekeys() == 1 && sim.s->completed_rekeys() == 1);
        CHECK(sim.c->session_id() == sim.s->session_id() && sim.c->session_id() == 0x1122334455667788ULL);   // same session, new keys
        Bytes w = sim.Data(true, Payload(100));
        CHECK(SecureChannel::PeekEpoch(w).value() == 1);
        Bytes w2 = sim.Data(false, Payload(101));
        CHECK(SecureChannel::PeekEpoch(w2).value() == 1);
        CHECK(sim.got_s.back() == Payload(100) && sim.got_c.back() == Payload(101));
        CHECK(CountType(sim.log_c2s, kTypeRekey) >= 1 || CountType(sim.log_s2c, kTypeRekey) >= 1);
        // the old epoch's keys do not decrypt the new epoch
        ChannelKeys stolen = sim.sk; stolen.epoch = 1;
        SecureChannel old_keys(stolen);
        CHECK(old_keys.Open(w).status == OpenStatus::kAuthFailed);
        auto ev = sim.c->TakeEvents();
        CHECK(!ev.empty());
        CHECK(sim.c->TakeEvents().empty());
    }
}

void TestTimeTriggerManyRekeysWithGlare() {
    Sim sim([](SessionConfig& c, SessionConfig& s) { c.rekey_interval_ms = s.rekey_interval_ms = 10000; });   // both start at once
    uint32_t sent = 0;
    for (int i = 0; i < 1000; ++i) {                                  // 100 seconds of traffic
        sim.Tick(100);
        sim.Data(true, Payload(sent++));
        sim.Data(false, Payload(sent++));
        CHECK(sim.c->status() == SessionStatus::kActive && sim.s->status() == SessionStatus::kActive);
    }
    CHECK(sim.c->epoch() >= 8 && sim.c->epoch() <= 10);
    CHECK(sim.c->epoch() == sim.s->epoch());
    CHECK(sim.c->completed_rekeys() == sim.c->epoch() && sim.s->completed_rekeys() == sim.s->epoch());   // every glare resolved to ONE rekey
    CHECK(sim.got_s.size() == 1000 && sim.got_c.size() == 1000);       // nothing lost to re-keying
    for (size_t i = 0; i < sim.got_s.size(); ++i) CHECK(sim.got_s[i] == Payload(uint32_t(2 * i)));
    CHECK(sim.c->TotalStats().sent >= 1000 && sim.s->TotalStats().received >= 1000);   // stats survive epoch changes
}

void TestServerInitiatedByTime() {
    Sim sim([](SessionConfig&, SessionConfig& s) { s.rekey_interval_ms = 5000; });
    sim.Run(30000);
    CHECK(sim.c->epoch() == sim.s->epoch() && sim.s->epoch() >= 5);
    CHECK(sim.c->status() == SessionStatus::kActive);
}

void TestPacketCountTrigger() {
    Sim sim([](SessionConfig& c, SessionConfig& s) { c.rekey_after_packets = s.rekey_after_packets = 20; });
    for (uint32_t i = 0; i < 200; ++i) { sim.Data(true, Payload(i)); sim.Tick(10); }
    CHECK(sim.c->epoch() >= 8);
    CHECK(sim.got_s.size() == 200);
    CHECK(sim.c->status() == SessionStatus::kActive);
}

void TestGlareManual() {
    Sim sim;
    sim.c->RequestRekey(); sim.s->RequestRekey();
    sim.PollBoth();                                   // both put a request on the wire before either is delivered
    CHECK(CountType(sim.log_c2s, kTypeRekey) == 1 && CountType(sim.log_s2c, kTypeRekey) == 1);
    sim.Pump();
    sim.Run(3000);
    CHECK(BothAt(sim, 1));                            // exactly one epoch step, not two
    CHECK(sim.c->completed_rekeys() == 1 && sim.s->completed_rekeys() == 1);
    sim.Data(true, Payload(1)); sim.Data(false, Payload(2));
    CHECK(sim.got_s.size() == 1 && sim.got_c.size() == 1);
}

void TestLossScenarios() {
    { // lost request
        Sim sim; int n = 0;
        sim.drop = [&](bool fc, const Bytes& p) { return fc && p[1] == kTypeRekey && n++ == 0; };
        sim.c->RequestRekey(); sim.Tick(0);
        CHECK(sim.c->epoch() == 0);
        sim.Run(1500);
        CHECK(BothAt(sim, 1));
    }
    { // lost response: the retransmitted request gets the cached response (same keys, not a second rekey)
        Sim sim; int n = 0;
        sim.drop = [&](bool fc, const Bytes& p) { return !fc && p[1] == kTypeRekey && n++ == 0; };
        sim.c->RequestRekey(); sim.Tick(0);
        CHECK(sim.c->epoch() == 0 && sim.s->rekey_in_progress());
        sim.Run(2500);
        CHECK(BothAt(sim, 1) && sim.c->completed_rekeys() == 1 && sim.s->completed_rekeys() == 1);
    }
    { // lost first packet under the new keys; the application's next packet commits the responder
        Sim sim; int n = 0;
        sim.drop = [&](bool fc, const Bytes& p) { return fc && p[1] == kTypeKeepalive && n++ == 0; };
        sim.c->RequestRekey(); sim.Tick(0);
        CHECK(sim.c->epoch() == 1 && sim.s->epoch() == 0 && sim.s->rekey_in_progress());
        sim.Data(true, Payload(7));
        CHECK(sim.s->epoch() == 1 && sim.got_s.size() == 1 && sim.got_s[0] == Payload(7));
        sim.Run(1500);
        CHECK(BothAt(sim, 1));
    }
    { // lost first keepalive and NO application traffic: the keepalive retransmission completes it
        Sim sim; int n = 0;
        sim.drop = [&](bool fc, const Bytes& p) { return fc && p[1] == kTypeKeepalive && n++ == 0; };
        sim.c->RequestRekey(); sim.Run(3000);
        CHECK(BothAt(sim, 1));
    }
    { // 20% random loss in both directions over 200 s with constant re-keying: never gets stuck or diverges
        std::mt19937 rng(12345);
        Sim sim([](SessionConfig& c, SessionConfig& s) {
            c.rekey_interval_ms = s.rekey_interval_ms = 5000; c.retry_ms = s.retry_ms = 300; c.max_retries = s.max_retries = 12; c.grace_ms = s.grace_ms = 2000;
        });
        sim.drop = [&](bool, const Bytes&) { return rng() % 100 < 20; };
        for (int i = 0; i < 2000; ++i) {
            sim.Tick(100);
            sim.Data(true, Payload(i)); sim.Data(false, Payload(i));
            CHECK(sim.c->status() == SessionStatus::kActive && sim.s->status() == SessionStatus::kActive);
            int diff = int(sim.c->epoch()) - int(sim.s->epoch());
            CHECK(diff >= -1 && diff <= 1);
        }
        CHECK(sim.c->completed_rekeys() >= 15);
        sim.drop = nullptr;
        sim.Run(15000);
        CHECK(sim.c->epoch() == sim.s->epoch());
        size_t before = sim.got_s.size(); sim.Data(true, Payload(99999));
        CHECK(sim.got_s.size() == before + 1);
        before = sim.got_c.size(); sim.Data(false, Payload(99998));
        CHECK(sim.got_c.size() == before + 1);
    }
}

void TestReorderingAndGrace() {
    Sim sim([](SessionConfig& c, SessionConfig& s) { c.grace_ms = s.grace_ms = 5000; });
    Bytes late1 = sim.c->Protect(PacketType::kData, Payload(1));     // sent under epoch 0, "stuck in the network"
    Bytes late2 = sim.c->Protect(PacketType::kData, Payload(2));
    Bytes late3 = sim.s->Protect(PacketType::kData, Payload(3));
    Bytes late4 = sim.s->Protect(PacketType::kData, Payload(4));
    sim.c->RequestRekey(); sim.Tick(0);
    CHECK(BothAt(sim, 1));
    CHECK(sim.Deliver(false, late1).status == OpenStatus::kOk);       // within grace: previous epoch still receivable
    CHECK(sim.Deliver(true, late3).status == OpenStatus::kOk);
    CHECK(sim.Deliver(false, late1).status == OpenStatus::kReplay);   // ...but still replay-protected
    sim.Tick(6000);                                                   // grace over: old keys are erased
    CHECK(sim.Deliver(false, late2).status == OpenStatus::kBadEpoch);
    CHECK(sim.Deliver(true, late4).status == OpenStatus::kBadEpoch);
    CHECK(sim.got_s.size() == 1 && sim.got_c.size() == 1);
    // old-epoch packets cannot start a re-key even while their epoch is within grace
    Sim sim2([](SessionConfig& c, SessionConfig& s) { c.grace_ms = s.grace_ms = 50000; });
    sim2.c->RequestRekey(); sim2.Tick(0);
    CHECK(BothAt(sim2, 1));
    auto stale = Evil(sim2.ck);                              // client's epoch-0 keys
    auto r = sim2.s->Open(stale->Protect(PacketType::kRekey, RequestPayload(2)));
    CHECK(r.status == OpenStatus::kOk && r.replies.empty() && !sim2.s->rekey_in_progress() && sim2.s->epoch() == 1);
}

void TestReplayOfRecordedRekeyTraffic() {
    Sim sim([](SessionConfig& c, SessionConfig& s) { c.grace_ms = s.grace_ms = 3000; });
    sim.Data(true, Payload(1));
    sim.c->RequestRekey(); sim.Tick(0);
    sim.Data(true, Payload(2)); sim.Data(false, Payload(3));
    sim.s->RequestRekey(); sim.Tick(0);
    CHECK(BothAt(sim, 2));
    const auto c_done = sim.c->completed_rekeys(), s_done = sim.s->completed_rekeys();
    const auto gs = sim.got_s.size(), gc = sim.got_c.size();
    auto replay_all = [&] {
        for (const auto& p : sim.log_c2s) { auto r = sim.s->Open(p); CHECK(r.status != OpenStatus::kOk); CHECK(r.replies.empty()); }
        for (const auto& p : sim.log_s2c) { auto r = sim.c->Open(p); CHECK(r.status != OpenStatus::kOk); CHECK(r.replies.empty()); }
    };
    replay_all();
    CHECK(BothAt(sim, 2) && sim.c->completed_rekeys() == c_done && sim.s->completed_rekeys() == s_done);
    sim.Tick(10000);                                                  // now the old epochs are gone as well
    replay_all();
    CHECK(BothAt(sim, 2) && sim.got_s.size() == gs && sim.got_c.size() == gc);
    CHECK(sim.c->rejected_rekey_messages() == 0 && sim.s->rejected_rekey_messages() == 0);   // dropped before they reached the rekey logic
    sim.Data(true, Payload(9));
    CHECK(sim.got_s.size() == gs + 1);
}

void TestForgedRekeyPackets() {
    Sim sim;
    // 1. byte-flipped copies of a genuine request/response never take effect
    sim.c->RequestRekey();
    auto req = sim.c->Poll();
    CHECK(req.size() == 1 && req[0][1] == kTypeRekey);
    for (size_t i = 0; i < req[0].size(); ++i) {
        Bytes bad = req[0]; bad[i] ^= 0x01;
        CHECK(sim.s->Open(bad).status != OpenStatus::kOk);
        CHECK(!sim.s->rekey_in_progress() && sim.s->epoch() == 0);
    }
    auto resp = sim.s->Open(req[0]);                                   // the genuine request still works afterwards
    CHECK(resp.status == OpenStatus::kOk && resp.replies.size() == 1);
    for (size_t i = 0; i < resp.replies[0].size(); i += 7) {
        Bytes bad = resp.replies[0]; bad[i] ^= 0x80;
        CHECK(sim.c->Open(bad).status != OpenStatus::kOk);
        CHECK(sim.c->epoch() == 0);
    }
    sim.Send(false, resp.replies); sim.Pump(); sim.Run(1000);
    CHECK(BothAt(sim, 1));
    // 2. an attacker without keys: well-formed headers, random tags
    std::mt19937_64 rng(5);
    for (int i = 0; i < 2000; ++i) {
        Bytes f = sim.c->Protect(PacketType::kKeepalive, {});
        f[1] = kTypeRekey;
        for (size_t j = 20; j < f.size(); ++j) f[j] = uint8_t(rng());
        f.resize(20 + 1 + rng() % 1400 + 16);
        for (size_t j = 20; j < f.size(); ++j) f[j] = uint8_t(rng());
        CHECK(sim.s->Open(f).status == OpenStatus::kAuthFailed || sim.s->Open(f).status == OpenStatus::kReplay);
    }
    CHECK(BothAt(sim, 1) && sim.s->rejected_rekey_messages() == 0);
    // 3. a bogus "response" from someone holding the OLD keys of the epoch the client already left
    auto old_server = Evil(sim.sk);
    Bytes junk_resp(1 + 2 + 2 + 32 + 1088 + 48, 0xAB); junk_resp[0] = 2;
    auto stale = sim.c->Open(old_server->Protect(PacketType::kRekey, junk_resp));     // epoch 0 is still receivable (grace) but inert
    CHECK(stale.status == OpenStatus::kOk && stale.replies.empty() && sim.c->epoch() == 1 && !sim.c->rekey_in_progress());
    sim.Tick(20000);                                                                  // after the grace period it is simply unknown
    CHECK(sim.c->Open(old_server->Protect(PacketType::kRekey, junk_resp)).status == OpenStatus::kBadEpoch);
    CHECK(sim.c->epoch() == 1);
}

void TestAuthenticatedPeerSendsJunk() {
    Sim sim;
    auto evil = Evil(sim.ck);                                 // an authenticated peer (has the current keys) that misbehaves
    auto try_payload = [&](const Bytes& payload) {
        auto r = sim.s->Open(evil->Protect(PacketType::kRekey, payload));
        CHECK(r.status == OpenStatus::kOk && r.replies.empty());
        CHECK(sim.s->epoch() == 0 && !sim.s->rekey_in_progress());
    };
    const auto before = sim.s->rejected_rekey_messages();
    try_payload({});
    try_payload({9});
    try_payload({1});
    try_payload(Bytes(100, 1));
    Bytes good = RequestPayload(1);
    try_payload(Bytes(good.begin(), good.begin() + 600));              // truncated
    { Bytes extra = good; extra.push_back(0); try_payload(extra); }     // trailing byte
    { Bytes b = RequestPayload(2); try_payload(b); }                    // new_epoch skips ahead
    { Bytes b = RequestPayload(0); try_payload(b); }                    // new_epoch == current
    { Bytes b = RequestPayload(0xFFFF); try_payload(b); }
    try_payload(RequestPayload(1, false));                              // wrong key-exchange shape for the negotiated mode (hybrid expects X25519)
    { Bytes b = good; b[3] = 0; b[4] = 33; try_payload(b); }             // xlen = 33
    try_payload(Bytes(1 + 2 + 2 + 32 + 1088 + 48, 2));                  // unsolicited response while idle
    CHECK(sim.s->rejected_rekey_messages() >= before + 11);
    // still healthy: a normal re-key and normal traffic
    sim.c->RequestRekey(); sim.Run(1000);
    CHECK(BothAt(sim, 1));
    sim.Data(true, Payload(1));
    CHECK(sim.got_s.size() == 1);
    // a valid request from the authenticated peer is accepted (that is what authenticated means)...
    Sim sim2;
    auto evil2 = Evil(sim2.ck);
    auto r = sim2.s->Open(evil2->Protect(PacketType::kRekey, RequestPayload(1)));
    CHECK(r.status == OpenStatus::kOk && r.replies.size() == 1 && sim2.s->rekey_in_progress() && sim2.s->epoch() == 0);
    // ...but the responder keeps sending under the OLD keys until the peer proves it holds the new ones
    CHECK(SecureChannel::PeekEpoch(r.replies[0]).value() == 0);
    CHECK(SecureChannel::PeekEpoch(sim2.s->Protect(PacketType::kData, {1})).value() == 0);
    // and the unconfirmed keys are dropped after the pending timeout
    sim2.now += 31000; sim2.s->Poll();
    CHECK(!sim2.s->rekey_in_progress());
    // a bad response (wrong MAC) is refused and does NOT switch the client's keys
    Sim sim3;
    sim3.c->RequestRekey();
    auto q = sim3.c->Poll();
    CHECK(q.size() == 1 && sim3.c->rekey_in_progress());
    auto evil_server = Evil(sim3.sk);
    Bytes fake = Bytes(1 + 2 + 2 + 32 + 1088 + 48, 0x11); fake[0] = 2; fake[1] = 0; fake[2] = 1; fake[3] = 0; fake[4] = 32;
    auto rr = sim3.c->Open(evil_server->Protect(PacketType::kRekey, fake));
    CHECK(rr.status == OpenStatus::kOk && rr.replies.empty());
    CHECK(sim3.c->epoch() == 0 && !sim3.c->rekey_in_progress());
    sim3.c->RequestRekey(); sim3.now += 6000; sim3.PollBoth(); sim3.Pump(); sim3.Run(2000);   // after the back-off it works again
    CHECK(BothAt(sim3, 1));
}

void TestExpiry() {
    Sim sim([](SessionConfig& c, SessionConfig& s) {
        c.session_lifetime_ms = 60000; c.rekey_interval_ms = 20000; s.session_lifetime_ms = 1000000; s.rekey_interval_ms = 1000000;
    });
    sim.Run(59000);
    CHECK(sim.c->status() == SessionStatus::kActive && sim.c->epoch() >= 2);     // re-keying does not extend the lifetime
    sim.Run(2000);
    CHECK(sim.c->status() == SessionStatus::kExpired && sim.c->end_reason().find("lifetime") != std::string::npos);
    CHECK_THROWS(sim.c->Protect(PacketType::kData, Payload(1)), qvpn::ProtocolError);
    CHECK(sim.c->Open(sim.s->Protect(PacketType::kData, Payload(1))).status == OpenStatus::kSessionEnded);
    CHECK(sim.c->Poll().empty());
    Bytes close = sim.c->MakeClose();                                  // the app can still tell the peer
    auto r = sim.s->Open(close);
    CHECK(r.status == OpenStatus::kOk && r.type == PacketType::kClose);
    CHECK(sim.s->status() == SessionStatus::kActive);
}

void TestHardPacketCapAndUnresponsivePeer() {
    { // peer never answers: the hard cap (2x the soft limit) ends the session instead of using keys forever
        Sim sim([](SessionConfig& c, SessionConfig& s) { c.rekey_after_packets = s.rekey_after_packets = 16; });
        sim.drop = [](bool, const Bytes&) { return true; };
        int i = 0;
        while (sim.c->status() == SessionStatus::kActive && i < 500) {
            sim.Tick(100);
            if (sim.c->status() != SessionStatus::kActive) break;
            try { sim.Data(true, Payload(i)); } catch (const qvpn::ProtocolError&) { break; }
            ++i;
        }
        CHECK(sim.c->status() == SessionStatus::kFailed && sim.c->end_reason().find("packet limit") != std::string::npos);
        CHECK(sim.c->TotalStats().sent <= 33);                          // never exceeded the hard cap
        CHECK_THROWS(sim.c->Protect(PacketType::kData, Payload(1)), qvpn::ProtocolError);
        CHECK(sim.c->completed_rekeys() == 0);
    }
    { // peer silent for a while: bounded retries, back-off, then recovery once the network is back
        Sim sim;
        sim.drop = [](bool, const Bytes&) { return true; };
        sim.c->RequestRekey();
        sim.Run(20000);
        CHECK(CountType(sim.log_c2s, kTypeRekey) == 5);                 // 1 + 4 retransmissions, then it stops
        CHECK(sim.c->status() == SessionStatus::kActive && sim.c->epoch() == 0 && !sim.c->rekey_in_progress());
        sim.drop = nullptr;
        sim.c->RequestRekey(); sim.Run(3000);
        CHECK(BothAt(sim, 1));
        // with a time trigger the attempts are rate-limited by the back-off
        Sim sim2([](SessionConfig& c, SessionConfig&) { c.rekey_interval_ms = 3000; });
        sim2.drop = [](bool, const Bytes&) { return true; };
        sim2.Run(60000);
        int n = CountType(sim2.log_c2s, kTypeRekey);
        CHECK(n >= 5 && n <= 40);
        CHECK(sim2.c->status() == SessionStatus::kActive);
        sim2.drop = nullptr; sim2.Run(15000);
        CHECK(sim2.c->epoch() >= 1 && sim2.c->epoch() == sim2.s->epoch());
    }
    { // the responder never hears from the peer under the new keys: it discards them; the initiator gives up
        Sim sim;
        sim.drop = [](bool fc, const Bytes& p) { return fc && p[1] != kTypeRekey && SecureChannel::PeekEpoch(p).value_or(0) == 1; };
        sim.c->RequestRekey(); sim.Run(40000);
        CHECK(sim.s->epoch() == 0 && !sim.s->rekey_in_progress());
        CHECK(sim.c->status() == SessionStatus::kFailed && sim.c->end_reason().find("never confirmed") != std::string::npos);
        CHECK(sim.s->status() == SessionStatus::kActive);               // the server's session is intact (client can reconnect)
    }
}

void TestPqcModeAndModeMismatch() {
    { Sim sim([](SessionConfig& c, SessionConfig& s) { c.kex_mode = s.kex_mode = 2; });
      for (int i = 0; i < 4; ++i) { sim.c->RequestRekey(); sim.Run(500); }
      CHECK(BothAt(sim, 4));
      sim.Data(true, Payload(1)); CHECK(sim.got_s.size() == 1); }
    { Sim sim([](SessionConfig& c, SessionConfig&) { c.kex_mode = 3; });    // client expects X25519, server runs PQC-only
      Sim bad([](SessionConfig& c, SessionConfig& s) { c.kex_mode = 3; s.kex_mode = 2; });
      bad.c->RequestRekey(); bad.Run(10000);
      CHECK(bad.c->epoch() == 0 && bad.s->epoch() == 0 && bad.s->rejected_rekey_messages() > 0);
      CHECK(bad.c->status() == SessionStatus::kActive && bad.s->status() == SessionStatus::kActive);
      bad.Data(true, Payload(1)); CHECK(bad.got_s.size() == 1); }
}

void TestEpochCounterLimit() {
    Sim sim([](SessionConfig&, SessionConfig&) {}, 0xFFFE);
    sim.c->RequestRekey(); sim.Run(1000);
    CHECK(BothAt(sim, 0xFFFF));
    const int before = CountType(sim.log_c2s, kTypeRekey) + CountType(sim.log_s2c, kTypeRekey);
    sim.c->RequestRekey(); sim.s->RequestRekey(); sim.Run(3000);
    CHECK(CountType(sim.log_c2s, kTypeRekey) + CountType(sim.log_s2c, kTypeRekey) == before);   // no wrap-around, no attempt
    sim.Data(true, Payload(1)); sim.Data(false, Payload(2));
    CHECK(sim.got_s.size() == 1 && sim.got_c.size() == 1 && sim.c->epoch() == 0xFFFF);
    bool saw = false; for (auto& e : sim.c->TakeEvents()) if (e.find("exhausted") != std::string::npos) saw = true;
    CHECK(saw);
}

void TestKeepaliveAndDeadPeer() {
    auto live = [](SessionConfig& c, SessionConfig& s) { c.keepalive_interval_ms = s.keepalive_interval_ms = 10000; c.idle_timeout_ms = s.idle_timeout_ms = 60000; };
    { // an idle but healthy session stays up indefinitely thanks to keepalives, which flow in both directions
        Sim sim(live);
        sim.Run(300000, 500);
        CHECK(sim.c->status() == SessionStatus::kActive && sim.s->status() == SessionStatus::kActive);
        int ka_c = CountType(sim.log_c2s, kTypeKeepalive), ka_s = CountType(sim.log_s2c, kTypeKeepalive);
        CHECK(ka_c >= 25 && ka_c <= 31 && ka_s >= 25 && ka_s <= 31);       // ~ one per 10 s per side, not a flood
        sim.Data(true, Payload(1)); CHECK(sim.got_s.size() == 1);
    }
    { // real traffic suppresses keepalives
        Sim sim(live);
        for (int i = 0; i < 100; ++i) { sim.Data(true, Payload(i)); sim.Data(false, Payload(i)); sim.Tick(1000); }
        CHECK(CountType(sim.log_c2s, kTypeKeepalive) == 0 && CountType(sim.log_s2c, kTypeKeepalive) == 0);
    }
    { // the peer vanishes (nothing from the client any more): the server notices, the client (still hearing the server) does not
        Sim sim(live);
        sim.Run(12000);
        sim.drop = [](bool from_client, const Bytes&) { return from_client; };
        sim.Run(55000);
        CHECK(sim.s->status() == SessionStatus::kActive);                    // 55 s of silence < 60 s
        sim.Run(10000);
        CHECK(sim.s->status() == SessionStatus::kTimedOut && sim.s->end_reason().find("idle timeout") != std::string::npos);
        CHECK(sim.c->status() == SessionStatus::kActive);
        CHECK_THROWS(sim.s->Protect(PacketType::kData, Payload(1)), qvpn::ProtocolError);
        CHECK(sim.s->Open(sim.c->Protect(PacketType::kData, Payload(1))).status == OpenStatus::kSessionEnded);
        CHECK(sim.s->Poll().empty());
        CHECK(!sim.s->MakeClose().empty());                                  // can still say goodbye
    }
    { // replayed, forged and junk packets do NOT keep a dead peer "alive"
        Sim sim(live);
        sim.Run(12000);
        std::vector<Bytes> recorded = sim.log_c2s;
        CHECK(!recorded.empty());
        sim.drop = [](bool from_client, const Bytes&) { return from_client; };
        std::mt19937_64 rng(9);
        for (int t = 0; t < 70 && sim.s->status() == SessionStatus::kActive; ++t) {
            for (const auto& p : recorded) sim.s->Open(p);                     // replay everything the real peer ever sent
            Bytes junk = sim.c->Protect(PacketType::kKeepalive, {});           // right header, wrong tag
            for (size_t j = 20; j < junk.size(); ++j) junk[j] = uint8_t(rng());
            sim.s->Open(junk);
            sim.Tick(1000);
        }
        CHECK(sim.s->status() == SessionStatus::kTimedOut);
    }
    { // both features can be switched off
        Sim sim([](SessionConfig& c, SessionConfig& s) { c.keepalive_interval_ms = s.keepalive_interval_ms = 0; c.idle_timeout_ms = s.idle_timeout_ms = 0; });
        sim.Run(1000000, 5000);
        CHECK(sim.c->status() == SessionStatus::kActive && CountType(sim.log_c2s, kTypeKeepalive) == 0);
    }
    { // idle timeout must leave room for lost keepalives
        auto mk = [&](uint64_t ka, uint64_t idle) { Sim sim([&](SessionConfig& c, SessionConfig&) { c.keepalive_interval_ms = ka; c.idle_timeout_ms = idle; }); };
        mk(10000, 30000);
        CHECK_THROWS(mk(10000, 29999), qvpn::ProtocolError);
        mk(0, 5000); mk(5000, 0);
    }
    { // a rekey keeps working across idle periods with keepalives (they do not disturb the epoch logic)
        Sim sim([](SessionConfig& c, SessionConfig& s) { c.keepalive_interval_ms = s.keepalive_interval_ms = 5000; c.rekey_interval_ms = s.rekey_interval_ms = 30000; });
        sim.Run(200000, 250);
        CHECK(sim.c->epoch() >= 5 && sim.c->epoch() == sim.s->epoch() && sim.c->status() == SessionStatus::kActive);
    }
}

void TestEventsContainNoKeyMaterial() {
    Sim sim;
    sim.c->RequestRekey(); sim.Run(2000);
    auto hex = [](const Bytes& b) { return crypto::BytesToHex(Bytes(b.begin(), b.begin() + 8)); };
    for (auto* sess : {sim.c.get(), sim.s.get()})
        for (const auto& e : sess->TakeEvents()) {
            CHECK(e.find(hex(sim.ck.send_key)) == std::string::npos && e.find(hex(sim.ck.recv_key)) == std::string::npos);
            CHECK(e.find(hex(sim.ck.rekey_secret)) == std::string::npos);
        }
}
}  // namespace

int main() {
    TestBasics();
    TestManualRekeyBothDirections();
    TestTimeTriggerManyRekeysWithGlare();
    TestServerInitiatedByTime();
    TestPacketCountTrigger();
    TestGlareManual();
    TestLossScenarios();
    TestReorderingAndGrace();
    TestReplayOfRecordedRekeyTraffic();
    TestForgedRekeyPackets();
    TestAuthenticatedPeerSendsJunk();
    TestExpiry();
    TestHardPacketCapAndUnresponsivePeer();
    TestPqcModeAndModeMismatch();
    TestEpochCounterLimit();
    TestKeepaliveAndDeadPeer();
    TestEventsContainNoKeyMaterial();
    TEST_PASS("session");
}
