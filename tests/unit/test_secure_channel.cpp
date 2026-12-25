#include <algorithm>
#include <random>
#include <set>
#include <string>
#include "common/error.hpp"
#include "crypto/symmetric/key_utils.hpp"
#include "session/secure_channel.hpp"
#include "test_helpers/check.hpp"
using namespace qvpn;
using namespace qvpn::session;
using protocol::PacketType;
using Bytes = std::vector<uint8_t>;
struct Pair { SecureChannel a, b; };
static Pair MakePair(uint64_t sid = 0x0123456789abcdefULL) {
    ChannelKeys ka, kb;
    ka.session_id = kb.session_id = sid;
    Bytes k1 = crypto::GenerateRandomBytes(32), k2 = crypto::GenerateRandomBytes(32);
    auto iv1 = crypto::GenerateRandomBytes(4), iv2 = crypto::GenerateRandomBytes(4);
    ka.send_key = k1; ka.recv_key = k2; kb.send_key = k2; kb.recv_key = k1;
    std::copy(iv1.begin(), iv1.end(), ka.send_iv.begin()); std::copy(iv2.begin(), iv2.end(), ka.recv_iv.begin());
    std::copy(iv2.begin(), iv2.end(), kb.send_iv.begin()); std::copy(iv1.begin(), iv1.end(), kb.recv_iv.begin());
    return {SecureChannel(ka), SecureChannel(kb)};
}
int main() {
    const Bytes msg = {'i', 'p', '-', 'p', 'a', 'c', 'k', 'e', 't'};
    { // round trip + wire layout
        auto p = MakePair();
        auto w = p.a.Protect(PacketType::kData, msg);
        CHECK(w.size() == 20 + msg.size() + 16);
        CHECK(w[0] == protocol::kProtocolVersion && w[1] == 5);
        CHECK((Bytes(w.begin() + 2, w.begin() + 10) == Bytes{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}));
        CHECK((Bytes(w.begin() + 10, w.begin() + 12) == Bytes(2, 0)));  // epoch 0
        CHECK((Bytes(w.begin() + 12, w.begin() + 20) == Bytes(8, 0)));  // first sequence number is 0
        CHECK(SecureChannel::PeekEpoch(w).value() == 0);
        CHECK(std::search(w.begin(), w.end(), msg.begin(), msg.end()) == w.end());  // plaintext not visible
        auto r = p.b.Open(w);
        CHECK(r.status == OpenStatus::kOk && r.type == PacketType::kData && r.payload == msg);
        // other direction
        auto r2 = p.a.Open(p.b.Protect(PacketType::kData, {1, 2, 3}));
        CHECK(r2.status == OpenStatus::kOk && (r2.payload == Bytes{1, 2, 3}));
        // a channel cannot open its own output (directions use different keys)
        CHECK(p.a.Open(p.a.Protect(PacketType::kData, msg)).status == OpenStatus::kAuthFailed);
    }
    { // sequence numbers increment and ciphertexts differ for identical plaintexts
        auto p = MakePair();
        std::set<std::string> bodies;
        for (uint64_t i = 0; i < 1000; ++i) {
            auto w = p.a.Protect(PacketType::kData, msg);
            CHECK(p.a.NextSendSequence() == i + 1);
            CHECK(bodies.insert(std::string(w.begin() + 20, w.end())).second);
        }
    }
    { // REPLAY: exact duplicate is rejected, original delivery unaffected
        auto p = MakePair();
        auto w = p.a.Protect(PacketType::kData, msg);
        CHECK(p.b.Open(w).status == OpenStatus::kOk);
        CHECK(p.b.Open(w).status == OpenStatus::kReplay);
        CHECK(p.b.Open(w).status == OpenStatus::kReplay);
        CHECK(p.b.stats().replayed == 2 && p.b.stats().received == 1);
    }
    { // REORDERING within the window: every packet delivered exactly once, in any order
        auto p = MakePair();
        std::vector<Bytes> ws;
        for (int i = 0; i < 300; ++i) ws.push_back(p.a.Protect(PacketType::kData, {static_cast<uint8_t>(i), static_cast<uint8_t>(i >> 8)}));
        std::mt19937 rng(7);
        std::vector<size_t> order(ws.size()); for (size_t i = 0; i < order.size(); ++i) order[i] = i;
        std::shuffle(order.begin(), order.end(), rng);
        for (size_t i : order) CHECK(p.b.Open(ws[i]).status == OpenStatus::kOk);
        for (size_t i : order) CHECK(p.b.Open(ws[i]).status == OpenStatus::kReplay);
    }
    { // TOO OLD: after the window slides far ahead, an old (but genuine, never-seen) packet is rejected
        auto p = MakePair();
        auto first = p.a.Protect(PacketType::kData, msg);
        Bytes last;
        for (int i = 0; i < 3000; ++i) last = p.a.Protect(PacketType::kData, msg);
        CHECK(p.b.Open(last).status == OpenStatus::kOk);
        CHECK(p.b.Open(first).status == OpenStatus::kReplay);
    }
    { // TAMPERING: no single-byte change anywhere in the packet may be accepted
        auto p = MakePair();
        auto w = p.a.Protect(PacketType::kData, msg);
        for (size_t i = 0; i < w.size(); ++i)
            for (uint8_t bit : {uint8_t(0x01), uint8_t(0x80)}) {
                auto bad = w; bad[i] ^= bit;
                CHECK(p.b.Open(bad).status != OpenStatus::kOk);
            }
        CHECK(p.b.Open(w).status == OpenStatus::kOk);  // the genuine packet is still accepted afterwards
    }
    { // specific diagnoses
        auto p = MakePair();
        auto w = p.a.Protect(PacketType::kData, msg);
        auto v = w; v[0] = 1;                                          CHECK(p.b.Open(v).status == OpenStatus::kBadVersion);   // the previous wire version is refused
        auto v3 = w; v3[0] = protocol::kProtocolVersion + 1;           CHECK(p.b.Open(v3).status == OpenStatus::kBadVersion);
        auto t6 = w; t6[1] = 6;                                        CHECK(p.b.Open(t6).status == OpenStatus::kAuthFailed); // REKEY is a channel type now; the type byte is authenticated
        auto t1 = w; t1[1] = 1;                                        CHECK(p.b.Open(t1).status == OpenStatus::kBadType);   // handshake type on the data path
        auto t7 = w; t7[1] = 7;                                        CHECK(p.b.Open(t7).status == OpenStatus::kAuthFailed); // type is authenticated
        auto sid = w; sid[9] ^= 1;                                     CHECK(p.b.Open(sid).status == OpenStatus::kWrongSession);
        auto sq = w; sq[19] ^= 1;                                      CHECK(p.b.Open(sq).status == OpenStatus::kAuthFailed);  // sequence is authenticated
        auto ep = w; ep[11] ^= 1;                                      CHECK(p.b.Open(ep).status == OpenStatus::kBadEpoch);    // epoch the channel does not hold
        auto ct = w; ct[20] ^= 1;                                      CHECK(p.b.Open(ct).status == OpenStatus::kAuthFailed);
        CHECK(p.b.Open(Bytes(w.begin(), w.begin() + 20)).status == OpenStatus::kMalformed);
        CHECK(p.b.Open(Bytes{}).status == OpenStatus::kMalformed);
        auto big = w; big.push_back(0);                                CHECK(p.b.Open(big).status == OpenStatus::kAuthFailed);
        auto maxseq = w; for (int i = 12; i < 20; ++i) maxseq[i] = 0xff; CHECK(p.b.Open(maxseq).status == OpenStatus::kMalformed);  // 2^64-1 is never valid
    }
    { // forged packets must not advance/poison the replay window (DoS resistance)
        auto p = MakePair();
        auto genuine = p.a.Protect(PacketType::kData, msg);   // seq 0
        auto forged = genuine;
        for (int i = 12; i < 20; ++i) forged[i] = 0;
        forged[12] = 0x7f;                                     // huge sequence number, garbage tag
        CHECK(p.b.Open(forged).status == OpenStatus::kAuthFailed);
        CHECK(p.b.Open(genuine).status == OpenStatus::kOk);    // still accepted: window was not advanced
    }
    { // packets from a different session / different keys
        auto p1 = MakePair(1), p2 = MakePair(2);
        CHECK(p2.b.Open(p1.a.Protect(PacketType::kData, msg)).status == OpenStatus::kWrongSession);
        auto p3 = MakePair(1);  // same session id, different keys
        CHECK(p3.b.Open(p1.a.Protect(PacketType::kData, msg)).status == OpenStatus::kAuthFailed);
    }
    { // EPOCHS: keys are bound to their epoch; a packet for another epoch is reported as such, never decrypted
        ChannelKeys ka, kb;
        ka.session_id = kb.session_id = 77; ka.epoch = kb.epoch = 5;
        Bytes k1 = crypto::GenerateRandomBytes(32), k2 = crypto::GenerateRandomBytes(32);
        ka.send_key = k1; ka.recv_key = k2; kb.send_key = k2; kb.recv_key = k1;
        SecureChannel a(ka), b(kb);
        CHECK(a.Epoch() == 5);
        auto w = a.Protect(PacketType::kData, msg);
        CHECK(SecureChannel::PeekEpoch(w).value() == 5 && w[10] == 0 && w[11] == 5);
        CHECK(b.Open(w).status == OpenStatus::kOk);
        auto other = a.Protect(PacketType::kData, msg); other[11] = 4;
        CHECK(b.Open(other).status == OpenStatus::kBadEpoch);
        CHECK(b.stats().bad_epoch == 1);
        CHECK(!SecureChannel::PeekEpoch(Bytes(5, 0)).has_value());
        // identical keys at another epoch still do not interoperate (epoch is in the AAD and the check)
        ChannelKeys kc = kb; kc.epoch = 6; SecureChannel c(kc);
        CHECK(c.Open(w).status == OpenStatus::kBadEpoch);
    }
    { // CLOSE and KEEPALIVE are authenticated and typed; handshake/rekey types cannot be sent on the channel
        auto p = MakePair();
        auto k = p.b.Open(p.a.Protect(PacketType::kKeepalive, {}));
        CHECK(k.status == OpenStatus::kOk && k.type == PacketType::kKeepalive && k.payload.empty());
        auto c = p.b.Open(p.a.Protect(PacketType::kClose, {}));
        CHECK(c.status == OpenStatus::kOk && c.type == PacketType::kClose);
        CHECK_THROWS(p.a.Protect(PacketType::kClientHello, {}), qvpn::ProtocolError);
        CHECK_THROWS(p.a.Protect(PacketType::kServerHello, {}), qvpn::ProtocolError);
        auto rk = p.b.Open(p.a.Protect(PacketType::kRekey, {1, 2}));                  // re-key messages travel on the channel
        CHECK(rk.status == OpenStatus::kOk && rk.type == PacketType::kRekey && (rk.payload == Bytes{1, 2}));
        // an attacker cannot forge a CLOSE: flipping DATA->CLOSE in the header breaks the tag
        auto d = p.a.Protect(PacketType::kData, {1}); d[1] = 8;
        CHECK(p.b.Open(d).status == OpenStatus::kAuthFailed);
    }
    { // SEQUENCE EXHAUSTION: the sender refuses rather than wrapping (which would reuse a nonce)
        auto p = MakePair();
        p.a.SetNextSendSequenceForTesting(UINT64_MAX - 1);
        auto last = p.a.Protect(PacketType::kData, msg);
        CHECK(p.b.Open(last).status == OpenStatus::kOk);       // 2^64-2 is the last valid sequence number
        CHECK_THROWS(p.a.Protect(PacketType::kData, msg), qvpn::CryptoError);
        CHECK_THROWS(p.a.Protect(PacketType::kData, msg), qvpn::CryptoError);
        CHECK(p.a.NextSendSequence() == UINT64_MAX);           // did not wrap
    }
    { // large sequence numbers work end to end (receiver window handles a jump)
        auto p = MakePair();
        p.a.SetNextSendSequenceForTesting(1ULL << 40);
        CHECK(p.b.Open(p.a.Protect(PacketType::kData, msg)).status == OpenStatus::kOk);
    }
    { // hostile input: random datagrams and mutated genuine packets never succeed and never throw
        auto p = MakePair();
        std::mt19937_64 rng(99);
        for (int i = 0; i < 20000; ++i) {
            Bytes junk(rng() % 200);
            for (auto& b : junk) b = static_cast<uint8_t>(rng());
            CHECK(p.b.Open(junk).status != OpenStatus::kOk);
        }
        auto w = p.a.Protect(PacketType::kData, msg);
        for (int i = 0; i < 5000; ++i) { auto m = w; m[rng() % m.size()] ^= static_cast<uint8_t>(1 + rng() % 255); CHECK(p.b.Open(m).status != OpenStatus::kOk); }
        CHECK(p.b.stats().auth_failed + p.b.stats().malformed + p.b.stats().bad_type + p.b.stats().bad_version + p.b.stats().wrong_session > 20000);
    }
    TEST_PASS("secure_channel");
}
