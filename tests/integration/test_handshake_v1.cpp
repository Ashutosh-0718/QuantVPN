// Drives the REAL ClientHandshake / ServerHandshake state machines (the same code the binaries use)
// through legitimate flows and through active-attacker scenarios.
#include <memory>
#include <set>
#include <string>
#include "common/error.hpp"
#include "crypto/kem/ml_kem.hpp"
#include "crypto/symmetric/key_utils.hpp"
#include "protocol/handshake/handshake.hpp"
#include "protocol/handshake/messages.hpp"
#include "session/secure_channel.hpp"
#include "test_helpers/check.hpp"
using namespace qvpn;
using namespace qvpn::protocol;
using Bytes = std::vector<uint8_t>;
using K = KexMode;
static const std::vector<K> kHybrid = {K::kHybridX25519MlKem768}, kPqc = {K::kMlKem768},
                            kBoth = {K::kHybridX25519MlKem768, K::kMlKem768};
constexpr size_t kSigSize = 3309;

static const crypto::MlDsaKeyPair& Id() { static auto id = crypto::MlDsa65::GenerateKeyPair(); return id; }
struct Parties {
    ClientHandshake client;
    ServerHandshake server;
    Parties(const std::vector<K>& cm, const std::vector<K>& sm, const crypto::MlDsaKeyPair& server_id = Id(),
            const Bytes& pinned = Id().public_key)
        : client({pinned, cm}), server({server_id, sm}) {}
};
struct Flow { Bytes ch, sh, cf, sc; };
static Flow Run(Parties& p) {
    Flow f;
    f.ch = p.client.BuildClientHello();
    CHECK(p.server.ProcessClientHello(f.ch, &f.sh) == HsError::kNone);
    CHECK(p.client.ProcessServerHello(f.sh, &f.cf) == HsError::kNone);
    CHECK(p.server.ProcessClientFinish(f.cf, &f.sc) == HsError::kNone);
    CHECK(p.client.ProcessServerConfirm(f.sc) == HsError::kNone);
    return f;
}
static bool TrafficWorks(session::SecureChannel& c, session::SecureChannel& s) {
    Bytes up = {1, 2, 3}, down = {9, 8, 7, 6};
    auto a = s.Open(c.Protect(PacketType::kData, up));
    auto b = c.Open(s.Protect(PacketType::kData, down));
    return a.status == session::OpenStatus::kOk && a.payload == up && b.status == session::OpenStatus::kOk && b.payload == down;
}
// A server holding the REAL identity key that misbehaves: signs a ServerHello with whatever fields we choose.
static Bytes RogueServerHello(const Bytes& client_hello, uint16_t mode, uint16_t sig_alg = 1, uint16_t cipher = 1, uint16_t kdf = 1) {
    ServerHello sh;
    sh.session_id = 0x1111222233334444ULL;
    auto r = crypto::GenerateRandomBytes(32); std::copy(r.begin(), r.end(), sh.random.begin());
    sh.kex_mode = mode; sh.sig_alg = sig_alg; sh.cipher = cipher; sh.kdf = kdf;
    if (KexModeUsesX25519(mode)) sh.x25519_public_key = crypto::GenerateRandomBytes(32);
    sh.ml_kem_public_key = crypto::MlKem768::GenerateKeyPair().public_key;
    const auto th = TranscriptHash(client_hello, SerializeServerHelloUnsigned(sh));
    if (sig_alg == crypto::kSigMlDsa44Id) {   // a different (valid, well-formed) signature algorithm than the client pinned
        auto k44 = crypto::MlDsa::GenerateKeyPair(crypto::MlDsaLevel::k44);
        sh.signature = crypto::MlDsa::Sign(crypto::MlDsaLevel::k44, k44.secret_key, th, ServerAuthContext());
    } else {
        sh.signature = crypto::MlDsa65::Sign(Id().secret_key, th, ServerAuthContext());
    }
    return SerializeServerHello(sh);
}

int main() {
    // ===== 1. hybrid happy path
    {
        Parties p(kHybrid, kHybrid);
        Run(p);
        CHECK(p.client.Established() && p.server.Established());
        CHECK(p.client.SelectedKexMode() == 3 && p.server.SelectedKexMode() == 3);
        CHECK(p.client.SessionId() == p.server.SessionId() && p.client.SessionId() != 0);
        session::SecureChannel c(p.client.TakeChannelKeys()), s(p.server.TakeChannelKeys());
        CHECK(c.SessionId() == s.SessionId());
        CHECK(TrafficWorks(c, s));
        CHECK_THROWS(p.client.TakeChannelKeys(), qvpn::ProtocolError);  // keys are handed out once
        CHECK_THROWS(p.server.TakeChannelKeys(), qvpn::ProtocolError);
    }
    // ===== 2. PQC-only happy path: no X25519 material on the wire at all
    {
        Parties p(kPqc, kPqc);
        auto f = Run(p);
        CHECK(p.client.SelectedKexMode() == 2);
        CHECK(ParseClientHello(f.ch)->x25519_key_share.empty());
        CHECK(ParseServerHello(f.sh)->x25519_public_key.empty());
        session::SecureChannel c(p.client.TakeChannelKeys()), s(p.server.TakeChannelKeys());
        CHECK(TrafficWorks(c, s));
    }
    // ===== 3. negotiation follows the SERVER's preference among mutually offered modes
    {
        struct Row { std::vector<K> client, server; uint16_t expect; };
        for (const Row& r : {Row{kBoth, kBoth, 3}, Row{{K::kMlKem768, K::kHybridX25519MlKem768}, kBoth, 3},
                             Row{kBoth, kPqc, 2}, Row{kBoth, {K::kMlKem768, K::kHybridX25519MlKem768}, 2}, Row{kHybrid, kBoth, 3}}) {
            Parties p(r.client, r.server);
            Run(p);
            CHECK(p.client.SelectedKexMode() == r.expect && p.server.SelectedKexMode() == r.expect);
        }
    }
    // ===== 4. no common suite: the server refuses and produces nothing
    for (auto cs : {std::make_pair(kHybrid, kPqc), std::make_pair(kPqc, kHybrid)}) {
        Parties p(cs.first, cs.second);
        Bytes sh;
        CHECK(p.server.ProcessClientHello(p.client.BuildClientHello(), &sh) == HsError::kNoCommonSuite);
        CHECK(sh.empty());
    }
    // ===== 5. DOWNGRADE (a): man-in-the-middle edits the ClientHello's offer in flight
    {
        // 5a: strips "hybrid" so that the server will select PQC-only
        Parties p(kBoth, kBoth);
        auto ch = ParseClientHello(p.client.BuildClientHello());
        ch->kex_modes = {2};
        Bytes sh, cf;
        CHECK(p.server.ProcessClientHello(SerializeClientHello(*ch), &sh) == HsError::kNone);   // the server is fooled...
        CHECK(ParseServerHello(sh)->kex_mode == 2);                                              // ...and really picks the weaker mode
        CHECK(p.client.ProcessServerHello(sh, &cf) == HsError::kSignatureInvalid);               // ...but the CLIENT detects it
        CHECK(!p.client.Established() && cf.empty());
        // 5b: any other edit of the offer (here: bogus extra signature algorithm) is detected the same way
        Parties q(kBoth, kBoth);
        auto ch2 = ParseClientHello(q.client.BuildClientHello());
        ch2->sig_algs.push_back(0x4242);
        CHECK(q.server.ProcessClientHello(SerializeClientHello(*ch2), &sh) == HsError::kNone);
        CHECK(q.client.ProcessServerHello(sh, &cf) == HsError::kSignatureInvalid);
        // 5c: changing the client random is detected too
        Parties r(kBoth, kBoth);
        auto ch3 = ParseClientHello(r.client.BuildClientHello());
        ch3->random[0] ^= 1;
        CHECK(r.server.ProcessClientHello(SerializeClientHello(*ch3), &sh) == HsError::kNone);
        CHECK(r.client.ProcessServerHello(sh, &cf) == HsError::kSignatureInvalid);
        // 5d: replacing the client's X25519 key share (so the MITM could later share a secret with the server)
        Parties s(kHybrid, kHybrid);
        auto ch4 = ParseClientHello(s.client.BuildClientHello());
        ch4->x25519_key_share = crypto::GenerateRandomBytes(32);
        CHECK(s.server.ProcessClientHello(SerializeClientHello(*ch4), &sh) == HsError::kNone);
        CHECK(s.client.ProcessServerHello(sh, &cf) == HsError::kSignatureInvalid);
    }
    // ===== 6. DOWNGRADE (b): man-in-the-middle edits the ServerHello's selection in flight
    {
        for (const auto& client_modes : {kBoth, kHybrid}) {
            Parties p(client_modes, kBoth);
            Bytes sh, cf;
            CHECK(p.server.ProcessClientHello(p.client.BuildClientHello(), &sh) == HsError::kNone);
            auto parsed = *ParseServerHello(sh);
            CHECK(parsed.kex_mode == 3);
            parsed.kex_mode = 2; parsed.x25519_public_key.clear();      // "select PQC-only instead", keep the real signature
            auto err = p.client.ProcessServerHello(SerializeServerHello(parsed), &cf);
            // client offered both -> caught by the signature; client offered hybrid only -> caught by the offer check
            CHECK(err == (client_modes.size() == 2 ? HsError::kSignatureInvalid : HsError::kSelectionNotOffered));
            CHECK(!p.client.Established());
        }
    }
    // ===== 7. a server holding the REAL key that picks something the client never offered
    {
        Parties p(kHybrid, kBoth);
        Bytes cf;
        auto ch = p.client.BuildClientHello();
        CHECK(p.client.ProcessServerHello(RogueServerHello(ch, 2), &cf) == HsError::kSelectionNotOffered);      // PQC not offered
        CHECK(p.client.ProcessServerHello(RogueServerHello(ch, 3, /*sig_alg=*/3), &cf) == HsError::kSelectionNotOffered);  // ML-DSA-44 not offered (client pinned ML-DSA-65)
        CHECK(p.client.ProcessServerHello(RogueServerHello(ch, 3, /*sig_alg=*/2), &cf) == HsError::kMalformed);  // SLH-DSA id: unsupported, rejected at parse
        // a real-key server selecting a cipher / KDF the client never offered (valid ids, correctly signed)
        CHECK(p.client.ProcessServerHello(RogueServerHello(ch, 3, 1, /*cipher=*/2), &cf) == HsError::kSelectionNotOffered);
        CHECK(p.client.ProcessServerHello(RogueServerHello(ch, 3, 1, 1, /*kdf=*/2), &cf) == HsError::kSelectionNotOffered);
        CHECK(p.client.ProcessServerHello(RogueServerHello(ch, 3), &cf) == HsError::kNone);                     // control: a legal selection passes
    }
    // ===== 8. server authentication
    {
        // attacker with its OWN valid ML-DSA key and a perfectly well-formed hello
        auto evil = crypto::MlDsa65::GenerateKeyPair();
        Parties p(kHybrid, kHybrid, evil);   // client pins Id(), server holds `evil`
        Bytes sh, cf;
        CHECK(p.server.ProcessClientHello(p.client.BuildClientHello(), &sh) == HsError::kNone);
        CHECK(p.client.ProcessServerHello(sh, &cf) == HsError::kSignatureInvalid);
        // client pinned the wrong key
        Parties q(kHybrid, kHybrid, Id(), crypto::MlDsa65::GenerateKeyPair().public_key);
        CHECK(q.server.ProcessClientHello(q.client.BuildClientHello(), &sh) == HsError::kNone);
        CHECK(q.client.ProcessServerHello(sh, &cf) == HsError::kSignatureInvalid);
        // a pinned key whose length matches no ML-DSA parameter set is rejected up front (fail closed, no crash)
        CHECK_THROWS(Parties(kHybrid, kHybrid, Id(), Bytes(10)), qvpn::ProtocolError);
    }
    // ===== 9. every region of the ServerHello is protected: flip a bit anywhere -> never accepted
    {
        Parties p(kHybrid, kHybrid);
        Bytes sh, cf;
        CHECK(p.server.ProcessClientHello(p.client.BuildClientHello(), &sh) == HsError::kNone);
        std::vector<size_t> positions = {0, 1, 2, 9, 10, 41, 42, 49, 50, 51, 52, 83, 84, 700, 1267, 1268, 3000, sh.size() - 1};
        for (size_t pos : positions) {
            Bytes bad = sh; bad[pos] ^= 0x01;
            CHECK(p.client.ProcessServerHello(bad, &cf) != HsError::kNone);
            CHECK(!p.client.Established() && cf.empty());
        }
        // ...and a failed attempt does not poison the handshake: the genuine hello is still accepted
        CHECK(p.client.ProcessServerHello(sh, &cf) == HsError::kNone);
    }
    // ===== 10. forged / garbage ServerHellos first, then the real one
    {
        Parties p(kHybrid, kHybrid);
        Bytes ch = p.client.BuildClientHello(), sh, cf;
        CHECK(p.server.ProcessClientHello(ch, &sh) == HsError::kNone);
        auto evil = crypto::MlDsa65::GenerateKeyPair();
        Parties fake(kHybrid, kHybrid, evil);
        Bytes forged;
        CHECK(fake.server.ProcessClientHello(ch, &forged) == HsError::kNone);      // attacker answers our real ClientHello
        CHECK(p.client.ProcessServerHello(forged, &cf) == HsError::kSignatureInvalid);
        CHECK(p.client.ProcessServerHello(Bytes(500, 0x41), &cf) == HsError::kMalformed);
        CHECK(p.client.ProcessServerHello(sh, &cf) == HsError::kNone);
        CHECK(p.server.ProcessClientFinish(cf, &sh) == HsError::kNone);
    }
    // ===== 11. attacks on ClientFinish (what the server must reject)
    {
        Parties p(kHybrid, kHybrid);
        Bytes sh, cf, sc, ch = p.client.BuildClientHello();
        CHECK(p.server.ProcessClientHello(ch, &sh) == HsError::kNone);
        CHECK(p.client.ProcessServerHello(sh, &cf) == HsError::kNone);
        Bytes bad = cf; bad[20] ^= 1;                                   // tampered ML-KEM ciphertext (implicit rejection -> wrong keys)
        CHECK(p.server.ProcessClientFinish(bad, &sc) == HsError::kConfirmationFailed);
        bad = cf; bad[cf.size() - 1] ^= 1;                              // tampered finished MAC
        CHECK(p.server.ProcessClientFinish(bad, &sc) == HsError::kConfirmationFailed);
        bad = cf; bad[9] ^= 1;                                          // wrong session id
        CHECK(p.server.ProcessClientFinish(bad, &sc) == HsError::kBadSession);
        bad = cf; bad[0] = 9;                                           CHECK(p.server.ProcessClientFinish(bad, &sc) == HsError::kMalformed);
        CHECK(p.server.ProcessClientFinish(Bytes(cf.begin(), cf.end() - 1), &sc) == HsError::kMalformed);
        CHECK(p.server.ProcessClientFinish(Bytes(48, 7), &sc) == HsError::kMalformed);
        CHECK(!p.server.Established());                                  // none of that changed the state...
        CHECK(p.server.ProcessClientFinish(cf, &sc) == HsError::kNone);  // ...the genuine message still works
        CHECK(p.client.ProcessServerConfirm(sc) == HsError::kNone);
    }
    // ===== 12. attacks on ServerConfirm (what the client must reject)
    {
        Parties p(kHybrid, kHybrid);
        Bytes sh, cf, sc, ch = p.client.BuildClientHello();
        CHECK(p.server.ProcessClientHello(ch, &sh) == HsError::kNone);
        CHECK(p.client.ProcessServerHello(sh, &cf) == HsError::kNone);
        CHECK(p.server.ProcessClientFinish(cf, &sc) == HsError::kNone);
        Bytes bad = sc; bad[bad.size() - 1] ^= 1;
        CHECK(p.client.ProcessServerConfirm(bad) == HsError::kConfirmationFailed);
        CHECK(!p.client.Established());
        CHECK_THROWS(p.client.TakeChannelKeys(), qvpn::ProtocolError);   // no keys are released before confirmation
        ServerConfirm fake{p.client.SessionId(), crypto::GenerateRandomBytes(48)};   // peer that does not know the keys
        CHECK(p.client.ProcessServerConfirm(SerializeServerConfirm(fake)) == HsError::kConfirmationFailed);
        bad = sc; bad[9] ^= 1;
        CHECK(p.client.ProcessServerConfirm(bad) == HsError::kBadSession);
        CHECK(p.client.ProcessServerConfirm(sc) == HsError::kNone);
        CHECK(p.client.Established());
    }
    // ===== 13. state machine ordering and idempotent retransmission
    {
        Parties p(kHybrid, kHybrid);
        Bytes out;
        CHECK(p.client.ProcessServerHello(Bytes(10), &out) == HsError::kWrongState);        // before sending a hello
        CHECK(p.client.ProcessServerConfirm(Bytes(10)) == HsError::kWrongState);
        CHECK(p.server.ProcessClientFinish(Bytes(10), &out) == HsError::kWrongState);       // before any hello
        Bytes ch = p.client.BuildClientHello();
        CHECK(p.client.BuildClientHello() == ch);                                            // idempotent
        Bytes sh1, sh2, cf1, cf2, sc1, sc2;
        CHECK(p.server.ProcessClientHello(ch, &sh1) == HsError::kNone);
        CHECK(p.server.ProcessClientHello(ch, &sh2) == HsError::kNone && sh1 == sh2);        // retransmitted hello -> same answer
        Parties other(kHybrid, kHybrid);
        CHECK(p.server.ProcessClientHello(other.client.BuildClientHello(), &out) == HsError::kWrongState);  // a different hello is not accepted
        CHECK(p.client.ProcessServerHello(sh1, &cf1) == HsError::kNone);
        CHECK(p.client.ProcessServerHello(sh1, &cf2) == HsError::kNone && cf1 == cf2);       // retransmitted ServerHello -> same ClientFinish
        CHECK(p.client.ProcessServerConfirm(Bytes(10)) == HsError::kMalformed);
        CHECK(p.server.ProcessClientFinish(cf1, &sc1) == HsError::kNone);
        CHECK(p.server.ProcessClientFinish(cf1, &sc2) == HsError::kNone && sc1 == sc2);      // retransmitted finish -> same confirm
        Bytes other_cf = cf1; other_cf[30] ^= 1;
        CHECK(p.server.ProcessClientFinish(other_cf, &out) == HsError::kWrongState);         // anything else after establishment is refused
        CHECK(p.client.ProcessServerConfirm(sc1) == HsError::kNone);
        CHECK(p.client.ProcessServerConfirm(sc1) == HsError::kNone);                         // duplicate confirm is harmless
    }
    // ===== 14. REPLAY of a recorded handshake against fresh instances
    {
        Parties p1(kHybrid, kHybrid);
        Flow rec = Run(p1);
        Parties p2(kHybrid, kHybrid);
        Bytes sh2, cf2, sc2, out;
        // replay the recorded ClientHello to a new server: harmless, it answers with fresh randomness
        CHECK(p2.server.ProcessClientHello(rec.ch, &sh2) == HsError::kNone);
        CHECK(sh2 != rec.sh && ParseServerHello(sh2)->session_id != ParseServerHello(rec.sh)->session_id);
        // replay the recorded ClientFinish to it: wrong session
        CHECK(p2.server.ProcessClientFinish(rec.cf, &out) == HsError::kBadSession);
        // replay the recorded ServerHello to a new client: it was bound to a different ClientHello
        Bytes ch2 = p2.client.BuildClientHello();
        CHECK(p2.client.ProcessServerHello(rec.sh, &out) == HsError::kSignatureInvalid);
        // legit second handshake proceeds; then the recorded ServerConfirm is replayed to the client
        Parties p3(kHybrid, kHybrid);
        Bytes sh3, cf3;
        CHECK(p3.server.ProcessClientHello(p3.client.BuildClientHello(), &sh3) == HsError::kNone);
        CHECK(p3.client.ProcessServerHello(sh3, &cf3) == HsError::kNone);
        CHECK(p3.client.ProcessServerConfirm(rec.sc) == HsError::kBadSession);
        auto sc_forged = *ParseServerConfirm(rec.sc);
        sc_forged.session_id = p3.client.SessionId();                        // old MAC with the new session id spliced in
        CHECK(p3.client.ProcessServerConfirm(SerializeServerConfirm(sc_forged)) == HsError::kConfirmationFailed);
        (void)ch2; (void)cf2; (void)sc2;
    }
    // ===== 15. independence of sessions
    {
        std::set<uint64_t> ids; std::set<std::string> randoms, first_ct;
        std::vector<std::unique_ptr<session::SecureChannel>> chans;
        for (int i = 0; i < 5; ++i) {
            Parties p(kHybrid, kHybrid);
            Flow f = Run(p);
            CHECK(ids.insert(p.client.SessionId()).second);
            CHECK(randoms.insert(std::string(f.sh.begin() + 10, f.sh.begin() + 42)).second);
            chans.push_back(std::make_unique<session::SecureChannel>(p.client.TakeChannelKeys()));
            auto w = chans.back()->Protect(PacketType::kData, {1, 2, 3});
            CHECK(first_ct.insert(std::string(w.begin() + 18, w.end())).second);   // same plaintext, different session -> different ciphertext
            auto other = session::SecureChannel(p.server.TakeChannelKeys());
            CHECK(other.Open(w).status == session::OpenStatus::kOk);
        }
        // a packet from one session is not accepted by another
        Parties a(kHybrid, kHybrid), b(kHybrid, kHybrid);
        Run(a); Run(b);
        session::SecureChannel ca(a.client.TakeChannelKeys()), sb(b.server.TakeChannelKeys());
        CHECK(sb.Open(ca.Protect(PacketType::kData, {1})).status == session::OpenStatus::kWrongSession);
    }
    // ===== 16. configuration is validated: a client/server can never be built around an unsupported or empty mode list
    {
        CHECK_THROWS(ClientHandshake({Id().public_key, {K::kX25519}}), qvpn::ProtocolError);
        CHECK_THROWS(ClientHandshake({Id().public_key, {}}), qvpn::ProtocolError);
        CHECK_THROWS(ServerHandshake({Id(), {K::kX25519}}), qvpn::ProtocolError);
        CHECK_THROWS(ServerHandshake({Id(), {}}), qvpn::ProtocolError);
    }
    TEST_PASS("handshake_v1");
}
