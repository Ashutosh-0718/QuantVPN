// Phase 13: crypto agility end to end through the REAL handshake + session code.
//  1. every (signature level x KEM mode x cipher x KDF) combination negotiates exactly the server's first common choice
//     and carries traffic + a re-key under the negotiated suite;
//  2. disjoint preference lists fail closed (kNoCommonSuite) with nothing established;
//  3. a man-in-the-middle that edits any offered list or any selected parameter is never accepted (signature / offer check).
#include <algorithm>
#include <map>
#include "common/error.hpp"
#include "crypto/crypto_provider/algorithms.hpp"
#include "crypto/signatures/ml_dsa.hpp"
#include "protocol/handshake/handshake.hpp"
#include "protocol/handshake/messages.hpp"
#include "session/session.hpp"
#include "test_helpers/check.hpp"
using namespace qvpn;
using namespace qvpn::protocol;
using Bytes = std::vector<uint8_t>;
using K = KexMode;
static const std::vector<K> kAllModes = {K::kHybridX25519MlKem768, K::kMlKem768, K::kHybridX25519MlKem512, K::kHybridX25519MlKem1024,
                                         K::kMlKem512, K::kMlKem1024};

static const crypto::MlDsaKeyPair& IdFor(crypto::MlDsaLevel l) {
    static std::map<int, crypto::MlDsaKeyPair> ids;
    int k = int(l);
    if (!ids.count(k)) ids[k] = crypto::MlDsa::GenerateKeyPair(l);
    return ids[k];
}
struct Pair {
    ClientHandshake c; ServerHandshake s;
    Pair(const crypto::MlDsaKeyPair& srv, const crypto::MlDsaKeyPair& pinned, std::vector<K> cm, std::vector<uint16_t> cc, std::vector<uint16_t> ck,
         std::vector<K> sm, std::vector<uint16_t> sc, std::vector<uint16_t> sk)
        : c({pinned.public_key, cm, cc, ck}), s({srv, sm, sc, sk}) {}
};
struct Flow { Bytes ch, sh, cf, sc; HsError e1 = HsError::kNone, e2 = HsError::kNone, e3 = HsError::kNone, e4 = HsError::kNone; };
static Flow Run(Pair& p) {
    Flow f;
    f.ch = p.c.BuildClientHello();
    f.e1 = p.s.ProcessClientHello(f.ch, &f.sh); if (f.e1 != HsError::kNone) return f;
    f.e2 = p.c.ProcessServerHello(f.sh, &f.cf); if (f.e2 != HsError::kNone) return f;
    f.e3 = p.s.ProcessClientFinish(f.cf, &f.sc); if (f.e3 != HsError::kNone) return f;
    f.e4 = p.c.ProcessServerConfirm(f.sc);
    return f;
}
static uint16_t FirstCommon(const std::vector<uint16_t>& server, const std::vector<uint16_t>& client) {
    for (auto s : server) if (std::find(client.begin(), client.end(), s) != client.end()) return s;
    return 0;
}
// Handshake -> sessions -> data both ways -> forced re-key -> data both ways (under the negotiated suite).
static void TrafficAndRekey(Pair& p, uint16_t want_mode, uint16_t want_cipher, uint16_t want_kdf) {
    auto ck = p.c.TakeChannelKeys(); auto sk = p.s.TakeChannelKeys();
    CHECK(ck.cipher == want_cipher && sk.cipher == want_cipher && ck.kdf == want_kdf && sk.kdf == want_kdf);
    uint64_t now = 1000;
    session::SessionConfig cc, sc;
    cc.is_client = true; sc.is_client = false;
    cc.kex_mode = sc.kex_mode = want_mode;
    cc.keepalive_interval_ms = sc.keepalive_interval_ms = 0; cc.idle_timeout_ms = sc.idle_timeout_ms = 0;
    session::Session c(ck, cc, [&] { return now; }), s(sk, sc, [&] { return now; });
    auto data_ok = [&] {
        Bytes up = {1, 2, 3}, down = {4, 5, 6, 7};
        auto a = s.Open(c.Protect(PacketType::kData, up)); auto b = c.Open(s.Protect(PacketType::kData, down));
        return a.status == session::OpenStatus::kOk && a.payload == up && b.status == session::OpenStatus::kOk && b.payload == down;
    };
    CHECK(data_ok());
    c.RequestRekey();
    std::vector<Bytes> to_s = c.Poll(), to_c;
    for (int guard = 0; guard < 50 && (!to_s.empty() || !to_c.empty()); ++guard) {
        std::vector<Bytes> next_c, next_s;
        for (auto& pkt : to_s) { auto r = s.Open(pkt); CHECK(r.status == session::OpenStatus::kOk); for (auto& x : r.replies) next_c.push_back(x); }
        for (auto& pkt : to_c) { auto r = c.Open(pkt); CHECK(r.status == session::OpenStatus::kOk); for (auto& x : r.replies) next_s.push_back(x); }
        to_c = next_c; to_s = next_s;
        now += 10;
    }
    now += 100; for (auto& pkt : c.Poll()) s.Open(pkt); for (auto& pkt : s.Poll()) c.Open(pkt);
    CHECK(c.completed_rekeys() == 1 && s.completed_rekeys() == 1 && c.epoch() == 1 && s.epoch() == 1);
    CHECK(c.status() == session::SessionStatus::kActive && s.status() == session::SessionStatus::kActive);
    CHECK(data_ok());
}

int main() {
    const std::vector<std::vector<uint16_t>> cipher_lists = {{1}, {2}, {1, 2}, {2, 1}};
    const std::vector<std::vector<uint16_t>> kdf_lists = {{1}, {2}, {1, 2}, {2, 1}};
    const std::vector<crypto::MlDsaLevel> levels = {crypto::MlDsaLevel::k44, crypto::MlDsaLevel::k65, crypto::MlDsaLevel::k87};

    // ===== 1. full matrix: server prefers one thing; the client offers every alternative in the OPPOSITE order
    int ran = 0;
    for (auto lvl : levels)
        for (K mode : kAllModes)
            for (const auto& sc : cipher_lists)
                for (const auto& sk : kdf_lists) {
                    std::vector<uint16_t> cc = sc, ck = sk; std::reverse(cc.begin(), cc.end()); std::reverse(ck.begin(), ck.end());
                    std::vector<K> cm = kAllModes; std::reverse(cm.begin(), cm.end());
                    Pair p(IdFor(lvl), IdFor(lvl), cm, cc, ck, {mode}, sc, sk);
                    Flow f = Run(p);
                    CHECK(f.e1 == HsError::kNone && f.e2 == HsError::kNone && f.e3 == HsError::kNone && f.e4 == HsError::kNone);
                    CHECK(p.c.Established() && p.s.Established());
                    CHECK(p.c.SelectedKexMode() == uint16_t(mode) && p.s.SelectedKexMode() == uint16_t(mode));
                    CHECK(p.c.SelectedCipher() == sc.front() && p.s.SelectedCipher() == sc.front());   // SERVER preference decides
                    CHECK(p.c.SelectedKdf() == sk.front() && p.s.SelectedKdf() == sk.front());
                    // only for a representative subset (full traffic+rekey is the slow part)
                    if (lvl == crypto::MlDsaLevel::k65 || (sc.size() == 2 && sk.size() == 2 && (mode == K::kMlKem1024 || mode == K::kHybridX25519MlKem512)))
                        TrafficAndRekey(p, uint16_t(mode), sc.front(), sk.front());
                    ++ran;
                }
    CHECK(ran == 3 * 6 * 16);

    // server preference order decides among several common choices; client order is irrelevant
    {
        Pair p(IdFor(crypto::MlDsaLevel::k65), IdFor(crypto::MlDsaLevel::k65), {K::kMlKem768, K::kHybridX25519MlKem1024}, {1, 2}, {1, 2},
               {K::kHybridX25519MlKem1024, K::kMlKem768}, {2, 1}, {2, 1});
        Run(p);
        CHECK(p.c.SelectedKexMode() == uint16_t(K::kHybridX25519MlKem1024) && p.c.SelectedCipher() == 2 && p.c.SelectedKdf() == 2);
    }
    CHECK(FirstCommon({2, 1}, {1}) == 1 && FirstCommon({1}, {2}) == 0);

    // ===== 2. disjoint lists -> clean failure, nothing established, no keys handed out
    {
        const auto& id = IdFor(crypto::MlDsaLevel::k65);
        struct Case { std::vector<K> cm; std::vector<uint16_t> cc, ck; std::vector<K> sm; std::vector<uint16_t> sc, sk; };
        std::vector<Case> cases = {
            {{K::kMlKem768}, {1}, {1}, {K::kHybridX25519MlKem768}, {1}, {1}},   // modes disjoint
            {{K::kMlKem512}, {1}, {1}, {K::kMlKem768}, {1}, {1}},               // 512 is never implied by 768
            {{K::kMlKem768}, {1}, {1}, {K::kMlKem768}, {2}, {1}},               // ciphers disjoint
            {{K::kMlKem768}, {1}, {1}, {K::kMlKem768}, {1}, {2}},               // KDFs disjoint
        };
        for (auto& c : cases) {
            Pair p(id, id, c.cm, c.cc, c.ck, c.sm, c.sc, c.sk);
            Bytes sh;
            CHECK(p.s.ProcessClientHello(p.c.BuildClientHello(), &sh) == HsError::kNoCommonSuite);
            CHECK(sh.empty() && !p.s.Established() && !p.c.Established());
            CHECK_THROWS(p.s.TakeChannelKeys(), qvpn::ProtocolError);
        }
        // signature mismatch: client pinned an ML-DSA-44 key, server holds ML-DSA-65 -> the client only offers 44
        Pair q(IdFor(crypto::MlDsaLevel::k65), IdFor(crypto::MlDsaLevel::k44), {K::kMlKem768}, {1}, {1}, {K::kMlKem768}, {1}, {1});
        Bytes sh;
        CHECK(q.s.ProcessClientHello(q.c.BuildClientHello(), &sh) == HsError::kNoCommonSuite);
        // same size class but different key -> signature check fails (pinning still works at every level)
        for (auto lvl : levels) {
            auto other = crypto::MlDsa::GenerateKeyPair(lvl);
            Pair r(IdFor(lvl), other, {K::kMlKem768}, {1}, {1}, {K::kMlKem768}, {1}, {1});
            Bytes sh2, cf;
            CHECK(r.s.ProcessClientHello(r.c.BuildClientHello(), &sh2) == HsError::kNone);
            CHECK(r.c.ProcessServerHello(sh2, &cf) == HsError::kSignatureInvalid);
        }
    }

    // ===== 3. downgrade: active attacker edits offers / selections. Both sides offer BOTH options; the secure-by-preference
    //          outcome is the first one, the attacker wants the second.
    {
        const auto& id = IdFor(crypto::MlDsaLevel::k65);
        auto fresh = [&] { return Pair(id, id, {K::kHybridX25519MlKem1024, K::kMlKem768}, {1, 2}, {2, 1}, {K::kHybridX25519MlKem1024, K::kMlKem768}, {1, 2}, {2, 1}); };
        // 3a: edit the client's offer in flight (remove the preferred entry on each axis) -> server picks the weaker one,
        //     but it signs a transcript containing the EDITED hello; the client signed-over its ORIGINAL -> rejected
        for (int axis = 0; axis < 3; ++axis) {
            auto p = fresh();
            Bytes ch = p.c.BuildClientHello();
            auto parsed = *ParseClientHello(ch);
            if (axis == 0) parsed.kex_modes.erase(parsed.kex_modes.begin());   // drop hybrid-1024 (x25519 share left in place is harmless)
            if (axis == 1) parsed.ciphers.erase(parsed.ciphers.begin());
            if (axis == 2) parsed.kdfs.erase(parsed.kdfs.begin());
            Bytes sh, cf;
            auto e = p.s.ProcessClientHello(SerializeClientHello(parsed), &sh);
            if (e == HsError::kNone) CHECK(p.c.ProcessServerHello(sh, &cf) == HsError::kSignatureInvalid);
            CHECK(!p.c.Established() && cf.empty());
        }
        // 3b: edit the server's selection in flight (signature kept) -> signature no longer matches
        for (int axis = 0; axis < 2; ++axis) {
            auto p = fresh();
            Bytes sh, cf;
            CHECK(p.s.ProcessClientHello(p.c.BuildClientHello(), &sh) == HsError::kNone);
            auto parsed = *ParseServerHello(sh);
            if (axis == 0) parsed.cipher = (parsed.cipher == 1) ? 2 : 1;
            if (axis == 1) parsed.kdf = (parsed.kdf == 1) ? 2 : 1;
            CHECK(p.c.ProcessServerHello(SerializeServerHello(parsed), &cf) == HsError::kSignatureInvalid);
            CHECK(!p.c.Established());
        }
        // 3c: a (real-key) server that selects something outside the client's list -> rejected by the offer check
        {
            Pair p(id, id, {K::kMlKem768}, {1}, {1}, {K::kMlKem768}, {1, 2}, {1, 2});
            Bytes sh, cf;
            CHECK(p.s.ProcessClientHello(p.c.BuildClientHello(), &sh) == HsError::kNone);
            auto parsed = *ParseServerHello(sh);
            parsed.cipher = 2;   // client offered only AES-GCM
            CHECK(p.c.ProcessServerHello(SerializeServerHello(parsed), &cf) != HsError::kNone);
            parsed = *ParseServerHello(sh); parsed.kdf = 2;
            CHECK(p.c.ProcessServerHello(SerializeServerHello(parsed), &cf) != HsError::kNone);
            parsed = *ParseServerHello(sh); parsed.cipher = 0x00ff;     // unknown id
            CHECK(p.c.ProcessServerHello(SerializeServerHello(parsed), &cf) != HsError::kNone);
            CHECK(!p.c.Established());
        }
    }

    // ===== 4. malformed / hostile hello fields never crash the server
    {
        const auto& id = IdFor(crypto::MlDsaLevel::k65);
        Pair p(id, id, kAllModes, {1, 2}, {1, 2}, kAllModes, {1, 2}, {1, 2});
        Bytes ch = p.c.BuildClientHello();
        for (size_t cut = 0; cut < ch.size(); cut += 7) {
            ServerHandshake s({id, kAllModes, {1, 2}, {1, 2}});
            Bytes sh;
            auto e = s.ProcessClientHello(Bytes(ch.begin(), ch.begin() + cut), &sh);
            CHECK(e != HsError::kNone && sh.empty());
        }
        auto parsed = *ParseClientHello(ch);
        for (int axis = 0; axis < 4; ++axis) {   // unknown ids only
            auto q = parsed;
            if (axis == 0) q.kex_modes = {0x7777};
            if (axis == 1) q.ciphers = {0x7777};
            if (axis == 2) q.kdfs = {0x7777};
            if (axis == 3) q.sig_algs = {0x7777};
            ServerHandshake s({id, kAllModes, {1, 2}, {1, 2}});
            Bytes sh;
            CHECK(s.ProcessClientHello(SerializeClientHello(q), &sh) != HsError::kNone);
            CHECK(!s.Established());
        }
    }
    return 0;
}
