#include <random>
#include "protocol/handshake/messages.hpp"
#include "protocol/negotiation/suites.hpp"
#include "crypto/symmetric/key_utils.hpp"
#include "test_helpers/check.hpp"
using namespace qvpn::protocol;
using Bytes = std::vector<uint8_t>;
using qvpn::crypto::GenerateRandomBytes;
static ClientHello MakeCh(bool with_share = true) {
    ClientHello c;
    auto r = GenerateRandomBytes(32); std::copy(r.begin(), r.end(), c.random.begin());
    c.kex_modes = {3, 2}; c.sig_algs = {1}; c.ciphers = {1}; c.kdfs = {1};
    if (with_share) c.x25519_key_share = GenerateRandomBytes(32);
    return c;
}
static ServerHello MakeSh(uint16_t mode = 3) {
    ServerHello s; s.session_id = 0x1122334455667788ULL;
    auto r = GenerateRandomBytes(32); std::copy(r.begin(), r.end(), s.random.begin());
    s.kex_mode = mode; s.sig_alg = 1; s.cipher = 1; s.kdf = 1;
    if (mode == 3) s.x25519_public_key = GenerateRandomBytes(32);
    s.ml_kem_public_key = GenerateRandomBytes(1184); s.signature = GenerateRandomBytes(3309);
    return s;
}
// A parser must reject ALL truncations, any extension, and corrupted version/type bytes.
template <typename P> static void Strict(const Bytes& good, P parse, bool all_prefixes) {
    CHECK(parse(good));
    CHECK(!parse(Bytes{}));
    for (size_t n = 0; n < good.size(); n += (all_prefixes ? 1 : 37)) CHECK(!parse(Bytes(good.begin(), good.begin() + static_cast<long>(n))));
    Bytes longer = good; longer.push_back(0); CHECK(!parse(longer));
    Bytes v = good; v[0] ^= 1; CHECK(!parse(v));
    Bytes t = good; t[1] ^= 1; CHECK(!parse(t));
    CHECK(!parse(Bytes(100000, 0)));  // oversize input
}
int main() {
    // ---- ClientHello
    auto ch = MakeCh();
    auto chw = SerializeClientHello(ch);
    Strict(chw, [](const Bytes& b) { return ParseClientHello(b).has_value(); }, true);
    auto chp = *ParseClientHello(chw);
    CHECK(chp.random == ch.random && chp.kex_modes == ch.kex_modes && chp.x25519_key_share == ch.x25519_key_share);
    CHECK(ParseClientHello(SerializeClientHello(MakeCh(false))).has_value());  // empty key share is legal (pqc-only offer)
    { auto bad = chw; bad[2 + 7] = 1; CHECK(!ParseClientHello(bad)); }          // ClientHello must carry session id 0
    { auto c = MakeCh(); c.kex_modes.clear(); CHECK(!ParseClientHello(SerializeClientHello(c))); }                 // empty list
    { auto c = MakeCh(); c.kex_modes.assign(9, 2); CHECK(!ParseClientHello(SerializeClientHello(c))); }              // >8 entries
    { auto c = MakeCh(); c.kdfs.clear(); CHECK(!ParseClientHello(SerializeClientHello(c))); }
    { auto c = MakeCh(); c.x25519_key_share.resize(31); CHECK(!ParseClientHello(SerializeClientHello(c))); }       // bad share length
    { auto c = MakeCh(); c.x25519_key_share.resize(33); CHECK(!ParseClientHello(SerializeClientHello(c))); }
    // ---- ServerHello (hybrid and pqc layouts)
    for (uint16_t mode : {uint16_t(3), uint16_t(2)}) {
        auto sh = MakeSh(mode);
        auto w = SerializeServerHello(sh);
        Strict(w, [](const Bytes& b) { return ParseServerHello(b).has_value(); }, false);
        auto p = *ParseServerHello(w);
        CHECK(p.session_id == sh.session_id && p.kex_mode == mode && p.ml_kem_public_key == sh.ml_kem_public_key && p.signature == sh.signature);
        CHECK(SerializeServerHelloUnsigned(sh).size() + 3309 == w.size());
        CHECK(Bytes(w.begin(), w.begin() + static_cast<long>(w.size() - 3309)) == SerializeServerHelloUnsigned(sh));
    }
    { auto s = MakeSh(3); s.session_id = 0; CHECK(!ParseServerHello(SerializeServerHello(s))); }        // session id must be nonzero
    { auto s = MakeSh(3); s.x25519_public_key.clear(); CHECK(!ParseServerHello(SerializeServerHello(s))); }  // hybrid needs the share
    { auto s = MakeSh(2); s.x25519_public_key = GenerateRandomBytes(32); CHECK(!ParseServerHello(SerializeServerHello(s))); }  // pqc must not carry one
    { auto s = MakeSh(3); s.kex_mode = 1; CHECK(!ParseServerHello(SerializeServerHello(s))); }          // classical-only id is refused at parse time
    { auto s = MakeSh(3); s.kex_mode = 0x7777; CHECK(!ParseServerHello(SerializeServerHello(s))); }
    { auto s = MakeSh(3); s.ml_kem_public_key.resize(1183); CHECK(!ParseServerHello(SerializeServerHello(s))); }
    { auto s = MakeSh(3); s.signature.resize(3308); CHECK(!ParseServerHello(SerializeServerHello(s))); }
    // ---- ClientFinish / ServerConfirm
    ClientFinish cf{0xAABBCCDDEEFF0011ULL, GenerateRandomBytes(1088), GenerateRandomBytes(48)};
    auto cfw = SerializeClientFinish(cf);
    Strict(cfw, [](const Bytes& b) { return ParseClientFinish(b, 1088).has_value(); }, false);
    CHECK(ParseClientFinish(cfw, 1088)->finished == cf.finished);
    CHECK(SerializeClientFinishUnfinished(cf.session_id, cf.ml_kem_ciphertext).size() + 48 == cfw.size());
    { auto c = cf; c.session_id = 0; CHECK(!ParseClientFinish(SerializeClientFinish(c), 1088)); }
    { auto c = cf; c.finished.resize(47); CHECK(!ParseClientFinish(SerializeClientFinish(c), 1088)); }
    ServerConfirm sc{0x0102030405060708ULL, GenerateRandomBytes(48)};
    auto scw = SerializeServerConfirm(sc);
    Strict(scw, [](const Bytes& b) { return ParseServerConfirm(b).has_value(); }, true);
    CHECK(ParseServerConfirm(scw)->session_id == sc.session_id);
    // ---- message confusion: a message is never accepted as another type
    CHECK(!ParseServerHello(chw) && !ParseClientHello(scw) && !ParseServerConfirm(cfw) && !ParseClientFinish(scw, 1088));
    // ---- random garbage and random mutations never crash and (for mutations) rarely/never validate differently
    std::mt19937_64 rng(12345);
    for (int i = 0; i < 20000; ++i) {
        Bytes junk(rng() % 300);
        for (auto& b : junk) b = static_cast<uint8_t>(rng());
        (void)ParseClientHello(junk); (void)ParseServerHello(junk); (void)ParseClientFinish(junk, 1088); (void)ParseServerConfirm(junk);
    }
    for (int i = 0; i < 3000; ++i) {
        for (const Bytes* base : {&chw, &cfw, &scw}) {
            Bytes m = *base; m[rng() % m.size()] ^= static_cast<uint8_t>(1 + rng() % 255);
            (void)ParseClientHello(m); (void)ParseClientFinish(m, 1088); (void)ParseServerConfirm(m);
        }
    }
    TEST_PASS("handshake_messages");
}
