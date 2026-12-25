#include "fuzz/fuzz_targets.hpp"
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <memory>
#include <unistd.h>
#include <sys/stat.h>
#include "common/error.hpp"
#include "config/config.hpp"
#include "crypto/crypto_provider/algorithms.hpp"
#include "crypto/signatures/ml_dsa.hpp"
#include "crypto/symmetric/key_utils.hpp"
#include "network/ip_packet.hpp"
#include "protocol/handshake/handshake.hpp"
#include "protocol/handshake/messages.hpp"
#include "protocol/handshake/server_frontend.hpp"
#include "protocol/negotiation/suites.hpp"
#include "protocol/packet/packet.hpp"
#include "protocol/serialization/byte_io.hpp"
#include "session/secure_channel.hpp"
#include "session/session.hpp"
namespace qvpn::fuzz {
using namespace qvpn::protocol;
namespace {
[[noreturn]] void Fail(const char* what) { FuzzFail(what); }
#define INVARIANT(c) do { if (!(c)) Fail(#c); } while (0)

const crypto::MlDsaKeyPair& Id(crypto::MlDsaLevel l = crypto::MlDsaLevel::k65) {
    static std::map<int, crypto::MlDsaKeyPair> m;
    if (!m.count(int(l))) m[int(l)] = crypto::MlDsa::GenerateKeyPair(l);
    return m[int(l)];
}
// A tiny deterministic edit script read from fuzz bytes: lets a target mutate a GENUINE message (structure-aware).
// script = repeated [pos_hi pos_lo op val]; op%4: 0 xor, 1 set, 2 truncate-at, 3 append-byte. Returns true if anything changed.
bool ApplyScript(Bytes& m, const Bytes& s, size_t from) {
    const Bytes orig = m;
    for (size_t i = from; i + 4 <= s.size(); i += 4) {
        size_t pos = (size_t(s[i]) << 8 | s[i + 1]);
        uint8_t op = s[i + 2] % 4, val = s[i + 3];
        if (m.empty()) { if (op == 3) m.push_back(val); continue; }
        pos %= m.size();
        if (op == 0) m[pos] ^= (val ? val : 1);
        else if (op == 1) m[pos] = val;
        else if (op == 2) m.resize(pos);
        else m.push_back(val);
    }
    return m != orig;
}
template <class F> void Expect(F&& f) {   // the documented "bad input" exceptions are fine, anything else is a finding
    try { f(); }
    catch (const ParseError&) {}
    catch (const VpnException&) {}
}

// ---------------------------------------------------------------- 1. handshake message parsers
// Invariants: parsing never throws/crashes; a message that parses re-serializes to EXACTLY the input bytes (the wire
// format is canonical: no two encodings of one message), and the re-serialized form parses back to the same bytes.
Bytes GenuineFlowMsg(int idx) {
    static std::vector<Bytes> msgs = [] {
        ClientHandshake c({Id().public_key, {KexMode::kHybridX25519MlKem768, KexMode::kMlKem768}, {1, 2}, {1, 2}});
        ServerHandshake s({Id(), {KexMode::kHybridX25519MlKem768}, {1, 2}, {1, 2}});
        Bytes ch = c.BuildClientHello(), sh, cf, sc;
        s.ProcessClientHello(ch, &sh); c.ProcessServerHello(sh, &cf); s.ProcessClientFinish(cf, &sc);
        return std::vector<Bytes>{ch, sh, cf, sc};
    }();
    return msgs[size_t(idx)];
}
void RunMessages(const Bytes& in) {
    if (auto m = ParseClientHello(in)) INVARIANT(SerializeClientHello(*m) == in);
    if (auto m = ParseRetry(in)) INVARIANT(SerializeRetry(*m) == in);
    if (auto m = ParseServerHello(in)) INVARIANT(SerializeServerHello(*m) == in);
    for (size_t ct : {size_t(768), size_t(1088), size_t(1568)})
        if (auto m = ParseClientFinish(in, ct)) INVARIANT(SerializeClientFinish(*m) == in);
    if (auto m = ParseServerConfirm(in)) INVARIANT(SerializeServerConfirm(*m) == in);
}
// ---------------------------------------------------------------- 2. raw packet header + channel
void RunHeader(const Bytes& in) {
    Expect([&] { ByteReader r(in); auto h = ReadRawHeader(r); (void)h; });
    for (auto t : {PacketType::kClientHello, PacketType::kServerHello, PacketType::kData, PacketType::kRetry})
        Expect([&] { ByteReader r(in); (void)ReadExpectedHeader(r, t); });
    (void)session::SecureChannel::PeekEpoch(in);
}
struct KeyPairSet { session::ChannelKeys a, b; };
KeyPairSet MakeKeys(uint16_t cipher, uint16_t kdf) {
    KeyPairSet k;
    Bytes k1 = crypto::GenerateRandomBytes(32), k2 = crypto::GenerateRandomBytes(32), i1 = crypto::GenerateRandomBytes(4),
          i2 = crypto::GenerateRandomBytes(4), secret = crypto::GenerateRandomBytes(48);
    k.a.session_id = k.b.session_id = 0x0102030405060708ULL;
    k.a.rekey_secret = k.b.rekey_secret = secret;
    k.a.cipher = k.b.cipher = cipher; k.a.kdf = k.b.kdf = kdf;
    k.a.send_key = k1; k.a.recv_key = k2; k.b.send_key = k2; k.b.recv_key = k1;
    std::copy(i1.begin(), i1.end(), k.a.send_iv.begin()); std::copy(i2.begin(), i2.end(), k.a.recv_iv.begin());
    std::copy(i2.begin(), i2.end(), k.b.send_iv.begin()); std::copy(i1.begin(), i1.end(), k.b.recv_iv.begin());
    return k;
}
// Invariants: bytes the peer never produced are NEVER accepted; a mutated genuine packet is never accepted; and after
// any amount of rejected garbage the genuine packet still opens (forged packets cannot poison the replay window).
void RunChannel(const Bytes& in) {
    const uint16_t cipher = (in.empty() || in[0] % 2 == 0) ? 1 : 2;
    auto k = MakeKeys(cipher, 1);
    session::SecureChannel rx(std::move(k.b)), tx(std::move(k.a));
    Bytes payload(in.begin() + (in.empty() ? 0 : 1), in.begin() + std::min<size_t>(in.size(), 1 + 64));
    Bytes genuine = tx.Protect(PacketType::kData, payload);
    Bytes raw(in.begin() + (in.empty() ? 0 : 1), in.end());
    INVARIANT(rx.Open(raw).status != session::OpenStatus::kOk);                       // arbitrary bytes
    Bytes mut = genuine;
    bool changed = ApplyScript(mut, in, 1 + 64 < in.size() ? 1 + 64 : in.size());
    auto r = rx.Open(mut);
    if (changed) INVARIANT(r.status != session::OpenStatus::kOk);
    if (!changed) { INVARIANT(r.status == session::OpenStatus::kOk && r.payload == payload); return; }
    auto g = rx.Open(genuine);                                                        // window not poisoned
    INVARIANT(g.status == session::OpenStatus::kOk && g.payload == payload);
    INVARIANT(rx.Open(genuine).status == session::OpenStatus::kReplay);               // and a replay is still caught
}
// ---------------------------------------------------------------- 3. session: AUTHENTICATED peer sending hostile payloads
// A peer that holds valid keys (buggy/compromised) can send any payload in any packet type; the session must stay
// memory-safe and never throw. REKEY payloads are parsed only after authentication, so they are fuzzed this way.
void RunSession(const Bytes& in) {
    auto k = MakeKeys(1, 1);
    uint64_t now = 1000;
    session::SessionConfig cfg; cfg.is_client = (in.empty() ? false : in[0] & 1); cfg.kex_mode = 3;
    session::Session s(std::move(k.b), cfg, [&] { return now; });
    session::SecureChannel peer(std::move(k.a));
    const PacketType types[] = {PacketType::kRekey, PacketType::kData, PacketType::kKeepalive, PacketType::kClose};
    size_t pos = in.empty() ? 0 : 1;
    int n = 0;
    while (pos < in.size() && n++ < 8) {
        size_t len = std::min<size_t>(in.size() - pos - 1, in[pos + 0] % 200 + 1);
        PacketType t = (n <= 4) ? PacketType::kRekey : types[in[pos] % 4];   // REKEY first: that is the parser being attacked
        Bytes payload(in.begin() + pos + 1, in.begin() + pos + 1 + len);
        pos += 1 + len;
        auto pkt = peer.Protect(t, payload);
        auto r = s.Open(pkt);
        (void)r;
        now += 50;
        (void)s.Poll();
        if (s.status() != session::SessionStatus::kActive) break;
    }
    // raw garbage straight into the session as well
    Bytes raw(in.begin(), in.end());
    (void)s.Open(raw);
}
// ---------------------------------------------------------------- 4. handshake flow with in-flight tampering
// Invariant (the core integrity property): if client AND server both consider the handshake established, every one of
// the four messages the receiver processed was byte-identical to what the sender produced.
void RunFlow(const Bytes& in) {
    static const KexMode modes[] = {KexMode::kHybridX25519MlKem768, KexMode::kMlKem768, KexMode::kMlKem1024, KexMode::kHybridX25519MlKem512};
    const KexMode mode = modes[(in.empty() ? 0 : in[0]) % 4];
    const uint16_t cipher = (in.size() > 1 && in[1] & 1) ? 2 : 1, kdf = (in.size() > 1 && in[1] & 2) ? 2 : 1;
    ClientHandshake c({Id().public_key, {mode}, {cipher}, {kdf}});
    ServerHandshake s({Id(), {mode}, {cipher}, {kdf}});
    const int target = (in.size() > 2 ? in[2] : 0) % 4;     // which of the 4 messages the attacker edits
    Bytes sent[4], got[4];
    auto tamper = [&](int idx, const Bytes& m) { Bytes x = m; if (idx == target) ApplyScript(x, in, 3); sent[idx] = m; got[idx] = x; return x; };
    Bytes sh, cf, sc;
    Bytes ch = tamper(0, c.BuildClientHello());
    if (s.ProcessClientHello(ch, &sh) != HsError::kNone) return;
    sh = tamper(1, sh);
    if (c.ProcessServerHello(sh, &cf) != HsError::kNone) { INVARIANT(!c.Established()); return; }
    cf = tamper(2, cf);
    if (s.ProcessClientFinish(cf, &sc) != HsError::kNone) { INVARIANT(!s.Established()); return; }
    sc = tamper(3, sc);
    (void)c.ProcessServerConfirm(sc);
    if (c.Established() && s.Established())
        for (int i = 0; i < 4; ++i) INVARIANT(sent[i] == got[i]);
    if (c.Established()) INVARIANT(sent[1] == got[1] && sent[0] == got[0]);       // client only trusts an unmodified ServerHello
    if (s.Established()) INVARIANT(sent[2] == got[2]);                           // server only trusts an unmodified ClientFinish
}
// ---------------------------------------------------------------- 5. server front door (cookie, rate limits, half-open table)
// Input = sequence of datagrams [src(1) len(2) bytes]. Invariants: the half-open table never exceeds its cap; nothing is
// ever answered with more than a 74-byte Retry unless the hello carried a valid cookie / cookies are off (no amplification);
// a dropped datagram gets no reply.
void RunFrontend(const Bytes& in) {
    const bool cookies = in.empty() ? true : (in[0] & 1) == 0;
    uint64_t now = 1000;
    FrontendConfig fc; fc.identity = Id(); fc.allowed_modes = {KexMode::kHybridX25519MlKem768, KexMode::kMlKem768};
    fc.ciphers = {1, 2}; fc.kdfs = {1, 2}; fc.require_cookie = cookies; fc.max_half_open = 4;
    ServerFrontend f(fc, [&] { return now; });
    size_t pos = in.empty() ? 0 : 1;
    while (pos + 3 <= in.size()) {
        std::string src = "10.0.0." + std::to_string(in[pos] % 8) + ":4000";
        size_t len = std::min<size_t>(in.size() - pos - 3, size_t(in[pos + 1]) << 4 | (in[pos + 2] >> 4));
        Bytes d(in.begin() + pos + 3, in.begin() + pos + 3 + len);
        pos += 3 + len;
        auto r = f.OnDatagram(src, d);
        size_t total = 0; for (auto& x : r.replies) total += x.size();
        if (r.event == FrontendEvent::kDropped) INVARIANT(r.replies.empty());
        if (r.event == FrontendEvent::kRetrySent) INVARIANT(r.replies.size() == 1 && total <= 74 && d.size() >= 256);
        if (cookies && r.event != FrontendEvent::kHelloAccepted && r.event != FrontendEvent::kEstablished) INVARIANT(total <= 74);
        if (cookies && r.event == FrontendEvent::kHelloAccepted) { auto ch = ParseClientHello(d); INVARIANT(ch && ch->cookie.size() == kCookieSize); }   // no work without a cookie
        INVARIANT(f.half_open() <= fc.max_half_open);
        now += 7;
        f.Poll();
    }
}
// ---------------------------------------------------------------- 6. inner IP packets leaving the tunnel
// Invariant: the server filter accepts ONLY a well-formed IPv4 packet whose source is inside 10.8.0.0/24 and is not .0, .1 or .255;
// the client filter accepts only a packet destined to 10.8.0.2.
void RunIp(const Bytes& in) {
    auto h = network::ParseIpv4(in);
    if (h) INVARIANT(h->total_length == in.size() && h->ihl_bytes >= 20 && h->ihl_bytes <= in.size());
    static auto srv = network::MakeServerIngressFilter("10.8.0.1", 24);
    static auto cli = network::MakeClientIngressFilter("10.8.0.2");
    if (srv(in) == network::PacketVerdict::kAccept) {
        INVARIANT(h.has_value());
        INVARIANT((h->src >> 8) == (0x0A080000u >> 8) && (h->src & 0xff) != 0 && (h->src & 0xff) != 1 && (h->src & 0xff) != 255);
    }
    if (cli(in) == network::PacketVerdict::kAccept) { INVARIANT(h.has_value() && h->dst == 0x0A080002u); }
    (void)network::ParseIpv4Address(std::string(in.begin(), in.end()));
}
// ---------------------------------------------------------------- 7. text inputs: config file, algorithm lists, hex
void RunText(const Bytes& in) {
    std::string text(in.begin(), in.end());
    // algorithm lists: either a clean ConfigError or a result that respects the documented limits
    try { auto v = ParseKexModeList(text); INVARIANT(!v.empty() && v.size() <= kMaxListEntries); } catch (const ConfigError&) {}
    try { auto v = crypto::ParseCipherList(text); INVARIANT(!v.empty() && v.size() <= 8); } catch (const ConfigError&) {}
    try { auto v = crypto::ParseKdfList(text); INVARIANT(!v.empty() && v.size() <= 8); } catch (const ConfigError&) {}
    try { (void)crypto::FindSigByName(text); } catch (const ConfigError&) {}
    // hex: round trip must reproduce the input (lower-cased) whenever it is accepted
    try {
        auto b = crypto::HexToBytes(text);
        std::string lower = text; for (auto& ch : lower) ch = char(std::tolower((unsigned char)ch));
        INVARIANT(crypto::BytesToHex(b) == lower);
    } catch (const VpnException&) {}
    // config file: parse from a real file (private temp dir), then read typed values with defaults
    static std::string dir = [] { char t[] = "/tmp/qvpn_fuzzcfg_XXXXXX"; if (!mkdtemp(t)) std::abort(); return std::string(t); }();
    std::string path = dir + "/c.conf";
    { std::ofstream o(path, std::ios::binary | std::ios::trunc); o.write(reinterpret_cast<const char*>(in.data()), std::streamsize(in.size())); }
    chmod(path.c_str(), 0600);
    try {
        auto c = config::Config::LoadFromFile(path);
        for (const char* k : {"listen_port", "mtu", "modes", "ciphers", "server_public_key_hex", "reconnect"}) {
            try { (void)c.GetIntOr(k, 0); } catch (const ConfigError&) {}
            try { (void)c.GetBoolOr(k, false); } catch (const ConfigError&) {}
            (void)c.GetStringOr(k, "");
        }
    } catch (const ConfigError&) {}
}
}  // namespace

[[noreturn]] void FuzzFail(const std::string& what) {
    std::fprintf(stderr, "FUZZ INVARIANT VIOLATED: %s\n", what.c_str());
    std::abort();
}
static Bytes B(std::initializer_list<uint8_t> l) { return Bytes(l); }
static Bytes Cat(Bytes a, const Bytes& b) { a.insert(a.end(), b.begin(), b.end()); return a; }
static Bytes Rand(size_t n) { return crypto::GenerateRandomBytes(n); }
const std::vector<Target>& AllTargets() {
    static const std::vector<Target> t = {
        {"messages", "all 5 handshake message parsers: canonical re-serialization (parse -> serialize == input)", RunMessages,
         [] { std::vector<Bytes> s; for (int i = 0; i < 4; ++i) s.push_back(GenuineFlowMsg(i)); return s; }, 1},
        {"header", "packet header reader + epoch peek on arbitrary bytes", RunHeader,
         [] { return std::vector<Bytes>{GenuineFlowMsg(0), B({4, 5, 1, 2, 3, 4, 5, 6, 7, 8, 0, 1})}; }, 1},
        {"channel", "SecureChannel::Open: forged/mutated packets never accepted, replay window cannot be poisoned", RunChannel,
         [] { return std::vector<Bytes>{Cat(B({0}), Rand(80)), Cat(B({1}), Rand(80)), Cat(B({0}), Rand(70))}; }, 1},
        {"session", "Session fed hostile payloads (esp. REKEY) by an authenticated peer; no throw/crash", RunSession,
         [] { return std::vector<Bytes>{Cat(B({0}), Rand(300)), Cat(B({1}), Rand(1500))}; }, 3},
        {"handshake_flow", "full handshake with one message tampered in flight: both sides established => all 4 messages untouched", RunFlow,
         [] { return std::vector<Bytes>{B({0, 0, 0, 0, 0, 5, 1, 1}), B({1, 3, 1, 0, 9, 0, 1, 0}), B({2, 1, 2, 0, 0, 0, 0, 0}), B({3, 2, 3, 0, 1, 1, 1, 1})}; }, 40},
        {"frontend", "ServerFrontend::OnDatagram: no amplification, half-open cap, no reply to dropped datagrams", RunFrontend,
         [] {
             Bytes s = {0}; Bytes ch = GenuineFlowMsg(0);
             s.push_back(1); s.push_back(uint8_t(ch.size() >> 4)); s.push_back(uint8_t((ch.size() & 15) << 4)); s.insert(s.end(), ch.begin(), ch.end());
             Bytes s2 = s; s2[0] = 1;
             return std::vector<Bytes>{s, s2};
         }, 8},
        {"ip", "inner-packet validation: only well-formed IPv4 inside the VPN plan is accepted", RunIp,
         [] { return std::vector<Bytes>{B({0x45,0,0,20, 0,0,0,0, 64,1,0,0, 10,8,0,5, 10,8,0,1}), B({0x45,0,0,20, 0,0,0,0, 64,1,0,0, 10,8,0,1, 10,8,0,2})}; }, 1},
        {"text", "config file, algorithm lists, hex: clean errors only; hex round-trips", RunText,
         [] { std::vector<Bytes> s; for (const char* x : {"hybrid,pqc-1024", "aes-256-gcm,chacha20-poly1305", "listen_port = 51820\nmodes = hybrid\n# c\n", "deadBEEF00", "ml-dsa-87"}) s.push_back(Bytes(x, x + std::strlen(x))); return s; }, 2},
    };
    return t;
}
}  // namespace qvpn::fuzz
