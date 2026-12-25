// qvpn-bench - Phase 15 benchmark suite (in-process part). See docs/benchmarking.md for method, hardware and results.
//
//   qvpn-bench [primitives|handshake|channel|all] [--iters N] [--hs-iters N] [--ch-ms MS] [--pin CPU] [--json FILE] [--label TEXT]
//
// Everything printed is MEASURED by this program on the machine it runs on. Nothing is estimated or hard-coded.
// Timing: std::chrono::steady_clock per operation (expensive ops) or per batch (cheap ones); CPU time with
// CLOCK_THREAD_CPUTIME_ID. No networking here: the end-to-end numbers come from scripts/bench_e2e.sh.
#include <sched.h>
#include <time.h>
#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <functional>
#include <string>
#include <vector>
#include "crypto/crypto_provider/algorithms.hpp"
#include "crypto/kdf/hkdf.hpp"
#include "crypto/kdf/key_schedule.hpp"
#include "crypto/kem/ml_kem.hpp"
#include "crypto/kem/x25519_kex.hpp"
#include "crypto/signatures/ml_dsa.hpp"
#include "crypto/symmetric/aead.hpp"
#include "crypto/symmetric/key_utils.hpp"
#include "protocol/handshake/handshake.hpp"
#include "protocol/handshake/messages.hpp"
#include "protocol/negotiation/suites.hpp"
#include "session/secure_channel.hpp"
using namespace qvpn;
using Bytes = std::vector<uint8_t>;
using Clock = std::chrono::steady_clock;

static double CpuNs() { timespec t; clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t); return double(t.tv_sec) * 1e9 + double(t.tv_nsec); }
struct Stats { size_t n = 0; double mean = 0, median = 0, p95 = 0, min = 0, stddev = 0; };
static Stats Summarize(std::vector<double> v) {
    Stats s; s.n = v.size(); if (v.empty()) return s;
    std::sort(v.begin(), v.end());
    double sum = 0; for (double x : v) sum += x;
    s.mean = sum / double(v.size()); s.median = v[v.size() / 2]; s.p95 = v[size_t(double(v.size() - 1) * 0.95)]; s.min = v.front();
    double q = 0; for (double x : v) q += (x - s.mean) * (x - s.mean);
    s.stddev = std::sqrt(q / double(v.size())); return s;
}
struct Row { std::string section, name, note; Stats st; double cpu_mean = -1; };
static std::vector<Row> g_rows;
static std::string g_json_extra;

template <class F> static Stats TimeOp(size_t iters, size_t warmup, F&& f) {
    for (size_t i = 0; i < warmup; ++i) f();
    std::vector<double> ns; ns.reserve(iters);
    for (size_t i = 0; i < iters; ++i) { auto t0 = Clock::now(); f(); ns.push_back(double(std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - t0).count())); }
    return Summarize(ns);
}
static void Add(const std::string& sec, const std::string& name, const Stats& s, const std::string& note = "", double cpu = -1) { g_rows.push_back({sec, name, note, s, cpu}); }
static void PrintHeader(const char* title) { std::printf("\n== %s ==\n%-44s %7s %11s %11s %11s %11s %10s  %s\n", title, "operation", "n", "median us", "mean us", "p95 us", "min us", "stddev us", "note"); }
static void PrintRow(const Row& r) {
    std::printf("%-44s %7zu %11.1f %11.1f %11.1f %11.1f %10.1f  %s\n", r.name.c_str(), r.st.n, r.st.median / 1e3, r.st.mean / 1e3, r.st.p95 / 1e3, r.st.min / 1e3, r.st.stddev / 1e3, r.note.c_str());
}
static void Flush(size_t from) { for (size_t i = from; i < g_rows.size(); ++i) PrintRow(g_rows[i]); std::fflush(stdout); }

// ---------------------------------------------------------------- primitives
static void BenchPrimitives(size_t iters) {
    size_t from = g_rows.size(); PrintHeader("primitives (single call, wall time)");
    const size_t w = std::max<size_t>(5, iters / 20);
    // classical: X25519
    { auto a = crypto::GenerateX25519KeyPair(), b = crypto::GenerateX25519KeyPair();
      Add("primitives", "X25519 keygen", TimeOp(iters, w, [&] { auto k = crypto::GenerateX25519KeyPair(); (void)k; }), "pub 32 B");
      Add("primitives", "X25519 shared secret (DH)", TimeOp(iters, w, [&] { auto s = crypto::ComputeX25519SharedSecret(a.private_key, b.public_key); (void)s; }));
      Add("primitives", "classical KEX, one side (keygen + DH)", TimeOp(iters, w, [&] { auto k = crypto::GenerateX25519KeyPair(); auto s = crypto::ComputeX25519SharedSecret(k.private_key, b.public_key); (void)s; }), "= what each peer does"); }
    for (auto lvl : {crypto::MlKemLevel::k512, crypto::MlKemLevel::k768, crypto::MlKemLevel::k1024}) {
        auto info = crypto::GetKemInfo(lvl); std::string n = info.name;
        auto kp = crypto::MlKem::GenerateKeyPair(lvl); auto enc = crypto::MlKem::Encapsulate(lvl, kp.public_key);
        Add("primitives", n + " keygen", TimeOp(iters, w, [&] { auto k = crypto::MlKem::GenerateKeyPair(lvl); (void)k; }), "pk " + std::to_string(info.public_key) + " B");
        Add("primitives", n + " encapsulate", TimeOp(iters, w, [&] { auto e = crypto::MlKem::Encapsulate(lvl, kp.public_key); (void)e; }), "ct " + std::to_string(info.ciphertext) + " B");
        Add("primitives", n + " decapsulate", TimeOp(iters, w, [&] { auto s = crypto::MlKem::Decapsulate(lvl, kp.secret_key, enc.ciphertext); (void)s; }));
    }
    for (auto lvl : {crypto::MlDsaLevel::k44, crypto::MlDsaLevel::k65, crypto::MlDsaLevel::k87}) {
        auto info = crypto::GetSigInfo(lvl); std::string n = info.name;
        auto kp = crypto::MlDsa::GenerateKeyPair(lvl); Bytes msg(48, 0x5a), ctx = {1, 2, 3};
        auto sig = crypto::MlDsa::Sign(lvl, kp.secret_key, msg, ctx);
        Add("primitives", n + " keygen", TimeOp(iters, w, [&] { auto k = crypto::MlDsa::GenerateKeyPair(lvl); (void)k; }), "pk " + std::to_string(info.public_key) + " B");
        Add("primitives", n + " sign", TimeOp(iters, w, [&] { auto s = crypto::MlDsa::Sign(lvl, kp.secret_key, msg, ctx); (void)s; }), "sig " + std::to_string(info.signature) + " B");
        Add("primitives", n + " verify", TimeOp(iters, w, [&] { bool ok = crypto::MlDsa::Verify(lvl, kp.public_key, msg, ctx, sig); if (!ok) std::abort(); }));
    }
    { Bytes ikm(64, 7), salt(48, 1), info(80, 2);
      for (uint16_t k : {crypto::kKdfHkdfSha384Id, crypto::kKdfHkdfSha512Id})
          Add("primitives", std::string(crypto::FindKdf(k)->name) + " (48 B out)", TimeOp(iters * 4, w, [&] { auto o = crypto::Hkdf(k, ikm, salt, info, 48); (void)o; }));
      Bytes ss(32, 3), xs(32, 4), th(48, 5);
      Add("primitives", "full key schedule (DeriveKeyBlock, hybrid)", TimeOp(iters * 2, w, [&] { auto kb = crypto::DeriveKeyBlock(3, ss, xs, th); (void)kb; }), "8 HKDF expansions"); }
    Flush(from);
}

// ---------------------------------------------------------------- handshake (real state machines, in process, no network)
struct HsCfg { const char* name; protocol::KexMode mode; crypto::MlDsaLevel sig; uint16_t cipher, kdf; };
static void BenchHandshake(size_t iters) {
    size_t from = g_rows.size(); PrintHeader("handshake: real ClientHandshake/ServerHandshake, in process, no network, cookie round trip NOT included");
    using protocol::KexMode;
    const HsCfg cfgs[] = {
        {"pqc ML-KEM-768 / ML-DSA-65", KexMode::kMlKem768, crypto::MlDsaLevel::k65, 1, 1},
        {"hybrid X25519+ML-KEM-768 / ML-DSA-65 (default)", KexMode::kHybridX25519MlKem768, crypto::MlDsaLevel::k65, 1, 1},
        {"pqc ML-KEM-512 / ML-DSA-65", KexMode::kMlKem512, crypto::MlDsaLevel::k65, 1, 1},
        {"pqc ML-KEM-1024 / ML-DSA-65", KexMode::kMlKem1024, crypto::MlDsaLevel::k65, 1, 1},
        {"hybrid X25519+ML-KEM-1024 / ML-DSA-65", KexMode::kHybridX25519MlKem1024, crypto::MlDsaLevel::k65, 1, 1},
        {"hybrid-768 / ML-DSA-44", KexMode::kHybridX25519MlKem768, crypto::MlDsaLevel::k44, 1, 1},
        {"hybrid-768 / ML-DSA-87", KexMode::kHybridX25519MlKem768, crypto::MlDsaLevel::k87, 1, 1},
        {"hybrid-768 / ML-DSA-65 + ChaCha20 + HKDF-SHA-512", KexMode::kHybridX25519MlKem768, crypto::MlDsaLevel::k65, 2, 2},
    };
    const size_t w = std::max<size_t>(3, iters / 20);
    for (const auto& c : cfgs) {
        auto id = crypto::MlDsa::GenerateKeyPair(c.sig);
        std::vector<double> total, ccpu, scpu, cwall, swall; size_t sizes[4] = {0, 0, 0, 0};
        for (size_t i = 0; i < iters + w; ++i) {
            protocol::ClientHandshake ch({id.public_key, {c.mode}, {c.cipher}, {c.kdf}});
            protocol::ServerHandshake sv({id, {c.mode}, {c.cipher}, {c.kdf}});
            Bytes m1, m2, m3, m4; double cc = 0, sc = 0, cw = 0, sw = 0;
            auto step = [&](bool client, auto&& f) { double c0 = CpuNs(); auto t0 = Clock::now(); f(); double dw = double(std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - t0).count()); double dc = CpuNs() - c0; (client ? cc : sc) += dc; (client ? cw : sw) += dw; };
            auto t0 = Clock::now();
            step(true, [&] { m1 = ch.BuildClientHello(); });
            protocol::HsError e;
            step(false, [&] { e = sv.ProcessClientHello(m1, &m2); }); if (e != protocol::HsError::kNone) std::abort();
            step(true, [&] { e = ch.ProcessServerHello(m2, &m3); }); if (e != protocol::HsError::kNone) std::abort();
            step(false, [&] { e = sv.ProcessClientFinish(m3, &m4); }); if (e != protocol::HsError::kNone) std::abort();
            step(true, [&] { e = ch.ProcessServerConfirm(m4); }); if (e != protocol::HsError::kNone) std::abort();
            double tot = double(std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - t0).count());
            if (!ch.Established() || !sv.Established()) std::abort();
            if (i < w) continue;
            total.push_back(tot); ccpu.push_back(cc); scpu.push_back(sc); cwall.push_back(cw); swall.push_back(sw);
            sizes[0] = m1.size(); sizes[1] = m2.size(); sizes[2] = m3.size(); sizes[3] = m4.size();
        }
        std::string note = "msgs " + std::to_string(sizes[0]) + "+" + std::to_string(sizes[1]) + "+" + std::to_string(sizes[2]) + "+" + std::to_string(sizes[3]) + " = " + std::to_string(sizes[0] + sizes[1] + sizes[2] + sizes[3]) + " B";
        std::string n = c.name;
        Add("handshake", n + " | total", Summarize(total), note);
        Add("handshake", n + " | client CPU", Summarize(ccpu));
        Add("handshake", n + " | server CPU", Summarize(scpu));
    }
    Flush(from);
}

// ---------------------------------------------------------------- data channel (SecureChannel, in process)
static session::ChannelKeys MakeKeys(uint16_t cipher, bool flip, const Bytes& k1, const Bytes& k2, const Bytes& i1, const Bytes& i2) {
    session::ChannelKeys k; k.session_id = 0x1122334455667788ULL; k.rekey_secret = Bytes(48, 9); k.cipher = cipher; k.kdf = 1;
    k.send_key = flip ? k2 : k1; k.recv_key = flip ? k1 : k2;
    const Bytes& s = flip ? i2 : i1; const Bytes& r = flip ? i1 : i2;
    std::copy(s.begin(), s.end(), k.send_iv.begin()); std::copy(r.begin(), r.end(), k.recv_iv.begin());
    return k;
}
static void BenchChannel(int ms) {
    size_t from = g_rows.size();
    std::printf("\n== data channel: SecureChannel Protect + Open, one thread, in process (packets/s counts one seal+open pair) ==\n");
    std::printf("%-34s %9s %12s %12s %12s %10s\n", "cipher / payload", "ns/pair", "pairs/s", "payload MB/s", "wire B/pkt", "overhead B");
    Bytes k1 = crypto::GenerateRandomBytes(32), k2 = crypto::GenerateRandomBytes(32), i1 = crypto::GenerateRandomBytes(4), i2 = crypto::GenerateRandomBytes(4);
    for (uint16_t cipher : {crypto::kCipherAes256GcmId, crypto::kCipherChaCha20Poly1305Id})
        for (size_t plen : {size_t(64), size_t(512), size_t(1400)}) {
            session::SecureChannel tx(MakeKeys(cipher, false, k1, k2, i1, i2)), rx(MakeKeys(cipher, true, k1, k2, i1, i2));
            Bytes payload(plen, 0xab); size_t wire = 0; uint64_t n = 0;
            for (int i = 0; i < 2000; ++i) { auto p = tx.Protect(protocol::PacketType::kData, payload); (void)rx.Open(p); }   // warm-up
            auto t0 = Clock::now(); double elapsed = 0;
            while (elapsed < double(ms) / 1000.0) {
                for (int i = 0; i < 1000; ++i) { auto p = tx.Protect(protocol::PacketType::kData, payload); wire = p.size(); auto r = rx.Open(p); if (r.status != session::OpenStatus::kOk) std::abort(); }
                n += 1000; elapsed = std::chrono::duration<double>(Clock::now() - t0).count();
            }
            double nspair = elapsed * 1e9 / double(n), pps = double(n) / elapsed;
            std::string name = std::string(crypto::FindCipher(cipher)->name) + " / " + std::to_string(plen) + " B";
            std::printf("%-34s %9.0f %12.0f %12.1f %12zu %10zu\n", name.c_str(), nspair, pps, pps * double(plen) / 1e6, wire, wire - plen);
            Stats s; s.n = n; s.mean = s.median = nspair;
            g_rows.push_back({"channel", name, "pairs/s=" + std::to_string(uint64_t(pps)) + " payloadMBps=" + std::to_string(pps * double(plen) / 1e6) + " wire=" + std::to_string(wire) + " overhead=" + std::to_string(wire - plen), s, -1});
        }
    (void)from;
}

static void WriteJson(const std::string& path, const std::string& label) {
    std::ofstream o(path);
    o << "{\n  \"label\": \"" << label << "\",\n  \"rows\": [\n";
    for (size_t i = 0; i < g_rows.size(); ++i) {
        const auto& r = g_rows[i];
        o << "    {\"section\":\"" << r.section << "\",\"name\":\"" << r.name << "\",\"note\":\"" << r.note << "\",\"n\":" << r.st.n << ",\"median_ns\":" << r.st.median
          << ",\"mean_ns\":" << r.st.mean << ",\"p95_ns\":" << r.st.p95 << ",\"min_ns\":" << r.st.min << ",\"stddev_ns\":" << r.st.stddev << "}" << (i + 1 < g_rows.size() ? "," : "") << "\n";
    }
    o << "  ]\n}\n";
}
int main(int argc, char** argv) {
    std::string what = "all", json, label; size_t iters = 1000, hs_iters = 200; int ch_ms = 1500, pin = -1;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto val = [&]() -> std::string { if (i + 1 >= argc) { std::fprintf(stderr, "missing value for %s\n", a.c_str()); std::exit(2); } return argv[++i]; };
        if (a == "--iters") iters = std::stoull(val()); else if (a == "--hs-iters") hs_iters = std::stoull(val()); else if (a == "--ch-ms") ch_ms = std::stoi(val());
        else if (a == "--pin") pin = std::stoi(val()); else if (a == "--json") json = val(); else if (a == "--label") label = val();
        else if (a == "primitives" || a == "handshake" || a == "channel" || a == "all") what = a;
        else { std::fprintf(stderr, "unknown argument %s\n", a.c_str()); return 2; }
    }
    if (pin >= 0) { cpu_set_t s; CPU_ZERO(&s); CPU_SET(pin, &s); if (sched_setaffinity(0, sizeof s, &s) != 0) std::perror("sched_setaffinity (continuing unpinned)"); }
    std::printf("qvpn-bench: iters=%zu hs-iters=%zu channel-window=%d ms pinned-cpu=%d %s\n", iters, hs_iters, ch_ms, pin, label.c_str());
    if (what == "all" || what == "primitives") BenchPrimitives(iters);
    if (what == "all" || what == "handshake") BenchHandshake(hs_iters);
    if (what == "all" || what == "channel") BenchChannel(ch_ms);
    if (!json.empty()) WriteJson(json, label);
    return 0;
}
