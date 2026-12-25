// protocol/handshake/server_frontend.hpp - the server's UNAUTHENTICATED front door (Phase 12). No I/O, injected clock.
//
//   datagram from `source` ──► parse ──► cookie valid? ── no ──► Retry (74 B, stateless, nothing allocated)
//                                           │ yes
//                                           ▼
//                       per-source + global token bucket ──► half-open table (capped, timed out) ──► ServerHandshake
//
// Why: a ClientHello makes the server do ML-KEM keygen and an ML-DSA signature and answer with ~4.6 KB. Without a
// check, spoofed sources turn that into CPU exhaustion and reflection. The cookie is an HMAC-SHA-384 (truncated to
// 32 B) of "source ip:port || client random" under a secret that rotates; a source that can echo it can receive packets
// at that address. The Retry (74 B) is smaller than the padded ClientHello (>= 256 B): no amplification.
// Rate limits and the half-open cap only apply to sources that PASSED the cookie, so spoofers cannot burn other
// sources' budgets. Nothing here is client authentication.
#pragma once
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>
#include "crypto/signatures/ml_dsa.hpp"
#include "protocol/handshake/handshake.hpp"
namespace qvpn::protocol {
struct FrontendConfig {
    crypto::MlDsaKeyPair identity;
    std::vector<KexMode> allowed_modes;
    std::vector<uint16_t> ciphers = {crypto::kCipherAes256GcmId};
    std::vector<uint16_t> kdfs = {crypto::kKdfHkdfSha384Id};
    bool require_cookie = true;
    uint64_t cookie_rotation_ms = 10000;     // a cookie is honoured for between 1 and 2 rotation periods
    size_t max_half_open = 8;                // handshakes in progress at once
    uint64_t handshake_timeout_ms = 10000;   // a half-open handshake is discarded after this long
    double per_source_rate = 1.0, per_source_burst = 3.0;   // verified hellos per second, per source
    double global_rate = 20.0, global_burst = 40.0;         // verified hellos per second, overall
    size_t max_tracked_sources = 4096;
};
enum class FrontendEvent { kDropped, kRetrySent, kHelloAccepted, kRateLimited, kBusy, kRejected, kEstablished };
struct EstablishedSession { std::string source; session::ChannelKeys keys; uint64_t session_id = 0; uint16_t kex_mode = 0, cipher = 0, kdf = 0; };
struct FrontendResult {
    FrontendEvent event = FrontendEvent::kDropped;
    std::vector<std::vector<uint8_t>> replies;   // datagrams to send back to `source`
    std::string detail;                          // short reason, safe to log
    std::optional<EstablishedSession> established;
};
struct FrontendStats {
    uint64_t datagrams = 0, malformed = 0, retries_sent = 0, bad_cookie_hellos = 0, hellos_accepted = 0, rate_limited = 0,
             busy = 0, rejected = 0, timed_out = 0, established = 0;
};
class ServerFrontend {
public:
    using ClockFn = std::function<uint64_t()>;
    ServerFrontend(FrontendConfig cfg, ClockFn clock);
    ~ServerFrontend();
    FrontendResult OnDatagram(const std::string& source, const std::vector<uint8_t>& data);
    void Poll();                       // rotate cookie secrets, expire half-open handshakes
    size_t half_open() const { return half_.size(); }
    const FrontendStats& stats() const { return stats_; }
    void DiscardAllHandshakes() { half_.clear(); }   // e.g. once a session has been established
private:
    struct Bucket { double tokens = 0; uint64_t last_ms = 0; };
    struct HalfOpen { std::unique_ptr<ServerHandshake> hs; uint64_t created_ms = 0; };
    void Rotate(uint64_t now);
    bool CookieValid(const std::string& src, const std::array<uint8_t, kRandomSize>& rnd, const std::vector<uint8_t>& cookie) const;
    static std::vector<uint8_t> MakeCookie(const std::vector<uint8_t>& secret, const std::string& src, const std::array<uint8_t, kRandomSize>& rnd);
    static bool TakeToken(Bucket& b, uint64_t now, double rate, double burst);
    FrontendConfig cfg_;
    ClockFn clock_;
    std::vector<uint8_t> secret_cur_, secret_prev_;
    uint64_t rotated_ms_ = 0;
    std::map<std::string, Bucket> sources_;
    Bucket global_;
    std::map<std::string, HalfOpen> half_;
    FrontendStats stats_;
};
}  // namespace qvpn::protocol
