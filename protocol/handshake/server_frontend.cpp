#include "protocol/handshake/server_frontend.hpp"
#include "common/error.hpp"
#include <algorithm>
#include "crypto/hash/hash.hpp"
#include "crypto/symmetric/key_utils.hpp"
#include "protocol/handshake/messages.hpp"
#include "protocol/packet/packet.hpp"
namespace qvpn::protocol {
using Bytes = std::vector<uint8_t>;
namespace {
constexpr char kCookieLabel[] = "qvpn-v3 retry cookie";
FrontendResult Drop(const char* why) { FrontendResult r; r.event = FrontendEvent::kDropped; r.detail = why; return r; }
}  // namespace

ServerFrontend::ServerFrontend(FrontendConfig cfg, ClockFn clock) : cfg_(std::move(cfg)), clock_(std::move(clock)) {
    if (!clock_) throw qvpn::ProtocolError("front end needs a clock");
    if (cfg_.max_half_open == 0 || cfg_.handshake_timeout_ms == 0 || cfg_.cookie_rotation_ms == 0 || cfg_.per_source_rate <= 0 ||
        cfg_.global_rate <= 0 || cfg_.per_source_burst < 1 || cfg_.global_burst < 1 || cfg_.max_tracked_sources == 0)
        throw qvpn::ProtocolError("invalid front-end limits");
    secret_cur_ = crypto::GenerateRandomBytes(32);
    secret_prev_ = crypto::GenerateRandomBytes(32);   // never matches anything a client can have been given
    rotated_ms_ = clock_();
    global_ = {cfg_.global_burst, rotated_ms_};
}
ServerFrontend::~ServerFrontend() { crypto::SecureZero(secret_cur_); crypto::SecureZero(secret_prev_); }

Bytes ServerFrontend::MakeCookie(const Bytes& secret, const std::string& src, const std::array<uint8_t, kRandomSize>& rnd) {
    Bytes data(kCookieLabel, kCookieLabel + sizeof(kCookieLabel) - 1);
    data.insert(data.end(), src.begin(), src.end());
    data.insert(data.end(), rnd.begin(), rnd.end());
    Bytes mac = crypto::HmacSha384(secret, data);
    mac.resize(kCookieSize);
    return mac;
}
bool ServerFrontend::CookieValid(const std::string& src, const std::array<uint8_t, kRandomSize>& rnd, const Bytes& cookie) const {
    if (cookie.size() != kCookieSize) return false;
    const bool a = crypto::ConstantTimeEquals(cookie, MakeCookie(secret_cur_, src, rnd));
    const bool b = crypto::ConstantTimeEquals(cookie, MakeCookie(secret_prev_, src, rnd));
    return a || b;
}
bool ServerFrontend::TakeToken(Bucket& b, uint64_t now, double rate, double burst) {
    const double elapsed = now > b.last_ms ? static_cast<double>(now - b.last_ms) / 1000.0 : 0.0;
    b.tokens = std::min(burst, b.tokens + elapsed * rate);
    b.last_ms = now;
    if (b.tokens < 1.0) return false;
    b.tokens -= 1.0;
    return true;
}
void ServerFrontend::Rotate(uint64_t now) {
    if (now - rotated_ms_ >= 2 * cfg_.cookie_rotation_ms) {
        // Nobody asked for a long time: BOTH secrets are older than any cookie may be, replace both.
        secret_cur_ = crypto::GenerateRandomBytes(32);
        secret_prev_ = crypto::GenerateRandomBytes(32);
        rotated_ms_ = now;
    } else if (now - rotated_ms_ >= cfg_.cookie_rotation_ms) {
        secret_prev_ = secret_cur_;
        secret_cur_ = crypto::GenerateRandomBytes(32);
        rotated_ms_ = now;
    }
}
void ServerFrontend::Poll() {
    const uint64_t now = clock_();
    Rotate(now);
    for (auto it = half_.begin(); it != half_.end();) {
        if (now - it->second.created_ms >= cfg_.handshake_timeout_ms) { it = half_.erase(it); ++stats_.timed_out; }
        else ++it;
    }
    if (sources_.size() > cfg_.max_tracked_sources / 2)                       // forget sources whose bucket has long refilled
        for (auto it = sources_.begin(); it != sources_.end();) {
            if (now - it->second.last_ms > 60000) it = sources_.erase(it); else ++it;
        }
}

FrontendResult ServerFrontend::OnDatagram(const std::string& source, const Bytes& data) {
    const uint64_t now = clock_();
    ++stats_.datagrams;
    Rotate(now);
    if (data.size() < kHeaderSize || data.size() > kMaxHandshakeMessageSize || data[0] != kProtocolVersion) { ++stats_.malformed; return Drop("not a handshake packet"); }
    const uint8_t type = data[1];

    if (type == static_cast<uint8_t>(PacketType::kClientHello)) {
        auto ch = ParseClientHello(data);
        if (!ch) { ++stats_.malformed; return Drop("malformed ClientHello"); }
        if (cfg_.require_cookie && !CookieValid(source, ch->random, ch->cookie)) {
            FrontendResult r;
            if (!ch->cookie.empty()) ++stats_.bad_cookie_hellos;
            r.event = FrontendEvent::kRetrySent;
            r.replies.push_back(SerializeRetry({ch->random, MakeCookie(secret_cur_, source, ch->random)}));
            ++stats_.retries_sent;
            return r;
        }
        // From here on the source has proven it can receive at its address: limits apply to it.
        auto sb = sources_.find(source);
        if (sb == sources_.end()) {
            if (sources_.size() >= cfg_.max_tracked_sources) { ++stats_.rate_limited; FrontendResult r; r.event = FrontendEvent::kRateLimited; r.detail = "too many tracked sources"; return r; }
            sb = sources_.emplace(source, Bucket{cfg_.per_source_burst, now}).first;
        }
        if (!TakeToken(sb->second, now, cfg_.per_source_rate, cfg_.per_source_burst)) {
            ++stats_.rate_limited; FrontendResult r; r.event = FrontendEvent::kRateLimited; r.detail = "per-source rate limit"; return r;
        }
        if (!TakeToken(global_, now, cfg_.global_rate, cfg_.global_burst)) {
            ++stats_.rate_limited; FrontendResult r; r.event = FrontendEvent::kRateLimited; r.detail = "global rate limit"; return r;
        }
        auto hit = half_.find(source);
        if (hit == half_.end()) {
            if (half_.size() >= cfg_.max_half_open) { ++stats_.busy; FrontendResult r; r.event = FrontendEvent::kBusy; r.detail = "too many handshakes in progress"; return r; }
            ServerHandshakeConfig hc; hc.identity = cfg_.identity; hc.allowed_modes = cfg_.allowed_modes; hc.ciphers = cfg_.ciphers; hc.kdfs = cfg_.kdfs;
            hit = half_.emplace(source, HalfOpen{std::make_unique<ServerHandshake>(std::move(hc)), now}).first;
        }
        Bytes sh;
        HsError e = hit->second.hs->ProcessClientHello(data, &sh);
        FrontendResult r;
        if (e != HsError::kNone) {
            // A retransmitted-but-different hello leaves the existing entry; a fresh failing one is removed.
            if (e != HsError::kWrongState) half_.erase(hit);
            ++stats_.rejected; r.event = FrontendEvent::kRejected; r.detail = HsErrorName(e); return r;
        }
        ++stats_.hellos_accepted;
        r.event = FrontendEvent::kHelloAccepted; r.replies.push_back(std::move(sh));
        return r;
    }
    if (type == static_cast<uint8_t>(PacketType::kClientFinish)) {
        auto hit = half_.find(source);
        if (hit == half_.end()) { ++stats_.malformed; return Drop("ClientFinish without a handshake in progress"); }
        Bytes confirm;
        HsError e = hit->second.hs->ProcessClientFinish(data, &confirm);
        FrontendResult r;
        if (e != HsError::kNone) { ++stats_.rejected; r.event = FrontendEvent::kRejected; r.detail = HsErrorName(e); return r; }
        r.event = FrontendEvent::kEstablished;
        r.replies.push_back(std::move(confirm));
        EstablishedSession es;
        es.source = source; es.session_id = hit->second.hs->SessionId(); es.kex_mode = hit->second.hs->SelectedKexMode(); es.cipher = hit->second.hs->SelectedCipher(); es.kdf = hit->second.hs->SelectedKdf();
        es.keys = hit->second.hs->TakeChannelKeys();
        r.established = std::move(es);
        half_.erase(hit);
        ++stats_.established;
        return r;
    }
    ++stats_.malformed;
    return Drop("unexpected packet type");
}
}  // namespace qvpn::protocol
