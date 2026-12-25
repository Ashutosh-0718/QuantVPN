#include "session/session.hpp"
#include <cstring>
#include "common/error.hpp"
#include "crypto/hash/hash.hpp"
#include "crypto/kem/ml_kem.hpp"
#include "crypto/kem/x25519_kex.hpp"
#include "crypto/symmetric/key_utils.hpp"
#include "protocol/negotiation/suites.hpp"
#include "protocol/serialization/byte_io.hpp"
namespace qvpn::session {
using Bytes = std::vector<uint8_t>;
using protocol::PacketType;
namespace {
Bytes B(const char* s) { return Bytes(s, s + std::strlen(s)); }
Bytes Cat(const Bytes& a, const Bytes& b) { Bytes r = a; r.insert(r.end(), b.begin(), b.end()); return r; }
constexpr uint8_t kMsgRequest = 1, kMsgResponse = 2;
constexpr const char* kResponseLabel = "qvpn-v1 rekey response";
Bytes RekeyTranscript(uint64_t sid, uint16_t epoch, const Bytes& request, const Bytes& response_without_mac) {
    protocol::ByteWriter w;
    w.Bytes(B("qvpn-v1 rekey transcript"));
    w.U64(sid); w.U16(epoch);
    w.U16(static_cast<uint16_t>(request.size()));
    w.Bytes(request); w.Bytes(response_without_mac);
    return crypto::Sha384(w.data());
}
}  // namespace

Session::Session(ChannelKeys keys, SessionConfig cfg, ClockFn clock)
    : cfg_(cfg), clock_(std::move(clock)), session_id_(keys.session_id), epoch_(keys.epoch) {
    if (!clock_) throw qvpn::ProtocolError("session needs a clock");
    if (keys.rekey_secret.size() != 48) throw qvpn::ProtocolError("session needs a 48-byte rekey secret");
    if (!crypto::FindCipher(keys.cipher) || !crypto::FindKdf(keys.kdf)) throw qvpn::ProtocolError("session got an unknown cipher or KDF id");
    cipher_ = keys.cipher; kdf_ = keys.kdf;
    if (cfg_.keepalive_interval_ms != 0 && cfg_.idle_timeout_ms != 0 && cfg_.idle_timeout_ms < 3 * cfg_.keepalive_interval_ms)
        throw qvpn::ProtocolError("idle_timeout must be at least 3 times keepalive_interval");
    if (cfg_.rekey_interval_ms == 0 || cfg_.rekey_after_packets == 0 || cfg_.session_lifetime_ms == 0 || cfg_.retry_ms == 0 ||
        cfg_.rekey_after_packets > (1ULL << 62))
        throw qvpn::ProtocolError("invalid session limits");
    if (!protocol::IsSupportedKexMode(cfg_.kex_mode)) throw qvpn::ProtocolError("unsupported key-exchange mode");
    rekey_secret_ = keys.rekey_secret;
    crypto::SecureZero(keys.rekey_secret);
    cur_ = std::make_unique<SecureChannel>(std::move(keys));
    established_ms_ = epoch_start_ms_ = last_tx_ms_ = last_rx_ms_ = clock_();
}
Session::~Session() {
    for (auto* v : {&rekey_secret_, &pending_secret_, &x_priv_, &kem_sk_}) crypto::SecureZero(*v);
}
bool Session::UsesX25519() const { return protocol::KexModeUsesX25519(cfg_.kex_mode); }
crypto::MlKemLevel Session::KemLevel() const { return protocol::KexModeKemLevel(cfg_.kex_mode); }

ChannelStats Session::TotalStats() const {
    ChannelStats t = retired_;
    for (const auto* c : {cur_.get(), prev_.get(), next_.get()}) if (c) t += c->stats();
    return t;
}
std::vector<std::string> Session::TakeEvents() { return std::exchange(events_, {}); }

Bytes Session::Send(PacketType type, const Bytes& payload) {
    last_tx_ms_ = clock_();
    return cur_->Protect(type, payload);
}
void Session::End(SessionStatus s, const std::string& why) {
    if (status_ != SessionStatus::kActive) return;
    status_ = s; end_reason_ = why;
    Log("session ended: " + why);
}
void Session::RetirePrev() { if (prev_) { retired_ += prev_->stats(); prev_.reset(); } }
void Session::DropPending(const std::string& why) {
    if (next_) { retired_ += next_->stats(); next_.reset(); }
    crypto::SecureZero(pending_secret_);
    pending_request_.clear(); pending_response_.clear();
    Log("discarded pending re-key keys: " + why);
}
void Session::AbortRequest(uint64_t now, const std::string& why, bool backoff) {
    crypto::SecureZero(x_priv_); crypto::SecureZero(kem_sk_);
    request_.clear(); state_ = RekeyState::kIdle;
    if (backoff) backoff_until_ms_ = now + cfg_.retry_backoff_ms;
    Log("re-key attempt abandoned: " + why);
}
void Session::Refresh(uint64_t now) {
    if (status_ != SessionStatus::kActive) return;
    if (now - established_ms_ >= cfg_.session_lifetime_ms) { End(SessionStatus::kExpired, "session lifetime reached"); return; }
    if (cfg_.idle_timeout_ms != 0 && now - last_rx_ms_ >= cfg_.idle_timeout_ms) {
        End(SessionStatus::kTimedOut, "idle timeout: no authenticated packet from the peer for " + std::to_string((now - last_rx_ms_) / 1000) + " s");
        return;
    }
    if (cur_->stats().sent >= 2 * cfg_.rekey_after_packets) {
        End(SessionStatus::kFailed, "packet limit reached without a completed re-key"); return;
    }
    if (prev_ && now >= prev_deadline_ms_) RetirePrev();
    if (next_ && now >= pending_deadline_ms_) DropPending("peer never confirmed");
}

ChannelKeys Session::KeysFromBlock(const crypto::KeyBlock& kb, uint16_t epoch) const {
    ChannelKeys k;
    k.session_id = session_id_; k.epoch = epoch; k.rekey_secret = kb.rekey_secret;
    const auto& sk = cfg_.is_client ? kb.c2s_key : kb.s2c_key;
    const auto& rk = cfg_.is_client ? kb.s2c_key : kb.c2s_key;
    const auto& siv = cfg_.is_client ? kb.c2s_iv : kb.s2c_iv;
    const auto& riv = cfg_.is_client ? kb.s2c_iv : kb.c2s_iv;
    k.send_key = sk; k.recv_key = rk; k.cipher = cipher_; k.kdf = kdf_;
    std::copy(siv.begin(), siv.end(), k.send_iv.begin());
    std::copy(riv.begin(), riv.end(), k.recv_iv.begin());
    return k;
}

Bytes Session::Protect(PacketType type, const Bytes& plaintext) {
    Refresh(clock_());
    if (status_ != SessionStatus::kActive) throw qvpn::ProtocolError("session has ended: " + end_reason_);
    if (type != PacketType::kData && type != PacketType::kKeepalive && type != PacketType::kClose)
        throw qvpn::ProtocolError("only data, keepalive and close packets can be sent through Session::Protect");
    return Send(type, plaintext);
}
Bytes Session::MakeClose() { return Send(PacketType::kClose, {}); }

SessionOpen Session::Open(const Bytes& wire) {
    SessionOpen out;
    const uint64_t now = clock_();
    Refresh(now);
    if (status_ != SessionStatus::kActive) { out.status = OpenStatus::kSessionEnded; return out; }
    enum class Which { kCur, kPrev, kNext } which = Which::kCur;
    SecureChannel* ch = cur_.get();  // unknown epochs also go to cur_, which reports the precise failure
    if (auto ep = SecureChannel::PeekEpoch(wire)) {
        if (*ep == epoch_) ch = cur_.get();
        else if (prev_ && *ep == prev_->Epoch()) { ch = prev_.get(); which = Which::kPrev; }
        else if (next_ && *ep == next_->Epoch()) { ch = next_.get(); which = Which::kNext; }
    }
    auto res = ch->Open(wire);
    out.status = res.status;
    out.type = res.type;
    if (res.status != OpenStatus::kOk) return out;
    last_rx_ms_ = now;                       // only authenticated, non-replayed packets count as "the peer is alive"
    // An authenticated packet under the new keys proves the peer holds them.
    if (which == Which::kNext) {
        CommitResponder(now);
        // Confirm to the initiator that we hold the new keys (it is waiting for any authenticated packet under them);
        // application traffic may be idle, so do not rely on it.
        out.replies.push_back(Send(PacketType::kKeepalive, {}));
    } else if (which == Which::kCur && state_ == RekeyState::kAwaitingPeerCommit) {
        state_ = RekeyState::kIdle;
        ++completed_rekeys_;
        Log("re-key complete: epoch " + std::to_string(epoch_) + " (confirmed by peer)");
    }
    if (res.type == PacketType::kRekey) {
        if (which != Which::kPrev) HandleRekey(res.payload, now, out.replies);  // never act on re-key messages of a retired epoch
        return out;
    }
    out.payload = std::move(res.payload);
    return out;
}

void Session::CommitResponder(uint64_t now) {
    RetirePrev();
    prev_ = std::move(cur_);
    prev_deadline_ms_ = now + cfg_.grace_ms;
    cur_ = std::move(next_);
    epoch_ = cur_->Epoch();
    rekey_secret_ = pending_secret_;
    crypto::SecureZero(pending_secret_);
    pending_request_.clear(); pending_response_.clear();
    epoch_start_ms_ = now;
    ++completed_rekeys_;
    Log("re-key complete: epoch " + std::to_string(epoch_) + " (peer confirmed with its first packet)");
}

bool Session::StartRekey(const char* reason, uint64_t now, std::vector<Bytes>& out) {
    if (status_ != SessionStatus::kActive || state_ != RekeyState::kIdle || next_ || now < backoff_until_ms_) return false;
    if (epoch_ == 0xFFFF) {
        if (!epoch_exhausted_logged_) { Log("cannot re-key: epoch counter exhausted; session ends at its lifetime"); epoch_exhausted_logged_ = true; }
        manual_ = false;
        return false;
    }
    auto kem = crypto::MlKem::GenerateKeyPair(KemLevel());
    kem_sk_ = kem.secret_key;
    protocol::ByteWriter w;
    w.U8(kMsgRequest);
    w.U16(static_cast<uint16_t>(epoch_ + 1));
    if (UsesX25519()) {
        auto x = crypto::GenerateX25519KeyPair();
        x_priv_ = x.private_key;
        w.U16(32); w.Bytes(x.public_key);
    } else {
        w.U16(0);
    }
    w.Bytes(kem.public_key);
    request_ = w.Take();
    state_ = RekeyState::kRequested;
    tries_ = 1;
    last_send_ms_ = now;
    out.push_back(Send(PacketType::kRekey, request_));
    Log(std::string("re-key initiated (") + reason + ") -> epoch " + std::to_string(epoch_ + 1));
    return true;
}

std::vector<Bytes> Session::Poll() {
    std::vector<Bytes> out;
    const uint64_t now = clock_();
    Refresh(now);
    if (status_ != SessionStatus::kActive) return out;
    if (state_ == RekeyState::kRequested) {
        if (now - last_send_ms_ >= cfg_.retry_ms) {
            if (tries_ >= cfg_.max_retries) {
                AbortRequest(now, "no response from peer", true);
            } else {
                out.push_back(Send(PacketType::kRekey, request_));
                ++tries_; last_send_ms_ = now;
            }
        }
    } else if (state_ == RekeyState::kAwaitingPeerCommit) {
        if (now - last_send_ms_ >= cfg_.retry_ms) {
            if (tries_ >= cfg_.max_retries) {
                End(SessionStatus::kFailed, "peer never confirmed the re-key");
            } else {
                out.push_back(Send(PacketType::kKeepalive, {}));  // under the new epoch: nudges the peer to commit
                ++tries_; last_send_ms_ = now;
            }
        }
    } else if (!next_) {
        const char* reason = nullptr;
        if (manual_) reason = "manual";
        else if (now - epoch_start_ms_ >= cfg_.rekey_interval_ms) reason = "time";
        else if (cur_->stats().sent >= cfg_.rekey_after_packets) reason = "packet count";
        if (reason && StartRekey(reason, now, out)) manual_ = false;
    }
    if (out.empty() && cfg_.keepalive_interval_ms != 0 && now - last_tx_ms_ >= cfg_.keepalive_interval_ms)
        out.push_back(Send(PacketType::kKeepalive, {}));
    return out;
}

void Session::HandleRekey(const Bytes& payload, uint64_t now, std::vector<Bytes>& replies) {
    try {
        if (payload.empty()) { ++rejected_rekey_; return; }
        if (payload[0] == kMsgRequest) HandleRequest(payload, now, replies);
        else if (payload[0] == kMsgResponse) HandleResponse(payload, now, replies);
        else ++rejected_rekey_;
    } catch (const protocol::ParseError&) {
        ++rejected_rekey_;
    } catch (const qvpn::CryptoError&) {
        ++rejected_rekey_;
    }
}

void Session::HandleRequest(const Bytes& payload, uint64_t now, std::vector<Bytes>& replies) {
    protocol::ByteReader r(payload);
    r.U8();
    const uint16_t new_epoch = r.U16();
    const uint16_t xlen = r.U16();
    if (xlen != (UsesX25519() ? 32 : 0)) throw protocol::ParseError();
    Bytes peer_x = r.Bytes(xlen);
    Bytes peer_kem = r.Bytes(crypto::GetKemInfo(KemLevel()).public_key);
    r.ExpectEnd();
    if (epoch_ == 0xFFFF || new_epoch != static_cast<uint16_t>(epoch_ + 1)) { ++rejected_rekey_; return; }
    if (state_ == RekeyState::kRequested) {
        if (cfg_.is_client) { Log("ignored the peer's simultaneous re-key request (the client's request wins)"); return; }
        AbortRequest(now, "the client's simultaneous request takes precedence", false);
    } else if (state_ == RekeyState::kAwaitingPeerCommit) {
        ++rejected_rekey_;
        return;
    }
    if (next_ && payload == pending_request_) {            // retransmitted request: repeat the same answer
        replies.push_back(Send(PacketType::kRekey, pending_response_));
        return;
    }
    auto enc = crypto::MlKem::Encapsulate(KemLevel(), peer_kem);
    Bytes x_ss, my_pub;
    if (UsesX25519()) {
        auto kp = crypto::GenerateX25519KeyPair();
        x_ss = crypto::ComputeX25519SharedSecret(kp.private_key, peer_x);
        my_pub = kp.public_key;
        crypto::SecureZero(kp.private_key);
    }
    protocol::ByteWriter w;
    w.U8(kMsgResponse); w.U16(new_epoch);
    w.U16(static_cast<uint16_t>(my_pub.size())); w.Bytes(my_pub);
    w.Bytes(enc.ciphertext);
    const Bytes without_mac = w.data();
    const Bytes th = RekeyTranscript(session_id_, new_epoch, payload, without_mac);
    crypto::KeyBlock kb = crypto::DeriveRekeyBlock(rekey_secret_, cfg_.kex_mode, new_epoch, enc.shared_secret, x_ss, th, kdf_);
    crypto::SecureZero(enc.shared_secret); crypto::SecureZero(x_ss);
    const Bytes mac = crypto::HmacSha384(cfg_.is_client ? kb.c2s_finished : kb.s2c_finished, Cat(B(kResponseLabel), th));
    w.Bytes(mac);
    if (next_) { retired_ += next_->stats(); next_.reset(); }   // a different request replaces an unconfirmed one
    next_ = std::make_unique<SecureChannel>(KeysFromBlock(kb, new_epoch));
    pending_secret_ = kb.rekey_secret;
    crypto::ZeroizeKeyBlock(kb);
    pending_request_ = payload;
    pending_response_ = w.Take();
    pending_deadline_ms_ = now + cfg_.pending_timeout_ms;
    replies.push_back(Send(PacketType::kRekey, pending_response_));
    Log("re-key request accepted -> waiting for the peer's first packet in epoch " + std::to_string(new_epoch));
}

void Session::HandleResponse(const Bytes& payload, uint64_t now, std::vector<Bytes>& replies) {
    if (state_ != RekeyState::kRequested) { ++rejected_rekey_; return; }
    protocol::ByteReader r(payload);
    r.U8();
    const uint16_t new_epoch = r.U16();
    const uint16_t xlen = r.U16();
    if (xlen != (UsesX25519() ? 32 : 0)) throw protocol::ParseError();
    Bytes peer_x = r.Bytes(xlen);
    Bytes ct = r.Bytes(crypto::GetKemInfo(KemLevel()).ciphertext);
    Bytes mac = r.Bytes(48);
    r.ExpectEnd();
    if (new_epoch != static_cast<uint16_t>(epoch_ + 1)) { ++rejected_rekey_; return; }
    const Bytes without_mac(payload.begin(), payload.end() - 48);
    Bytes ml_ss = crypto::MlKem::Decapsulate(KemLevel(), kem_sk_, ct);
    Bytes x_ss;
    if (UsesX25519()) x_ss = crypto::ComputeX25519SharedSecret(x_priv_, peer_x);
    const Bytes th = RekeyTranscript(session_id_, new_epoch, request_, without_mac);
    crypto::KeyBlock kb = crypto::DeriveRekeyBlock(rekey_secret_, cfg_.kex_mode, new_epoch, ml_ss, x_ss, th, kdf_);
    crypto::SecureZero(ml_ss); crypto::SecureZero(x_ss);
    const Bytes expected = crypto::HmacSha384(cfg_.is_client ? kb.s2c_finished : kb.c2s_finished, Cat(B(kResponseLabel), th));
    if (!crypto::ConstantTimeEquals(expected, mac)) {
        crypto::ZeroizeKeyBlock(kb);
        AbortRequest(now, "the peer's response failed verification", true);
        return;
    }
    RetirePrev();
    prev_ = std::move(cur_);                                  // old epoch: receive-only for the grace period
    prev_deadline_ms_ = now + cfg_.grace_ms;
    cur_ = std::make_unique<SecureChannel>(KeysFromBlock(kb, new_epoch));
    epoch_ = new_epoch;
    rekey_secret_ = kb.rekey_secret;
    crypto::ZeroizeKeyBlock(kb);
    crypto::SecureZero(x_priv_); crypto::SecureZero(kem_sk_);
    request_.clear();
    epoch_start_ms_ = now;
    state_ = RekeyState::kAwaitingPeerCommit;
    tries_ = 1;
    last_send_ms_ = now;
    replies.push_back(Send(PacketType::kKeepalive, {}));   // first packet under the new keys
    Log("re-key: sending with epoch " + std::to_string(epoch_) + ", waiting for the peer to confirm");
}
}  // namespace qvpn::session
