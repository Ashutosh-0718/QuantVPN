// session/session.hpp - session manager: chains key EPOCHS together and runs the in-band re-key protocol.
//
// RE-KEY PROTOCOL (all messages are kRekey channel packets, i.e. authenticated + replay-protected by the
// CURRENT epoch's keys, so no extra signatures are needed):
//
//   initiator                                                      responder
//     RekeyRequest  (new_epoch, ephemeral X25519 pub, ML-KEM pub) ─────►  encapsulate + X25519, derive new keys
//     ◄───── RekeyResponse (new_epoch, X25519 pub, ML-KEM ciphertext, MAC over the transcript)
//     verify MAC, derive same keys, switch SEND keys to the new epoch
//     first packet under the new keys (KEEPALIVE) ──────────────────►  authenticated under the NEW keys:
//                                                                      only now switch SEND keys (commit)
//     ◄─────────────────────────────── packets under the new epoch ────  initiator sees one: rekey complete
//
//   new keys = HKDF(old_rekey_secret || ss_ML-KEM [|| ss_X25519], transcript, new_epoch)
//
// Properties: the responder never sends under keys the peer might not have yet; both sides keep the previous
// epoch receivable for a short grace period (reordering), then zeroize it; lost messages are retransmitted
// (a duplicate request gets the cached response); if both sides start at once the CLIENT's request wins.
// Triggers: elapsed time, packets sent in the epoch, manual request. Hard limits: session lifetime, and 2x the
// packet limit without a completed re-key, after which the session ends (the app must reconnect).
#pragma once
#include "crypto/crypto_provider/algorithms.hpp"
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>
#include "crypto/kdf/key_schedule.hpp"
#include "session/secure_channel.hpp"
namespace qvpn::session {
using ClockFn = std::function<uint64_t()>;  // monotonic milliseconds
struct SessionConfig {
    bool is_client = false;
    uint16_t kex_mode = 3;                         // negotiated mode id: decides whether re-keys also use X25519
    uint64_t rekey_interval_ms = 3600 * 1000;      // time-based trigger
    uint64_t rekey_after_packets = 1ULL << 30;     // packet-count trigger (packets SENT in the epoch)
    uint64_t session_lifetime_ms = 86400 * 1000;   // hard expiry, whatever happens
    uint64_t grace_ms = 10 * 1000;                 // previous epoch stays receivable this long
    uint64_t retry_ms = 1000;                      // retransmission interval
    uint32_t max_retries = 5;
    uint64_t retry_backoff_ms = 5000;
    // Liveness (Phase 12). A KEEPALIVE is sent when nothing else was sent for keepalive_interval_ms; the session ends
    // (kTimedOut) when no authenticated packet arrived for idle_timeout_ms. 0 disables either. Replayed, forged and
    // junk packets never count as "alive": only packets that authenticate and pass the replay window do.
    uint64_t keepalive_interval_ms = 25 * 1000;
    uint64_t idle_timeout_ms = 120 * 1000;         // must be >= 3x keepalive_interval_ms when both are enabled              // pause after a re-key attempt that got no answer
    uint64_t pending_timeout_ms = 30 * 1000;       // responder discards keys the peer never confirmed
};
enum class SessionStatus { kActive, kExpired, kFailed, kTimedOut };
struct SessionOpen {
    OpenStatus status = OpenStatus::kMalformed;
    protocol::PacketType type = protocol::PacketType::kData;
    std::vector<uint8_t> payload;                  // decrypted payload (kData only; re-key messages are consumed)
    std::vector<std::vector<uint8_t>> replies;     // packets the caller must send to the peer
};
class Session {
public:
    Session(ChannelKeys keys, SessionConfig cfg, ClockFn clock);
    ~Session();
    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;

    // kData / kKeepalive / kClose only. Throws ProtocolError once the session has ended.
    std::vector<uint8_t> Protect(protocol::PacketType type, const std::vector<uint8_t>& plaintext);
    // Authenticates and routes the packet to the right epoch; handles re-key messages internally.
    SessionOpen Open(const std::vector<uint8_t>& wire);
    // Drive timers: triggers, retransmissions, grace/pending expiry, lifetime. Returns packets to send.
    std::vector<std::vector<uint8_t>> Poll();
    void RequestRekey() { manual_ = true; }              // honoured at the next Poll()
    std::vector<uint8_t> MakeClose();                    // authenticated CLOSE; works even after the session ended

    SessionStatus status() const { return status_; }
    const std::string& end_reason() const { return end_reason_; }
    uint64_t session_id() const { return session_id_; }
    uint16_t epoch() const { return epoch_; }
    bool rekey_in_progress() const { return state_ != RekeyState::kIdle || next_ != nullptr; }
    uint64_t completed_rekeys() const { return completed_rekeys_; }
    uint64_t rejected_rekey_messages() const { return rejected_rekey_; }
    ChannelStats TotalStats() const;
    std::vector<std::string> TakeEvents();               // human-readable log lines, never containing key material
private:
    enum class RekeyState { kIdle, kRequested, kAwaitingPeerCommit };
    void Refresh(uint64_t now);
    void End(SessionStatus s, const std::string& why);
    void RetirePrev();
    void DropPending(const std::string& why);
    void AbortRequest(uint64_t now, const std::string& why, bool backoff);
    bool StartRekey(const char* reason, uint64_t now, std::vector<std::vector<uint8_t>>& out);
    void HandleRekey(const std::vector<uint8_t>& payload, uint64_t now, std::vector<std::vector<uint8_t>>& replies);
    void HandleRequest(const std::vector<uint8_t>& payload, uint64_t now, std::vector<std::vector<uint8_t>>& replies);
    void HandleResponse(const std::vector<uint8_t>& payload, uint64_t now, std::vector<std::vector<uint8_t>>& replies);
    void CommitResponder(uint64_t now);
    ChannelKeys KeysFromBlock(const crypto::KeyBlock& kb, uint16_t epoch) const;
    bool UsesX25519() const;
    crypto::MlKemLevel KemLevel() const;
    void Log(const std::string& s) { events_.push_back(s); }
    std::vector<uint8_t> Send(protocol::PacketType type, const std::vector<uint8_t>& payload);   // cur_->Protect + liveness bookkeeping

    SessionConfig cfg_;
    ClockFn clock_;
    uint64_t session_id_;
    uint16_t epoch_;
    std::vector<uint8_t> rekey_secret_;
    std::unique_ptr<SecureChannel> cur_, prev_, next_;
    uint64_t established_ms_ = 0, epoch_start_ms_ = 0, prev_deadline_ms_ = 0, pending_deadline_ms_ = 0;
    SessionStatus status_ = SessionStatus::kActive;
    std::string end_reason_;
    // initiator side
    RekeyState state_ = RekeyState::kIdle;
    std::vector<uint8_t> x_priv_, kem_sk_, request_;
    uint64_t last_send_ms_ = 0, backoff_until_ms_ = 0;
    uint32_t tries_ = 0;
    bool manual_ = false, epoch_exhausted_logged_ = false;
    // responder side (keys derived, waiting for the peer's first packet under them)
    std::vector<uint8_t> pending_request_, pending_response_, pending_secret_;
    // bookkeeping
    ChannelStats retired_;
    uint64_t completed_rekeys_ = 0, rejected_rekey_ = 0;
    std::vector<std::string> events_;
    uint64_t last_tx_ms_ = 0, last_rx_ms_ = 0;
    uint16_t cipher_ = 0x0001, kdf_ = 0x0001;   // negotiated at the handshake; re-keys keep them
};
}  // namespace qvpn::session
