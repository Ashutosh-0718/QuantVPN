// session/secure_channel.hpp - the data channel for ONE key epoch: session id, epoch, sequence-derived
// nonces, AES-256-GCM, replay window. Pure logic (no sockets), fully unit-testable.
// (Session, in session/session.hpp, chains several epochs together and runs the re-key protocol.)
//
// Nonce management (one generator per direction, each direction has its OWN key, each epoch has NEW keys):
//   * size 12 bytes = 4-byte IV (from the key schedule) || 8-byte big-endian sequence number
//   * the sequence number is sent in the clear but authenticated (it is part of the AAD and of the nonce)
//   * the sender increments it for every packet and NEVER reuses or wraps it -> a (key, nonce) pair
//     is used at most once; a new epoch means new keys, so its counter safely restarts at 0
//   * exhaustion: when the next sequence would be 2^64-1, Protect() throws (a Session re-keys long before)
#pragma once
#include <cstdint>
#include <optional>
#include <vector>
#include "crypto/symmetric/aead.hpp"
#include "protocol/packet/packet.hpp"
#include "session/channel_keys.hpp"
#include "session/replay_window.hpp"
namespace qvpn::session {
enum class OpenStatus { kOk, kMalformed, kBadVersion, kBadType, kWrongSession, kBadEpoch, kReplay, kAuthFailed, kSessionEnded };
const char* OpenStatusName(OpenStatus s);
struct OpenResult {
    OpenStatus status = OpenStatus::kMalformed;
    protocol::PacketType type = protocol::PacketType::kData;
    std::vector<uint8_t> payload;
};
struct ChannelStats {
    uint64_t sent = 0, received = 0, malformed = 0, bad_version = 0, bad_type = 0,
             wrong_session = 0, bad_epoch = 0, replayed = 0, auth_failed = 0;
    ChannelStats& operator+=(const ChannelStats& o);
    uint64_t dropped() const { return malformed + bad_version + bad_type + wrong_session + bad_epoch + replayed + auth_failed; }
};
class SecureChannel {
public:
    explicit SecureChannel(ChannelKeys keys);  // takes ownership; the key vectors are zeroized
    // Legal channel packets: kData, kRekey, kKeepalive, kClose.
    std::vector<uint8_t> Protect(protocol::PacketType type, const std::vector<uint8_t>& plaintext);
    // Never throws on attacker-controlled input; a non-kOk status means "drop it".
    OpenResult Open(const std::vector<uint8_t>& wire);
    // The epoch field of a channel packet, without authenticating it (used only to pick which epoch's keys to try).
    static std::optional<uint16_t> PeekEpoch(const std::vector<uint8_t>& wire);
    uint64_t SessionId() const { return session_id_; }
    uint16_t Epoch() const { return epoch_; }
    uint64_t NextSendSequence() const { return next_send_seq_; }
    void SetNextSendSequenceForTesting(uint64_t s) { next_send_seq_ = s; }
    const ChannelStats& stats() const { return stats_; }
private:
    uint64_t session_id_;
    uint16_t epoch_;
    std::array<uint8_t, 4> send_iv_, recv_iv_;
    crypto::Aead send_, recv_;
    uint64_t next_send_seq_ = 0;
    ReplayWindow window_;
    ChannelStats stats_;
};
}  // namespace qvpn::session
