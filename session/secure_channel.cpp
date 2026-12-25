#include "session/secure_channel.hpp"
#include "common/error.hpp"
#include "crypto/symmetric/key_utils.hpp"
namespace qvpn::session {
using protocol::PacketType;
namespace {
std::array<uint8_t, crypto::kAeadNonceSize> MakeNonce(const std::array<uint8_t, 4>& iv, uint64_t seq) {
    std::array<uint8_t, crypto::kAeadNonceSize> n{};
    for (int i = 0; i < 4; ++i) n[i] = iv[i];
    for (int i = 0; i < 8; ++i) n[4 + i] = static_cast<uint8_t>(seq >> (56 - 8 * i));
    return n;
}
}  // namespace
ChannelStats& ChannelStats::operator+=(const ChannelStats& o) {
    sent += o.sent; received += o.received; malformed += o.malformed; bad_version += o.bad_version;
    bad_type += o.bad_type; wrong_session += o.wrong_session; bad_epoch += o.bad_epoch;
    replayed += o.replayed; auth_failed += o.auth_failed;
    return *this;
}
const char* OpenStatusName(OpenStatus s) {
    switch (s) {
        case OpenStatus::kOk: return "ok";
        case OpenStatus::kMalformed: return "malformed";
        case OpenStatus::kBadVersion: return "unsupported version";
        case OpenStatus::kBadType: return "unexpected packet type";
        case OpenStatus::kWrongSession: return "wrong session id";
        case OpenStatus::kBadEpoch: return "unknown or retired key epoch";
        case OpenStatus::kReplay: return "replayed or too-old sequence number";
        case OpenStatus::kAuthFailed: return "authentication tag verification failed";
        case OpenStatus::kSessionEnded: return "session has ended";
    }
    return "?";
}
SecureChannel::SecureChannel(ChannelKeys keys)
    : session_id_(keys.session_id), epoch_(keys.epoch), send_iv_(keys.send_iv), recv_iv_(keys.recv_iv),
      send_(keys.cipher, keys.send_key), recv_(keys.cipher, keys.recv_key) {
    crypto::SecureZero(keys.send_key);
    crypto::SecureZero(keys.recv_key);
}
std::optional<uint16_t> SecureChannel::PeekEpoch(const std::vector<uint8_t>& wire) {
    if (wire.size() < protocol::kChannelHeaderSize + crypto::kAeadTagSize) return std::nullopt;
    return static_cast<uint16_t>((wire[protocol::kHeaderSize] << 8) | wire[protocol::kHeaderSize + 1]);
}
std::vector<uint8_t> SecureChannel::Protect(PacketType type, const std::vector<uint8_t>& plaintext) {
    if (!protocol::IsChannelPacketType(static_cast<uint8_t>(type))) throw qvpn::ProtocolError("not a channel packet type");
    if (next_send_seq_ == UINT64_MAX) throw qvpn::CryptoError("sequence space exhausted; session must be re-keyed");
    const uint64_t seq = next_send_seq_++;
    protocol::ByteWriter w;
    protocol::WriteHeader(w, type, session_id_);
    w.U16(epoch_);
    w.U64(seq);
    std::vector<uint8_t> header = w.data();
    auto ct = send_.Encrypt(MakeNonce(send_iv_, seq), plaintext, header);
    w.Bytes(ct);
    ++stats_.sent;
    return w.Take();
}
OpenResult SecureChannel::Open(const std::vector<uint8_t>& wire) {
    OpenResult res;
    auto fail = [&](OpenStatus s, uint64_t ChannelStats::*counter) { res.status = s; ++(stats_.*counter); return res; };
    if (wire.size() < protocol::kChannelHeaderSize + crypto::kAeadTagSize) return fail(OpenStatus::kMalformed, &ChannelStats::malformed);
    protocol::ByteReader r(wire);
    protocol::RawHeader h = protocol::ReadRawHeader(r);
    const uint16_t epoch = r.U16();
    const uint64_t seq = r.U64();
    if (h.version != protocol::kProtocolVersion) return fail(OpenStatus::kBadVersion, &ChannelStats::bad_version);
    if (!protocol::IsChannelPacketType(h.type)) return fail(OpenStatus::kBadType, &ChannelStats::bad_type);
    if (h.session_id != session_id_) return fail(OpenStatus::kWrongSession, &ChannelStats::wrong_session);
    if (epoch != epoch_) return fail(OpenStatus::kBadEpoch, &ChannelStats::bad_epoch);
    if (seq == UINT64_MAX) return fail(OpenStatus::kMalformed, &ChannelStats::malformed);  // never produced by a sender
    if (!window_.Check(seq)) return fail(OpenStatus::kReplay, &ChannelStats::replayed);   // cheap reject before any crypto
    std::vector<uint8_t> header(wire.begin(), wire.begin() + protocol::kChannelHeaderSize);
    std::vector<uint8_t> body(wire.begin() + protocol::kChannelHeaderSize, wire.end());
    try {
        res.payload = recv_.Decrypt(MakeNonce(recv_iv_, seq), body, header);
    } catch (const qvpn::CryptoError&) {
        return fail(OpenStatus::kAuthFailed, &ChannelStats::auth_failed);
    }
    window_.Update(seq);  // only AFTER authentication succeeded
    res.status = OpenStatus::kOk;
    res.type = static_cast<PacketType>(h.type);
    ++stats_.received;
    return res;
}
}  // namespace qvpn::session
