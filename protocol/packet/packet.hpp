// protocol/packet/packet.hpp - versioned binary packet format (protocol version 3).
//
//   every packet:   version(1) | type(1) | session_id(8)                       = 10-byte header
//   channel packet: header | epoch(2) | sequence(8) | AES-256-GCM ciphertext | tag(16)
//                   AAD   = the 20 header bytes (version, type, session id, epoch, sequence)
//                   nonce = 4-byte per-direction IV (from the key schedule) || sequence(8, big-endian)
//                   -> the nonce is NOT sent; it is implied by the authenticated sequence number.
//
// Spec packet-type names -> this enum:  HANDSHAKE=ClientHello, HANDSHAKE_RESPONSE=ServerHello,
// HANDSHAKE_CONFIRM=ClientFinish/ServerConfirm, DATA, REKEY (reserved), KEEPALIVE, CLOSE.
//
// The epoch is the key generation: 0 after the handshake, +1 for every completed re-key. Each epoch has its
// own keys, its own sequence counter (restarting at 0) and its own replay window.
#pragma once
#include <cstdint>
#include "protocol/serialization/byte_io.hpp"
namespace qvpn::protocol {
constexpr uint8_t kProtocolVersion = 4;  // v4 (Phase 13): negotiated cipher/KDF/signature + extra KEM modes in the handshake (v3 (Phase 12): ClientHello carries a cookie and is padded; kRetry added (v2: channel header gained the key epoch)
constexpr size_t kHeaderSize = 10;
constexpr size_t kEpochSize = 2;
constexpr size_t kSequenceSize = 8;
constexpr size_t kChannelHeaderSize = kHeaderSize + kEpochSize + kSequenceSize;  // 20

enum class PacketType : uint8_t {
    kClientHello = 1,
    kServerHello = 2,
    kClientFinish = 3,
    kServerConfirm = 4,
    kData = 5,
    kRekey = 6,  // in-band re-keying exchange (Phase 10); a channel packet, protected by the CURRENT epoch
    kKeepalive = 7,
    kClose = 8,
    kRetry = 9,  // server -> client address-validation cookie (Phase 12); unauthenticated, 74 bytes
};
inline bool IsKnownPacketType(uint8_t t) { return t >= 1 && t <= 9; }
inline bool IsChannelPacketType(uint8_t t) {
    return t == static_cast<uint8_t>(PacketType::kData) || t == static_cast<uint8_t>(PacketType::kRekey) ||
           t == static_cast<uint8_t>(PacketType::kKeepalive) || t == static_cast<uint8_t>(PacketType::kClose);
}
struct RawHeader { uint8_t version; uint8_t type; uint64_t session_id; };
inline void WriteHeader(ByteWriter& w, PacketType type, uint64_t session_id) {
    w.U8(kProtocolVersion); w.U8(static_cast<uint8_t>(type)); w.U64(session_id);
}
inline RawHeader ReadRawHeader(ByteReader& r) {
    RawHeader h{};
    h.version = r.U8(); h.type = r.U8(); h.session_id = r.U64();
    return h;
}
// Reads a header and requires an exact version and the expected type. Throws ParseError otherwise.
inline uint64_t ReadExpectedHeader(ByteReader& r, PacketType expected) {
    RawHeader h = ReadRawHeader(r);
    if (h.version != kProtocolVersion || h.type != static_cast<uint8_t>(expected)) throw ParseError();
    return h.session_id;
}
}  // namespace qvpn::protocol
