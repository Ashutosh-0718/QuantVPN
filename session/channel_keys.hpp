// session/channel_keys.hpp - what a finished handshake hands to the data channel.
#pragma once
#include <array>
#include <cstdint>
#include <vector>
namespace qvpn::session {
struct ChannelKeys {
    uint64_t session_id = 0;
    uint16_t epoch = 0;                           // key generation (0 = straight from the handshake)
    std::vector<uint8_t> rekey_secret;            // 48 bytes; input to the NEXT re-key (kept by the Session, not the channel)
    std::vector<uint8_t> send_key, recv_key;      // AEAD keys (32 bytes), one per direction
    uint16_t cipher = 0x0001;                     // negotiated AEAD (registry id; 0x0001 = AES-256-GCM)
    uint16_t kdf = 0x0001;                        // negotiated KDF (registry id; used again for re-keys)
    std::array<uint8_t, 4> send_iv{}, recv_iv{};  // fixed nonce prefix per direction
};
}  // namespace qvpn::session
