// crypto/kdf/key_schedule.hpp - Phase 9 key schedule.
//
//   IKM  = ML-KEM secret || X25519 secret     (hybrid)      or   ML-KEM secret   (pqc-only)
//   each output = HKDF-SHA-384(IKM, salt, label || mode_id || transcript_hash, len)
//
// The transcript hash covers the ENTIRE handshake up to and including the client's ML-KEM
// ciphertext (both hellos with the offered/selected algorithms, randoms, session id, all public
// keys, the server signature), so the keys are bound to everything that was negotiated.
#pragma once
#include <cstdint>
#include <vector>
namespace qvpn::crypto {
struct KeyBlock {
    std::vector<uint8_t> c2s_key, s2c_key;            // 32 bytes each: AES-256-GCM keys
    std::vector<uint8_t> c2s_iv, s2c_iv;              // 4 bytes each: fixed nonce prefix
    std::vector<uint8_t> c2s_finished, s2c_finished;  // 48 bytes each: handshake-confirmation MAC keys
    std::vector<uint8_t> rekey_secret;                // 48 bytes: chains into the next re-key
};
// x25519_secret must be empty for pqc-only mode, otherwise exactly 32 bytes.
KeyBlock DeriveKeyBlock(uint16_t kex_mode_id, const std::vector<uint8_t>& ml_kem_secret,
                        const std::vector<uint8_t>& x25519_secret, const std::vector<uint8_t>& transcript_hash,
                        uint16_t kdf_id = 0x0001);   // negotiated KDF (registry id); default HKDF-SHA-384
// Re-key: IKM = old_rekey_secret || ML-KEM secret [|| X25519 secret]. Mixing the OLD secret means the new keys
// are authenticated by (and only derivable with) the current session; the fresh KEM/DH secrets mean that
// compromising one epoch's keys later does not reveal the keys of other epochs (forward secrecy).
KeyBlock DeriveRekeyBlock(const std::vector<uint8_t>& old_rekey_secret, uint16_t kex_mode_id, uint16_t new_epoch,
                          const std::vector<uint8_t>& ml_kem_secret, const std::vector<uint8_t>& x25519_secret,
                          const std::vector<uint8_t>& transcript_hash, uint16_t kdf_id = 0x0001);
void ZeroizeKeyBlock(KeyBlock& kb);
}  // namespace qvpn::crypto
