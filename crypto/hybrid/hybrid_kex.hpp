// crypto/hybrid/hybrid_kex.hpp — Phase 8 hybrid combiner: X25519 + ML-KEM-768 -> HKDF-SHA-384 -> session keys.
//
// Design (mirrors the concatenation combiner of X25519MLKEM768, RFC 9954-style):
//   ikm  = ml_kem_ss || x25519_ss            (ML-KEM first; the combined secret is secure if EITHER is)
//   info = label || ml_kem_pub || ml_kem_ct || client_x25519_pub || server_x25519_pub
// Binding the public values and the ciphertext into the HKDF info makes the keys depend on the exact
// exchanged values, so the combiner stays safe even though X25519 is not ciphertext-binding on its own.
// Full transcript binding / negotiation arrives in Phase 9.
#pragma once
#include <cstdint>
#include <vector>
#include "crypto/kdf/session_keys.hpp"
namespace qvpn::crypto {
struct HybridHandshakeContext {
    std::vector<uint8_t> ml_kem_public_key;
    std::vector<uint8_t> ml_kem_ciphertext;
    std::vector<uint8_t> client_x25519_public_key;
    std::vector<uint8_t> server_x25519_public_key;
};
SessionKeys DeriveHybridSessionKeys(const std::vector<uint8_t>& ml_kem_shared_secret,
                                    const std::vector<uint8_t>& x25519_shared_secret,
                                    const HybridHandshakeContext& context);
}  // namespace qvpn::crypto
