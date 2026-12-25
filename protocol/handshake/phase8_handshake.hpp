// Phase 8 handshake wire format (LIVE, provisional until Phase 9).
//   ClientHello   : "qvpn-p8-hello"  || client X25519 pub (32)                        = 45 bytes
//   ServerHello   : "qvpn-p8-pubkey" || server X25519 pub (32) || ML-KEM-768 pub (1184) || ML-DSA-65 sig (3309)
//   ClientResponse: "qvpn-p8-ct"     || ML-KEM-768 ciphertext (1088)
// The signature covers  server_x25519_pub || ml_kem_pub  with context P8ServerAuthContext().
// NOT yet: negotiation, transcript binding of the client key, replay/downgrade protection, client auth.
#pragma once
#include <cstdint>
#include <optional>
#include <vector>
namespace qvpn::protocol {
constexpr size_t kP8X25519PublicKeyWireSize = 32, kP8MlKem768PublicKeyWireSize = 1184,
                 kP8MlKem768CiphertextWireSize = 1088, kP8MlDsa65SignatureWireSize = 3309;
constexpr size_t kP8ClientHelloSize = 13 + 32;
constexpr size_t kP8ServerHelloSize = 14 + 32 + 1184 + 3309;
constexpr size_t kP8ClientResponseSize = 10 + 1088;
struct P8ServerHelloFields {
    std::vector<uint8_t> server_x25519_public_key;
    std::vector<uint8_t> ml_kem_public_key;
    std::vector<uint8_t> ml_dsa_signature;
};
const std::vector<uint8_t>& P8ServerAuthContext();
std::vector<uint8_t> BuildP8ClientHello(const std::vector<uint8_t>& client_x25519_public_key);
std::optional<std::vector<uint8_t>> ParseP8ClientHello(const std::vector<uint8_t>& msg);
std::vector<uint8_t> BuildP8ServerHello(const std::vector<uint8_t>& server_x25519_public_key,
                                        const std::vector<uint8_t>& ml_kem_public_key,
                                        const std::vector<uint8_t>& ml_dsa_signature);
std::optional<P8ServerHelloFields> ParseP8ServerHello(const std::vector<uint8_t>& msg);
std::vector<uint8_t> BuildP8ClientResponse(const std::vector<uint8_t>& ml_kem_ciphertext);
std::optional<std::vector<uint8_t>> ParseP8ClientResponse(const std::vector<uint8_t>& msg);
}  // namespace qvpn::protocol
