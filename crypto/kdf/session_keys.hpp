// crypto/kdf/session_keys.hpp — directional AES-256 keys from a raw shared secret (Phases 5-7).
#pragma once
#include <cstdint>
#include <vector>
namespace qvpn::crypto {
struct SessionKeys { std::vector<uint8_t> client_to_server_key; std::vector<uint8_t> server_to_client_key; };
SessionKeys DeriveSessionKeys(const std::vector<uint8_t>& raw_shared_secret);
}  // namespace qvpn::crypto
