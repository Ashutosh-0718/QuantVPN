// protocol/negotiation/suites.hpp - algorithm identifiers and the selection rule.
//
// Downgrade protection does NOT live here: selection is only a convenience. What stops a
// man-in-the-middle from forcing a weaker choice is that the server signs a hash of the whole
// transcript INCLUDING the client's offered list as the client sent it (see handshake.cpp).
#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <vector>
#include "crypto/crypto_provider/algorithms.hpp"
namespace qvpn::protocol {
// A key-exchange mode = a KEM security level, with or without X25519 next to it. Classical-only is never negotiable.
enum class KexMode : uint16_t {
    kX25519 = 0x0001,               // known ID, deliberately NOT implemented/accepted: classical-only is never negotiated
    kMlKem768 = 0x0002,             // post-quantum only, NIST category 3
    kHybridX25519MlKem768 = 0x0003, // X25519 + ML-KEM-768 (recommended default)
    kMlKem512 = 0x0004,             // category 1: smallest, weakest PQ level; only ever used if BOTH sides list it explicitly
    kMlKem1024 = 0x0005,            // category 5
    kHybridX25519MlKem512 = 0x0006,
    kHybridX25519MlKem1024 = 0x0007
};
constexpr uint16_t kSigMlDsa65 = crypto::kSigMlDsa65Id;       // 0x0002 is reserved for SLH-DSA and is NOT implemented
constexpr uint16_t kCipherAes256Gcm = crypto::kCipherAes256GcmId;
constexpr uint16_t kKdfHkdfSha384 = crypto::kKdfHkdfSha384Id;
constexpr size_t kMaxListEntries = 8;

bool IsSupportedKexMode(uint16_t id);
bool KexModeUsesX25519(uint16_t id);
crypto::MlKemLevel KexModeKemLevel(uint16_t id);   // only for supported ids (throws otherwise)
std::string KexModeName(uint16_t id);
// "hybrid"(=hybrid-768), "pqc"(=pqc-768), "hybrid-512|768|1024", "pqc-512|768|1024" (comma separated, preference order). Throws ConfigError on anything else,
// including classical-only names, so a typo can never silently weaken the configuration.
std::vector<KexMode> ParseKexModeList(const std::string& csv);
// First mode in the SERVER's preference order that the client offered; nullopt if none.
// Generic "first entry of the server's preference list that the client also offered" for ciphers / KDFs.
std::optional<uint16_t> SelectFirstCommon(const std::vector<uint16_t>& server_preference, const std::vector<uint16_t>& client_offer);
std::optional<KexMode> SelectKexMode(const std::vector<KexMode>& server_preference, const std::vector<uint16_t>& client_offer);
}  // namespace qvpn::protocol
