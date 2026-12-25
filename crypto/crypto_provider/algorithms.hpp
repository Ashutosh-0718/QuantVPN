// crypto/crypto_provider/algorithms.hpp - the algorithm registry (Phase 13 crypto-agility layer).
//
// ONE place that knows which algorithms exist, their wire identifiers, names, parameter sizes and security category.
// The protocol and session layers never mention a concrete algorithm: they hold identifiers and ask the registry for
// sizes, and call the generic MlKem / MlDsa / Aead / Hkdf operations. Adding an algorithm means: a registry row, a
// wrapper for the primitive, KATs, and tests - no change to the handshake state machines.
//
// Wire identifiers (u16, never reused):
//   KEM/key-exchange modes: see protocol/negotiation/suites.hpp (they combine a KEM level with "plus X25519?")
//   signatures : 0x0001 ML-DSA-65   0x0002 SLH-DSA (RESERVED, not implemented)   0x0003 ML-DSA-44   0x0004 ML-DSA-87
//   ciphers    : 0x0001 AES-256-GCM   0x0002 ChaCha20-Poly1305
//   KDFs       : 0x0001 HKDF-SHA-384  0x0002 HKDF-SHA-512
#pragma once
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>
namespace qvpn::crypto {

// ---- KEM ----
enum class MlKemLevel { k512, k768, k1024 };
struct KemInfo {
    MlKemLevel level; const char* name; const char* oqs_name; int nist_category;
    size_t public_key, secret_key, ciphertext, shared_secret;     // FIPS 203 sizes (verified against liboqs at run time)
};
const KemInfo& GetKemInfo(MlKemLevel level);

// ---- signatures ----
constexpr uint16_t kSigMlDsa65Id = 0x0001, kSigSlhDsaReservedId = 0x0002, kSigMlDsa44Id = 0x0003, kSigMlDsa87Id = 0x0004;
enum class MlDsaLevel { k44, k65, k87 };
struct SigInfo {
    uint16_t id; MlDsaLevel level; const char* name; const char* oqs_name; int nist_category;
    size_t public_key, secret_key, signature;                      // FIPS 204 sizes (verified against liboqs at run time)
};
const SigInfo& GetSigInfo(MlDsaLevel level);
std::optional<SigInfo> FindSigById(uint16_t id);                    // nullopt for unknown AND for the reserved SLH-DSA id
std::optional<SigInfo> FindSigByPublicKeySize(size_t n);           // the algorithm a pinned/loaded public key belongs to
std::optional<SigInfo> FindSigBySecretKeySize(size_t n);
std::optional<SigInfo> FindSigByName(const std::string& name);     // "ml-dsa-44|65|87"; throws ConfigError for slh-dsa* (explained)

// ---- AEAD ----
constexpr uint16_t kCipherAes256GcmId = 0x0001, kCipherChaCha20Poly1305Id = 0x0002;
struct CipherInfo { uint16_t id; const char* name; size_t key_size, nonce_size, tag_size; };
std::optional<CipherInfo> FindCipher(uint16_t id);
std::optional<CipherInfo> FindCipherByName(const std::string& name);

// ---- KDF ----
constexpr uint16_t kKdfHkdfSha384Id = 0x0001, kKdfHkdfSha512Id = 0x0002;
struct KdfInfo { uint16_t id; const char* name; const char* digest; size_t digest_size; };
std::optional<KdfInfo> FindKdf(uint16_t id);
std::optional<KdfInfo> FindKdfByName(const std::string& name);

// Comma-separated, preference-ordered lists ("aes-256-gcm,chacha20-poly1305"). Unknown names throw ConfigError
// (a typo must never silently weaken or change the configuration); 1..8 entries; duplicates rejected.
std::vector<uint16_t> ParseCipherList(const std::string& csv);
std::vector<uint16_t> ParseKdfList(const std::string& csv);
}  // namespace qvpn::crypto
