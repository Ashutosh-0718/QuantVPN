#include "crypto/kdf/session_keys.hpp"
#include <cstring>
#include <string>
#include "crypto/kdf/hkdf.hpp"
namespace qvpn::crypto {
namespace {
std::vector<uint8_t> B(const char* s) { return std::vector<uint8_t>(s, s + std::strlen(s)); }
}
SessionKeys DeriveSessionKeys(const std::vector<uint8_t>& raw) {
    auto salt = B("qvpn-phase5-hkdf-salt-v1");
    return SessionKeys{HkdfSha384(raw, salt, B("qvpn-phase5-c2s-v1"), 32),
                       HkdfSha384(raw, salt, B("qvpn-phase5-s2c-v1"), 32)};
}
}  // namespace qvpn::crypto
