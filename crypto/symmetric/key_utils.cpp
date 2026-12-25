#include "crypto/symmetric/key_utils.hpp"
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include "common/error.hpp"
namespace qvpn::crypto {
std::vector<uint8_t> GenerateRandomBytes(size_t n) {
    std::vector<uint8_t> out(n);
    if (n == 0) return out;
    if (RAND_bytes(out.data(), static_cast<int>(n)) != 1) throw qvpn::CryptoError("RAND_bytes failed");
    return out;
}
namespace {
int Nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
}  // namespace
std::vector<uint8_t> HexToBytes(const std::string& hex) {
    if (hex.size() % 2 != 0) throw qvpn::CryptoError("hex string has odd length");
    std::vector<uint8_t> out; out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        int hi = Nibble(hex[i]), lo = Nibble(hex[i + 1]);
        if (hi < 0 || lo < 0) throw qvpn::CryptoError("hex string contains a non-hex character");
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return out;
}
std::string BytesToHex(const std::vector<uint8_t>& b) {
    static const char* d = "0123456789abcdef"; std::string s; s.reserve(b.size() * 2);
    for (uint8_t x : b) { s.push_back(d[x >> 4]); s.push_back(d[x & 15]); }
    return s;
}
void SecureZero(std::vector<uint8_t>& v) { if (!v.empty()) OPENSSL_cleanse(v.data(), v.size()); }
}  // namespace qvpn::crypto
