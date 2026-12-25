#include <array>
#include <string>
#include "common/error.hpp"
#include "crypto/symmetric/aes_gcm.hpp"
#include "crypto/symmetric/key_utils.hpp"
#include "test_helpers/check.hpp"
using namespace qvpn::crypto;
static std::vector<uint8_t> S(const std::string& s) { return {s.begin(), s.end()}; }
int main() {
    std::vector<uint8_t> key(32);
    for (int i = 0; i < 32; ++i) key[i] = static_cast<uint8_t>(i);
    std::array<uint8_t, 12> nonce{};
    for (int i = 0; i < 12; ++i) nonce[i] = static_cast<uint8_t>(0xa0 + i);
    auto aad = S("quantum-safe-vpn-test-aad");
    auto pt = S("The quick brown fox jumps over the lazy dog");
    AesGcm g(key);
    auto out = g.Encrypt(nonce, pt, aad);
    // Known answer generated independently of this code base.
    CHECK(BytesToHex(out) ==
          "b270190d34be6bdc0945e5a1680daefe16c32130f8c22f1cef2e49f01ad95575ba136793ce582a1d3bf363"
          "38eaeac624c4ccb3c5aff8260dddb947");
    CHECK(out.size() == pt.size() + kGcmTagSize);
    CHECK(g.Decrypt(nonce, out, aad) == pt);
    // tamper: every single byte position (ciphertext and tag) must be detected
    for (size_t i = 0; i < out.size(); ++i) {
        auto bad = out; bad[i] ^= 0x01;
        CHECK_THROWS(g.Decrypt(nonce, bad, aad), qvpn::CryptoError);
    }
    CHECK_THROWS(g.Decrypt(nonce, out, S("other-aad")), qvpn::CryptoError);
    auto n2 = nonce; n2[0] ^= 1;
    CHECK_THROWS(g.Decrypt(n2, out, aad), qvpn::CryptoError);
    auto k2 = key; k2[0] ^= 1;
    CHECK_THROWS(AesGcm(k2).Decrypt(nonce, out, aad), qvpn::CryptoError);
    CHECK_THROWS(g.Decrypt(nonce, std::vector<uint8_t>(5), aad), qvpn::CryptoError);
    CHECK_THROWS(AesGcm(std::vector<uint8_t>(16)), qvpn::CryptoError);
    // empty plaintext is legal (tag only)
    auto e = g.Encrypt(nonce, {}, aad);
    CHECK(e.size() == kGcmTagSize && g.Decrypt(nonce, e, aad).empty());
    TEST_PASS("aes_gcm");
}
