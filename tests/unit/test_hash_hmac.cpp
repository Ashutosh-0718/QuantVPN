#include <string>
#include "crypto/hash/hash.hpp"
#include "crypto/symmetric/key_utils.hpp"
#include "test_helpers/check.hpp"
using namespace qvpn::crypto;
static std::vector<uint8_t> S(const std::string& s) { return {s.begin(), s.end()}; }
int main() {
    // FIPS 180-4 / NIST examples
    CHECK(BytesToHex(Sha384(S("abc"))) == "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7");
    CHECK(BytesToHex(Sha384({})) == "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b");
    // RFC 4231 test cases 1 and 2
    CHECK(BytesToHex(HmacSha384(std::vector<uint8_t>(20, 0x0b), S("Hi There"))) ==
          "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6");
    CHECK(BytesToHex(HmacSha384(S("Jefe"), S("what do ya want for nothing?"))) ==
          "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649");
    // the MAC depends on the key and on every message byte
    auto k = GenerateRandomBytes(48), m = GenerateRandomBytes(100);
    auto t = HmacSha384(k, m);
    CHECK(t.size() == 48 && HmacSha384(k, m) == t);
    auto k2 = k; k2[0] ^= 1; CHECK(HmacSha384(k2, m) != t);
    auto m2 = m; m2[99] ^= 1; CHECK(HmacSha384(k, m2) != t);
    // constant-time compare
    CHECK(ConstantTimeEquals(t, t));
    auto t2 = t; t2[47] ^= 1;
    CHECK(!ConstantTimeEquals(t, t2));
    CHECK(!ConstantTimeEquals(t, std::vector<uint8_t>(t.begin(), t.end() - 1)));
    CHECK(ConstantTimeEquals({}, {}));
    TEST_PASS("hash_hmac");
}
