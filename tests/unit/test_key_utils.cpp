#include "common/error.hpp"
#include "crypto/symmetric/key_utils.hpp"
#include "test_helpers/check.hpp"
using namespace qvpn::crypto;
int main() {
    auto a = GenerateRandomBytes(32), b = GenerateRandomBytes(32);
    CHECK(a.size() == 32 && a != b);
    CHECK(GenerateRandomBytes(0).empty());
    CHECK(BytesToHex({0x00, 0xff, 0x1a}) == "00ff1a");
    CHECK((HexToBytes("00FF1a") == std::vector<uint8_t>{0x00, 0xff, 0x1a}));
    CHECK(HexToBytes(BytesToHex(a)) == a);
    CHECK_THROWS(HexToBytes("abc"), qvpn::CryptoError);
    CHECK_THROWS(HexToBytes("zz"), qvpn::CryptoError);
    std::vector<uint8_t> s{1, 2, 3, 4};
    SecureZero(s);
    for (auto x : s) CHECK(x == 0);
    TEST_PASS("key_utils");
}
