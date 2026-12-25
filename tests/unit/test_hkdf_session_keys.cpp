#include <string>
#include "common/error.hpp"
#include "crypto/kdf/hkdf.hpp"
#include "crypto/kdf/session_keys.hpp"
#include "crypto/symmetric/key_utils.hpp"
#include "test_helpers/check.hpp"
using namespace qvpn::crypto;
int main() {
    std::vector<uint8_t> ikm, salt;
    for (int i = 0x0b; i <= 0x2a; ++i) ikm.push_back(static_cast<uint8_t>(i));
    for (int i = 0; i <= 0x0f; ++i) salt.push_back(static_cast<uint8_t>(i));
    std::string info = "quantum-safe-vpn-test-info";
    auto okm = HkdfSha384(ikm, salt, {info.begin(), info.end()}, 42);
    CHECK(BytesToHex(okm) == "c88d828f79735b109def63b451d503418995f53c2e4aefc292afe807edcf561c70a9d2680ef5a36299e9");
    CHECK(HkdfSha384(ikm, salt, {info.begin(), info.end()}, 32) == std::vector<uint8_t>(okm.begin(), okm.begin() + 32));
    CHECK_THROWS(HkdfSha384({}, salt, {}, 32), qvpn::CryptoError);
    CHECK_THROWS(HkdfSha384(ikm, salt, {}, 0), qvpn::CryptoError);
    CHECK_THROWS(HkdfSha384(ikm, salt, {}, 255 * 48 + 1), qvpn::CryptoError);
    // session keys
    auto secret = GenerateRandomBytes(32);
    auto k = DeriveSessionKeys(secret);
    CHECK(k.client_to_server_key.size() == 32 && k.server_to_client_key.size() == 32);
    CHECK(k.client_to_server_key != k.server_to_client_key);  // directions never share a key
    CHECK(DeriveSessionKeys(secret).client_to_server_key == k.client_to_server_key);
    auto other = GenerateRandomBytes(32);
    CHECK(DeriveSessionKeys(other).client_to_server_key != k.client_to_server_key);
    CHECK(k.client_to_server_key != secret);  // raw secret is never used directly
    TEST_PASS("hkdf_session_keys");
}
