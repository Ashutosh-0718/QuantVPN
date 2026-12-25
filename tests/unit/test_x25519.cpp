#include "common/error.hpp"
#include "crypto/kem/x25519_kex.hpp"
#include "crypto/symmetric/key_utils.hpp"
#include "test_helpers/check.hpp"
using namespace qvpn::crypto;
int main() {
    // RFC 7748 section 5.2, first test vector
    auto out = ComputeX25519SharedSecret(
        HexToBytes("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
        HexToBytes("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"));
    CHECK(BytesToHex(out) == "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
    // RFC 7748 section 6.1 (Alice/Bob)
    auto ap = HexToBytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    auto bp = HexToBytes("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    CHECK(BytesToHex(ComputeX25519SharedSecret(ap, bp)) == "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    // random keypairs agree
    auto k1 = GenerateX25519KeyPair(), k2 = GenerateX25519KeyPair();
    CHECK(k1.public_key.size() == 32 && k1.private_key.size() == 32);
    CHECK(k1.public_key != k2.public_key);
    CHECK(ComputeX25519SharedSecret(k1.private_key, k2.public_key) == ComputeX25519SharedSecret(k2.private_key, k1.public_key));
    // low-order point (all zeros) must be rejected
    CHECK_THROWS(ComputeX25519SharedSecret(k1.private_key, std::vector<uint8_t>(32, 0)), qvpn::CryptoError);
    CHECK_THROWS(ComputeX25519SharedSecret(std::vector<uint8_t>(31), k2.public_key), qvpn::CryptoError);
    CHECK_THROWS(ComputeX25519SharedSecret(k1.private_key, std::vector<uint8_t>(33)), qvpn::CryptoError);
    TEST_PASS("x25519");
}
