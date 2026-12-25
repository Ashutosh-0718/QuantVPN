#include "common/error.hpp"
#include "crypto/kem/ml_kem.hpp"
#include "test_helpers/check.hpp"
using namespace qvpn::crypto;
int main() {
    auto kp = MlKem768::GenerateKeyPair();
    CHECK(kp.public_key.size() == kMlKem768PublicKeySize && kp.secret_key.size() == kMlKem768SecretKeySize);
    auto enc = MlKem768::Encapsulate(kp.public_key);
    CHECK(enc.ciphertext.size() == kMlKem768CiphertextSize && enc.shared_secret.size() == kMlKem768SharedSecretSize);
    CHECK(MlKem768::Decapsulate(kp.secret_key, enc.ciphertext) == enc.shared_secret);
    // fresh randomness every time
    auto enc2 = MlKem768::Encapsulate(kp.public_key);
    CHECK(enc2.ciphertext != enc.ciphertext && enc2.shared_secret != enc.shared_secret);
    // FIPS 203 implicit rejection: a tampered ciphertext does NOT throw; it yields a different,
    // pseudorandom secret (so the two sides simply fail to agree on keys).
    auto bad = enc.ciphertext; bad[7] ^= 0x01;
    auto ss_bad = MlKem768::Decapsulate(kp.secret_key, bad);
    CHECK(ss_bad.size() == 32 && ss_bad != enc.shared_secret);
    // wrong secret key also rejects implicitly
    auto kp2 = MlKem768::GenerateKeyPair();
    CHECK(MlKem768::Decapsulate(kp2.secret_key, enc.ciphertext) != enc.shared_secret);
    // size validation
    CHECK_THROWS(MlKem768::Encapsulate(std::vector<uint8_t>(10)), qvpn::CryptoError);
    CHECK_THROWS(MlKem768::Decapsulate(std::vector<uint8_t>(10), enc.ciphertext), qvpn::CryptoError);
    CHECK_THROWS(MlKem768::Decapsulate(kp.secret_key, std::vector<uint8_t>(10)), qvpn::CryptoError);
    TEST_PASS("ml_kem");
}
