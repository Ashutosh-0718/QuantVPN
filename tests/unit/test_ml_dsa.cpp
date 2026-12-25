#include <string>
#include "common/error.hpp"
#include "crypto/signatures/ml_dsa.hpp"
#include "test_helpers/check.hpp"
using namespace qvpn::crypto;
static std::vector<uint8_t> S(const std::string& s) { return {s.begin(), s.end()}; }
int main() {
    auto kp = MlDsa65::GenerateKeyPair();
    CHECK(kp.public_key.size() == kMlDsa65PublicKeySize && kp.secret_key.size() == kMlDsa65SecretKeySize);
    auto msg = S("message to authenticate"), ctx = S("ctx-A");
    auto sig = MlDsa65::Sign(kp.secret_key, msg, ctx);
    CHECK(sig.size() == kMlDsa65SignatureSize);
    CHECK(MlDsa65::Verify(kp.public_key, msg, ctx, sig));
    // modified message / context / signature / key all rejected (false, not a throw)
    auto m2 = msg; m2[0] ^= 1;
    CHECK(!MlDsa65::Verify(kp.public_key, m2, ctx, sig));
    CHECK(!MlDsa65::Verify(kp.public_key, msg, S("ctx-B"), sig));
    for (size_t i : {size_t(0), size_t(100), sig.size() - 1}) {
        auto s2 = sig; s2[i] ^= 1;
        CHECK(!MlDsa65::Verify(kp.public_key, msg, ctx, s2));
    }
    CHECK(!MlDsa65::Verify(kp.public_key, msg, ctx, std::vector<uint8_t>(sig.begin(), sig.end() - 1)));
    CHECK(!MlDsa65::Verify(kp.public_key, msg, ctx, {}));
    auto other = MlDsa65::GenerateKeyPair();
    CHECK(!MlDsa65::Verify(other.public_key, msg, ctx, sig));
    // validation errors
    CHECK_THROWS(MlDsa65::Verify(std::vector<uint8_t>(10), msg, ctx, sig), qvpn::CryptoError);
    CHECK_THROWS(MlDsa65::Sign(std::vector<uint8_t>(10), msg, ctx), qvpn::CryptoError);
    CHECK_THROWS(MlDsa65::Sign(kp.secret_key, msg, std::vector<uint8_t>(256)), qvpn::CryptoError);
    TEST_PASS("ml_dsa");
}
