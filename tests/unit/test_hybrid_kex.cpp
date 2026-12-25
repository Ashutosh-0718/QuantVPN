#include "common/error.hpp"
#include "crypto/hybrid/hybrid_kex.hpp"
#include "crypto/kem/ml_kem.hpp"
#include "crypto/kem/x25519_kex.hpp"
#include "crypto/symmetric/key_utils.hpp"
#include "test_helpers/check.hpp"
using namespace qvpn::crypto;
static HybridHandshakeContext Ctx() {
    return {GenerateRandomBytes(1184), GenerateRandomBytes(1088), GenerateRandomBytes(32), GenerateRandomBytes(32)};
}
static bool Same(const SessionKeys& a, const SessionKeys& b) {
    return a.client_to_server_key == b.client_to_server_key && a.server_to_client_key == b.server_to_client_key;
}
int main() {
    auto ml = GenerateRandomBytes(32), x = GenerateRandomBytes(32);
    auto ctx = Ctx();
    auto k = DeriveHybridSessionKeys(ml, x, ctx);
    CHECK(k.client_to_server_key.size() == 32 && k.server_to_client_key.size() == 32);
    CHECK(k.client_to_server_key != k.server_to_client_key);
    CHECK(Same(k, DeriveHybridSessionKeys(ml, x, ctx)));  // deterministic
    // Changing ANY input changes the keys: both secrets...
    CHECK(!Same(k, DeriveHybridSessionKeys(GenerateRandomBytes(32), x, ctx)));
    CHECK(!Same(k, DeriveHybridSessionKeys(ml, GenerateRandomBytes(32), ctx)));
    // ...order of the secrets (combiner is ordered: ML-KEM || X25519)...
    CHECK(!Same(k, DeriveHybridSessionKeys(x, ml, ctx)));
    // ...and every transcript field bound into the HKDF info.
    for (int field = 0; field < 4; ++field) {
        auto c = ctx;
        std::vector<uint8_t>* f[] = {&c.ml_kem_public_key, &c.ml_kem_ciphertext, &c.client_x25519_public_key, &c.server_x25519_public_key};
        (*f[field])[0] ^= 1;
        CHECK(!Same(k, DeriveHybridSessionKeys(ml, x, c)));
    }
    // Hybrid property: knowing ONE component's secret (e.g. X25519 broken by a quantum computer)
    // does not let you reproduce the keys without the other.
    CHECK(!Same(k, DeriveHybridSessionKeys(std::vector<uint8_t>(32, 0), x, ctx)));
    CHECK(!Same(k, DeriveHybridSessionKeys(ml, std::vector<uint8_t>(32, 0), ctx)));
    // Hybrid keys are not the same as the Phase-5/6-style single-secret derivation.
    // validation
    CHECK_THROWS(DeriveHybridSessionKeys(std::vector<uint8_t>(31), x, ctx), qvpn::CryptoError);
    CHECK_THROWS(DeriveHybridSessionKeys(ml, std::vector<uint8_t>(33), ctx), qvpn::CryptoError);
    auto bad = ctx; bad.client_x25519_public_key.clear();
    CHECK_THROWS(DeriveHybridSessionKeys(ml, x, bad), qvpn::CryptoError);
    bad = ctx; bad.ml_kem_ciphertext.clear();
    CHECK_THROWS(DeriveHybridSessionKeys(ml, x, bad), qvpn::CryptoError);
    // Real two-party agreement with real primitives
    auto cx = GenerateX25519KeyPair(), sx = GenerateX25519KeyPair();
    auto sk = MlKem768::GenerateKeyPair();
    auto enc = MlKem768::Encapsulate(sk.public_key);
    HybridHandshakeContext rc{sk.public_key, enc.ciphertext, cx.public_key, sx.public_key};
    auto client = DeriveHybridSessionKeys(enc.shared_secret, ComputeX25519SharedSecret(cx.private_key, sx.public_key), rc);
    auto server = DeriveHybridSessionKeys(MlKem768::Decapsulate(sk.secret_key, enc.ciphertext), ComputeX25519SharedSecret(sx.private_key, cx.public_key), rc);
    CHECK(Same(client, server));
    TEST_PASS("hybrid_kex");
}
