#include "common/error.hpp"
#include "crypto/kdf/key_schedule.hpp"
#include "crypto/symmetric/key_utils.hpp"
#include "test_helpers/check.hpp"
using namespace qvpn::crypto;
using Bytes = std::vector<uint8_t>;
static bool Same(const KeyBlock& a, const KeyBlock& b) {
    return a.c2s_key == b.c2s_key && a.s2c_key == b.s2c_key && a.c2s_iv == b.c2s_iv && a.s2c_iv == b.s2c_iv &&
           a.c2s_finished == b.c2s_finished && a.s2c_finished == b.s2c_finished;
}
static bool AnyEqual(const KeyBlock& a, const KeyBlock& b) {
    return a.c2s_key == b.c2s_key || a.s2c_key == b.s2c_key || a.c2s_iv == b.c2s_iv || a.s2c_iv == b.s2c_iv ||
           a.c2s_finished == b.c2s_finished || a.s2c_finished == b.s2c_finished;
}
int main() {
    Bytes ml = GenerateRandomBytes(32), x = GenerateRandomBytes(32), th = GenerateRandomBytes(48);
    auto kb = DeriveKeyBlock(3, ml, x, th);
    CHECK(kb.c2s_key.size() == 32 && kb.s2c_key.size() == 32 && kb.c2s_iv.size() == 4 && kb.s2c_iv.size() == 4);
    CHECK(kb.c2s_finished.size() == 48 && kb.s2c_finished.size() == 48);
    CHECK(Same(kb, DeriveKeyBlock(3, ml, x, th)));              // deterministic
    // domain separation: directions and purposes never share material
    CHECK(kb.c2s_key != kb.s2c_key && kb.c2s_iv != kb.s2c_iv && kb.c2s_finished != kb.s2c_finished);
    CHECK(kb.c2s_key != Bytes(kb.c2s_finished.begin(), kb.c2s_finished.begin() + 32));
    // every input changes every output
    Bytes th2 = th; th2[5] ^= 1;
    CHECK(!AnyEqual(kb, DeriveKeyBlock(3, ml, x, th2)));
    Bytes ml2 = ml; ml2[0] ^= 1;
    CHECK(!AnyEqual(kb, DeriveKeyBlock(3, ml2, x, th)));
    Bytes x2 = x; x2[0] ^= 1;
    CHECK(!AnyEqual(kb, DeriveKeyBlock(3, ml, x2, th)));
    CHECK(!AnyEqual(kb, DeriveKeyBlock(2, ml, x, th)));        // negotiated mode id is bound in
    // pqc-only (no X25519 secret) differs from hybrid even with the same ML-KEM secret
    auto pqc = DeriveKeyBlock(2, ml, {}, th);
    CHECK(!AnyEqual(kb, pqc));
    CHECK(pqc.c2s_key.size() == 32);
    // validation
    CHECK_THROWS(DeriveKeyBlock(3, Bytes(31), x, th), qvpn::CryptoError);
    CHECK_THROWS(DeriveKeyBlock(3, ml, Bytes(16), th), qvpn::CryptoError);
    CHECK_THROWS(DeriveKeyBlock(3, ml, x, Bytes(47)), qvpn::CryptoError);
    CHECK(kb.rekey_secret.size() == 48);
    CHECK(kb.rekey_secret != kb.c2s_finished && kb.rekey_secret != kb.s2c_finished);
    // ---- re-key schedule ----
    Bytes old = kb.rekey_secret;
    auto rk = DeriveRekeyBlock(old, 3, 1, ml, x, th);
    CHECK(rk.c2s_key.size() == 32 && rk.c2s_iv.size() == 4 && rk.c2s_finished.size() == 48 && rk.rekey_secret.size() == 48);
    CHECK(Same(rk, DeriveRekeyBlock(old, 3, 1, ml, x, th)));          // deterministic
    CHECK(!AnyEqual(kb, rk));                                          // never collides with the handshake schedule
    CHECK(rk.c2s_key != rk.s2c_key && rk.rekey_secret != kb.rekey_secret);
    Bytes old2 = old; old2[0] ^= 1;
    CHECK(!AnyEqual(rk, DeriveRekeyBlock(old2, 3, 1, ml, x, th)));     // the previous epoch's secret is mixed in
    CHECK(!AnyEqual(rk, DeriveRekeyBlock(old, 3, 2, ml, x, th)));      // epoch number is bound in
    CHECK(!AnyEqual(rk, DeriveRekeyBlock(old, 2, 1, ml, x, th)));      // mode is bound in
    CHECK(!AnyEqual(rk, DeriveRekeyBlock(old, 3, 1, ml, x, th2)));     // transcript is bound in
    CHECK(!AnyEqual(rk, DeriveRekeyBlock(old, 3, 1, ml2, x, th)));     // fresh KEM secret matters
    CHECK(!AnyEqual(rk, DeriveRekeyBlock(old, 3, 1, ml, x2, th)));     // fresh X25519 secret matters
    CHECK(!AnyEqual(rk, DeriveRekeyBlock(old, 2, 1, ml, {}, th)));
    // chaining: epoch 2 derived from epoch 1's secret differs from anything derivable without it
    auto rk2 = DeriveRekeyBlock(rk.rekey_secret, 3, 2, ml, x, th);
    CHECK(!AnyEqual(rk, rk2));
    CHECK_THROWS(DeriveRekeyBlock(Bytes(47), 3, 1, ml, x, th), qvpn::CryptoError);
    CHECK_THROWS(DeriveRekeyBlock(old, 3, 1, Bytes(31), x, th), qvpn::CryptoError);
    CHECK_THROWS(DeriveRekeyBlock(old, 3, 1, ml, Bytes(16), th), qvpn::CryptoError);
    CHECK_THROWS(DeriveRekeyBlock(old, 3, 1, ml, x, Bytes(47)), qvpn::CryptoError);
    ZeroizeKeyBlock(kb);
    for (auto b : kb.c2s_key) CHECK(b == 0);
    for (auto b : kb.rekey_secret) CHECK(b == 0);
    TEST_PASS("key_schedule");
}
