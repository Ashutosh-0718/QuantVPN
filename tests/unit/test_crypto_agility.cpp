// Phase 13: algorithm registry, generic ML-KEM / ML-DSA / AEAD / HKDF.
// Known-answer vectors were computed independently (RFC 8439 section 2.8.2; HKDF-SHA-384/512 via Python hmac/hashlib).
#include <array>
#include <string>
#include "common/error.hpp"
#include "crypto/crypto_provider/algorithms.hpp"
#include "crypto/kdf/hkdf.hpp"
#include "crypto/kem/ml_kem.hpp"
#include "crypto/signatures/ml_dsa.hpp"
#include "crypto/symmetric/aead.hpp"
#include "crypto/symmetric/key_utils.hpp"
#include "test_helpers/check.hpp"
using namespace qvpn;
using namespace qvpn::crypto;
using Bytes = std::vector<uint8_t>;
static Bytes Hex(const std::string& h) { return HexToBytes(h); }

int main() {
    // ---- registry sizes (FIPS 203 / FIPS 204) and consistency with liboqs
    struct K { MlKemLevel l; size_t pk, sk, ct; };
    for (K k : {K{MlKemLevel::k512, 800, 1632, 768}, K{MlKemLevel::k768, 1184, 2400, 1088}, K{MlKemLevel::k1024, 1568, 3168, 1568}}) {
        auto i = GetKemInfo(k.l);
        CHECK(i.public_key == k.pk && i.secret_key == k.sk && i.ciphertext == k.ct && i.shared_secret == 32);
        auto kp = MlKem::GenerateKeyPair(k.l);
        CHECK(kp.public_key.size() == k.pk && kp.secret_key.size() == k.sk);
        auto e = MlKem::Encapsulate(k.l, kp.public_key);
        CHECK(e.ciphertext.size() == k.ct && e.shared_secret.size() == 32);
        CHECK(MlKem::Decapsulate(k.l, kp.secret_key, e.ciphertext) == e.shared_secret);
        CHECK_THROWS(MlKem::Encapsulate(k.l, Bytes(k.pk - 1)), qvpn::CryptoError);          // wrong-size key: clean error
        CHECK_THROWS(MlKem::Decapsulate(k.l, kp.secret_key, Bytes(k.ct + 1)), qvpn::CryptoError);
    }
    // cross-level use is rejected, not misinterpreted
    { auto kp = MlKem::GenerateKeyPair(MlKemLevel::k1024);
      CHECK_THROWS(MlKem::Encapsulate(MlKemLevel::k768, kp.public_key), qvpn::CryptoError); }

    struct S { MlDsaLevel l; uint16_t id; size_t pk, sk, sig; const char* name; };
    for (S s : {S{MlDsaLevel::k44, 3, 1312, 2560, 2420, "ml-dsa-44"}, S{MlDsaLevel::k65, 1, 1952, 4032, 3309, "ml-dsa-65"},
                S{MlDsaLevel::k87, 4, 2592, 4896, 4627, "ml-dsa-87"}}) {
        auto i = GetSigInfo(s.l);
        CHECK(i.id == s.id && i.public_key == s.pk && i.secret_key == s.sk && i.signature == s.sig);
        CHECK(FindSigById(s.id)->level == s.l && FindSigByPublicKeySize(s.pk)->id == s.id &&
              FindSigBySecretKeySize(s.sk)->id == s.id && FindSigByName(s.name)->id == s.id);
        auto kp = MlDsa::GenerateKeyPair(s.l);
        CHECK(kp.public_key.size() == s.pk && kp.secret_key.size() == s.sk);
        Bytes msg = {1, 2, 3}, ctx = {9};
        auto sig = MlDsa::Sign(s.l, kp.secret_key, msg, ctx);
        CHECK(sig.size() == s.sig);
        CHECK(MlDsa::Verify(s.l, kp.public_key, msg, ctx, sig));
        Bytes bad = sig; bad[5] ^= 1;
        CHECK(!MlDsa::Verify(s.l, kp.public_key, msg, ctx, bad));
        CHECK(!MlDsa::Verify(s.l, kp.public_key, {1, 2, 4}, ctx, sig));
        CHECK(!MlDsa::Verify(s.l, kp.public_key, msg, {8}, sig));           // context binding
    }
    // an ML-DSA-44 signature never verifies under a level-65 key (wrong size -> false/clean error, never accept)
    { auto a = MlDsa::GenerateKeyPair(MlDsaLevel::k44), b = MlDsa::GenerateKeyPair(MlDsaLevel::k65);
      auto sig = MlDsa::Sign(MlDsaLevel::k44, a.secret_key, {1}, {});
      bool ok = false;
      try { ok = MlDsa::Verify(MlDsaLevel::k65, b.public_key, {1}, {}, sig); } catch (const qvpn::VpnException&) { ok = false; }
      CHECK(!ok); }
    CHECK(!FindSigById(2) && !FindSigById(0) && !FindSigById(0xffff) && !FindSigByPublicKeySize(1953) && !FindSigByPublicKeySize(0));
    for (const char* n : {"slh-dsa", "slh-dsa-sha2-128s", "SLH-DSA-SHAKE-256f"}) CHECK_THROWS(FindSigByName(n), qvpn::ConfigError);
    CHECK(!FindSigByName("ml-dsa-99") );

    // ---- cipher / KDF registry and list parsing
    CHECK(FindCipher(1) && FindCipher(2) && !FindCipher(0) && !FindCipher(3));
    CHECK(FindKdf(1) && FindKdf(2) && !FindKdf(0) && !FindKdf(3));
    CHECK(FindKdf(1)->digest_size == 48 && FindKdf(2)->digest_size == 64);
    CHECK((ParseCipherList("chacha20-poly1305,aes-256-gcm") == std::vector<uint16_t>{2, 1}));
    CHECK((ParseKdfList("hkdf-sha512") == std::vector<uint16_t>{2}));
    for (const char* bad : {"", "aes-128-gcm", "aes-256-gcm,aes-256-gcm", "aes-256-gcm,", "rc4", "none"}) CHECK_THROWS(ParseCipherList(bad), qvpn::ConfigError);
    for (const char* bad : {"", "hkdf-md5", "hkdf-sha384,hkdf-sha384", "sha1"}) CHECK_THROWS(ParseKdfList(bad), qvpn::ConfigError);

    // ---- AEAD: RFC 8439 section 2.8.2 known answer for ChaCha20-Poly1305
    {
        Bytes key(32); for (int i = 0; i < 32; ++i) key[i] = uint8_t(0x80 + i);
        std::array<uint8_t, 12> nonce; Bytes nb = Hex("070000004041424344454647"); std::copy(nb.begin(), nb.end(), nonce.begin());
        Bytes aad = Hex("50515253c0c1c2c3c4c5c6c7");
        std::string t = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        Bytes pt(t.begin(), t.end());
        const Bytes expect = Hex("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691");
        Aead a(kCipherChaCha20Poly1305Id, key);
        CHECK(a.Encrypt(nonce, pt, aad) == expect);
        CHECK(a.Decrypt(nonce, expect, aad) == pt);
        Bytes bad = expect; bad.back() ^= 1;
        CHECK_THROWS(a.Decrypt(nonce, bad, aad), qvpn::CryptoError);
        CHECK_THROWS(a.Decrypt(nonce, expect, Bytes{1}), qvpn::CryptoError);    // AAD bound
        CHECK_THROWS(Aead(kCipherChaCha20Poly1305Id, Bytes(31)), qvpn::CryptoError);
    }
    // both ciphers: round trip, tamper, wrong key; and the two ciphers are not interchangeable
    {
        Bytes k1 = GenerateRandomBytes(32), k2 = GenerateRandomBytes(32);
        std::array<uint8_t, 12> n{}; n[11] = 7;
        for (uint16_t c : {kCipherAes256GcmId, kCipherChaCha20Poly1305Id}) {
            Aead a(c, k1), b(c, k2);
            Bytes pt = {'h', 'i'}, aad = {1};
            auto ct = a.Encrypt(n, pt, aad);
            CHECK(ct.size() == pt.size() + 16 && a.Decrypt(n, ct, aad) == pt);
            CHECK_THROWS(b.Decrypt(n, ct, aad), qvpn::CryptoError);
            for (size_t i = 0; i < ct.size(); ++i) { Bytes x = ct; x[i] ^= 0x80; CHECK_THROWS(a.Decrypt(n, x, aad), qvpn::CryptoError); }
            CHECK_THROWS(a.Decrypt(n, Bytes(15), aad), qvpn::CryptoError);
            auto empty = a.Encrypt(n, {}, aad); CHECK(empty.size() == 16 && a.Decrypt(n, empty, aad).empty());
        }
        Aead g(kCipherAes256GcmId, k1), c(kCipherChaCha20Poly1305Id, k1);
        CHECK_THROWS(c.Decrypt(n, g.Encrypt(n, {1, 2, 3}, {}), {}), qvpn::CryptoError);
        CHECK_THROWS(Aead(0, k1), qvpn::CryptoError); CHECK_THROWS(Aead(99, k1), qvpn::CryptoError);
    }
    // ---- HKDF vectors (RFC 5869 test-1 inputs, hash switched; expected values from Python hmac)
    {
        Bytes ikm(22, 0x0b), salt(13), info(10);
        for (int i = 0; i < 13; ++i) salt[i] = uint8_t(i);
        for (int i = 0; i < 10; ++i) info[i] = uint8_t(0xf0 + i);
        CHECK(Hkdf(kKdfHkdfSha384Id, ikm, salt, info, 42) == Hex("9b5097a86038b805309076a44b3a9f38063e25b516dcbf369f394cfab43685f748b6457763e4f0204fc5"));
        CHECK(Hkdf(kKdfHkdfSha512Id, ikm, salt, info, 42) == Hex("832390086cda71fb47625bb5ceb168e4c8e26a1a16ed34d9fc7fe92c1481579338da362cb8d9f925d7cb"));
        CHECK(HkdfSha384(ikm, salt, info, 42) == Hkdf(kKdfHkdfSha384Id, ikm, salt, info, 42));
        auto l = Hkdf(kKdfHkdfSha512Id, Bytes(32, 'k'), {}, Bytes{'c', 't', 'x'}, 200);   // multi-block, empty salt
        CHECK(l.size() == 200 && Bytes(l.begin(), l.begin() + 32) == Hex("6323b15f18d6805d91d6a1b652875e6ea94db25feac1d965d5392629073f4cdf"));
        // empty salt == HashLen zero bytes (RFC 5869 2.2) and empty info must both work on every OpenSSL (4.0.x rejected empty parameters)
        CHECK(Hkdf(kKdfHkdfSha512Id, Bytes(32, 'k'), {}, Bytes{'c', 't', 'x'}, 64) == Hkdf(kKdfHkdfSha512Id, Bytes(32, 'k'), Bytes(64, 0), Bytes{'c', 't', 'x'}, 64));
        CHECK(Hkdf(kKdfHkdfSha384Id, Bytes(32, 'k'), Bytes{1, 2}, {}, 48) == Hex("18488fcb19c144e189295af2d2ac5cbcb89afd05a7b1b9729aba6e7d8e88659e91894c7209a17f69d3e3e205fad015af"));
        CHECK(Hkdf(kKdfHkdfSha384Id, ikm, salt, info, 42) != Hkdf(kKdfHkdfSha512Id, ikm, salt, info, 42));
        CHECK_THROWS(Hkdf(0, ikm, salt, info, 42), qvpn::CryptoError);
        CHECK_THROWS(Hkdf(kKdfHkdfSha384Id, ikm, salt, info, 255 * 48 + 1), qvpn::CryptoError);   // RFC 5869 length limit
    }
    return 0;
}
