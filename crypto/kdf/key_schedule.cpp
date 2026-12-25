#include "crypto/kdf/key_schedule.hpp"
#include <cstring>
#include "common/error.hpp"
#include "crypto/crypto_provider/algorithms.hpp"
#include "crypto/hash/hash.hpp"
#include "crypto/kdf/hkdf.hpp"
#include "crypto/symmetric/key_utils.hpp"
namespace qvpn::crypto {
namespace {
std::vector<uint8_t> B(const char* s) { return std::vector<uint8_t>(s, s + std::strlen(s)); }
}  // namespace
namespace {
// Shared by the handshake and re-key schedules; only salt, label prefix and info suffix differ.
KeyBlock Expand(const std::vector<uint8_t>& ikm, const char* salt_str, const char* prefix, uint16_t mode,
                const std::vector<uint8_t>& suffix, uint16_t kdf) {
    const auto salt = B(salt_str);
    auto info = [&](const char* what) {
        std::vector<uint8_t> i = B(prefix);
        auto w = B(what); i.insert(i.end(), w.begin(), w.end());
        i.push_back(static_cast<uint8_t>(mode >> 8));
        i.push_back(static_cast<uint8_t>(mode & 0xff));
        i.insert(i.end(), suffix.begin(), suffix.end());
        return i;
    };
    KeyBlock kb;
    kb.c2s_key = Hkdf(kdf, ikm, salt, info(" c2s key"), 32);
    kb.s2c_key = Hkdf(kdf, ikm, salt, info(" s2c key"), 32);
    kb.c2s_iv = Hkdf(kdf, ikm, salt, info(" c2s iv"), 4);
    kb.s2c_iv = Hkdf(kdf, ikm, salt, info(" s2c iv"), 4);
    kb.c2s_finished = Hkdf(kdf, ikm, salt, info(" c2s finished"), 48);
    kb.s2c_finished = Hkdf(kdf, ikm, salt, info(" s2c finished"), 48);
    kb.rekey_secret = Hkdf(kdf, ikm, salt, info(" rekey secret"), 48);
    return kb;
}
}  // namespace

KeyBlock DeriveKeyBlock(uint16_t mode, const std::vector<uint8_t>& ml_ss, const std::vector<uint8_t>& x_ss,
                        const std::vector<uint8_t>& th, uint16_t kdf) {
    if (!FindKdf(kdf)) throw qvpn::CryptoError("key schedule: unknown KDF");
    if (ml_ss.size() != 32) throw qvpn::CryptoError("key schedule: ML-KEM secret must be 32 bytes");
    if (!x_ss.empty() && x_ss.size() != 32) throw qvpn::CryptoError("key schedule: X25519 secret must be 32 bytes");
    if (th.size() != kSha384Size) throw qvpn::CryptoError("key schedule: transcript hash must be 48 bytes");
    std::vector<uint8_t> ikm = ml_ss;  // ML-KEM first, then X25519
    ikm.insert(ikm.end(), x_ss.begin(), x_ss.end());
    KeyBlock kb = Expand(ikm, "qvpn-v1-hkdf-salt", "qvpn-v1", mode, th, kdf);
    SecureZero(ikm);
    return kb;
}
KeyBlock DeriveRekeyBlock(const std::vector<uint8_t>& old_secret, uint16_t mode, uint16_t new_epoch,
                          const std::vector<uint8_t>& ml_ss, const std::vector<uint8_t>& x_ss,
                          const std::vector<uint8_t>& th, uint16_t kdf) {
    if (!FindKdf(kdf)) throw qvpn::CryptoError("rekey: unknown KDF");
    if (old_secret.size() != 48) throw qvpn::CryptoError("rekey: old rekey secret must be 48 bytes");
    if (ml_ss.size() != 32) throw qvpn::CryptoError("rekey: ML-KEM secret must be 32 bytes");
    if (!x_ss.empty() && x_ss.size() != 32) throw qvpn::CryptoError("rekey: X25519 secret must be 32 bytes");
    if (th.size() != kSha384Size) throw qvpn::CryptoError("rekey: transcript hash must be 48 bytes");
    std::vector<uint8_t> ikm = old_secret;
    ikm.insert(ikm.end(), ml_ss.begin(), ml_ss.end());
    ikm.insert(ikm.end(), x_ss.begin(), x_ss.end());
    std::vector<uint8_t> suffix = {static_cast<uint8_t>(new_epoch >> 8), static_cast<uint8_t>(new_epoch & 0xff)};
    suffix.insert(suffix.end(), th.begin(), th.end());
    KeyBlock kb = Expand(ikm, "qvpn-v1-rekey-salt", "qvpn-v1 rekey", mode, suffix, kdf);
    SecureZero(ikm);
    return kb;
}
void ZeroizeKeyBlock(KeyBlock& kb) {
    for (auto* v : {&kb.c2s_key, &kb.s2c_key, &kb.c2s_iv, &kb.s2c_iv, &kb.c2s_finished, &kb.s2c_finished, &kb.rekey_secret}) SecureZero(*v);
}
}  // namespace qvpn::crypto
