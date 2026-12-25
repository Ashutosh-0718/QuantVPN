#include "crypto/kem/ml_kem.hpp"
#include <oqs/oqs.h>
#include <memory>
#include "common/error.hpp"
namespace qvpn::crypto {
namespace {
struct KemDel { void operator()(OQS_KEM* k) const { OQS_KEM_free(k); } };
using Kem = std::unique_ptr<OQS_KEM, KemDel>;
Kem NewKem(const KemInfo& info) {
    Kem k(OQS_KEM_new(info.oqs_name));
    if (!k) throw qvpn::CryptoError(std::string("liboqs was built without ") + info.name);
    if (k->length_public_key != info.public_key || k->length_secret_key != info.secret_key ||
        k->length_ciphertext != info.ciphertext || k->length_shared_secret != info.shared_secret)
        throw qvpn::CryptoError(std::string("liboqs ") + info.name + " sizes do not match the expected FIPS 203 sizes");
    return k;
}
}  // namespace
MlKemKeyPair MlKem::GenerateKeyPair(MlKemLevel level) {
    const KemInfo& info = GetKemInfo(level);
    Kem k = NewKem(info); MlKemKeyPair kp;
    kp.public_key.resize(k->length_public_key); kp.secret_key.resize(k->length_secret_key);
    if (OQS_KEM_keypair(k.get(), kp.public_key.data(), kp.secret_key.data()) != OQS_SUCCESS)
        throw qvpn::CryptoError("ML-KEM keypair generation failed");
    return kp;
}
MlKemEncapsulateResult MlKem::Encapsulate(MlKemLevel level, const std::vector<uint8_t>& pk) {
    const KemInfo& info = GetKemInfo(level);
    Kem k = NewKem(info);
    if (pk.size() != info.public_key) throw qvpn::CryptoError(std::string(info.name) + " public key has wrong size");
    MlKemEncapsulateResult r; r.ciphertext.resize(k->length_ciphertext); r.shared_secret.resize(k->length_shared_secret);
    if (OQS_KEM_encaps(k.get(), r.ciphertext.data(), r.shared_secret.data(), pk.data()) != OQS_SUCCESS)
        throw qvpn::CryptoError("ML-KEM encapsulation failed");
    return r;
}
std::vector<uint8_t> MlKem::Decapsulate(MlKemLevel level, const std::vector<uint8_t>& sk, const std::vector<uint8_t>& ct) {
    const KemInfo& info = GetKemInfo(level);
    Kem k = NewKem(info);
    if (sk.size() != info.secret_key) throw qvpn::CryptoError(std::string(info.name) + " secret key has wrong size");
    if (ct.size() != info.ciphertext) throw qvpn::CryptoError(std::string(info.name) + " ciphertext has wrong size");
    std::vector<uint8_t> ss(k->length_shared_secret);
    if (OQS_KEM_decaps(k.get(), ss.data(), ct.data(), sk.data()) != OQS_SUCCESS)
        throw qvpn::CryptoError("ML-KEM decapsulation failed");
    return ss;
}
}  // namespace qvpn::crypto
