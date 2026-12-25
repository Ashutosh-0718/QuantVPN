#include "crypto/signatures/ml_dsa.hpp"
#include <oqs/oqs.h>
#include <memory>
#include "common/error.hpp"
namespace qvpn::crypto {
namespace {
struct SigDel { void operator()(OQS_SIG* s) const { OQS_SIG_free(s); } };
using Sig = std::unique_ptr<OQS_SIG, SigDel>;
Sig NewSig(const SigInfo& info) {
    Sig s(OQS_SIG_new(info.oqs_name));
    if (!s) throw qvpn::CryptoError(std::string("liboqs was built without ") + info.name);
    if (s->length_public_key != info.public_key || s->length_secret_key != info.secret_key || s->length_signature != info.signature)
        throw qvpn::CryptoError(std::string("liboqs ") + info.name + " sizes do not match the expected FIPS 204 sizes");
    return s;
}
void CheckCtx(const std::vector<uint8_t>& c) { if (c.size() > 255) throw qvpn::CryptoError("ML-DSA context longer than 255 bytes"); }
}  // namespace
MlDsaKeyPair MlDsa::GenerateKeyPair(MlDsaLevel level) {
    Sig s = NewSig(GetSigInfo(level)); MlDsaKeyPair kp;
    kp.public_key.resize(s->length_public_key); kp.secret_key.resize(s->length_secret_key);
    if (OQS_SIG_keypair(s.get(), kp.public_key.data(), kp.secret_key.data()) != OQS_SUCCESS)
        throw qvpn::CryptoError("ML-DSA keypair generation failed");
    return kp;
}
std::vector<uint8_t> MlDsa::Sign(MlDsaLevel level, const std::vector<uint8_t>& sk, const std::vector<uint8_t>& msg, const std::vector<uint8_t>& ctx) {
    const SigInfo& info = GetSigInfo(level);
    Sig s = NewSig(info); CheckCtx(ctx);
    if (sk.size() != info.secret_key) throw qvpn::CryptoError(std::string(info.name) + " secret key has wrong size");
    std::vector<uint8_t> sig(s->length_signature); size_t len = 0;
    if (OQS_SIG_sign_with_ctx_str(s.get(), sig.data(), &len, msg.data(), msg.size(),
                                  ctx.empty() ? nullptr : ctx.data(), ctx.size(), sk.data()) != OQS_SUCCESS)
        throw qvpn::CryptoError("ML-DSA signing failed");
    sig.resize(len); return sig;
}
bool MlDsa::Verify(MlDsaLevel level, const std::vector<uint8_t>& pk, const std::vector<uint8_t>& msg, const std::vector<uint8_t>& ctx, const std::vector<uint8_t>& sig) {
    const SigInfo& info = GetSigInfo(level);
    Sig s = NewSig(info); CheckCtx(ctx);
    if (pk.size() != info.public_key) throw qvpn::CryptoError(std::string(info.name) + " public key has wrong size");
    if (sig.size() != info.signature) return false;
    return OQS_SIG_verify_with_ctx_str(s.get(), msg.data(), msg.size(), sig.data(), sig.size(),
                                       ctx.empty() ? nullptr : ctx.data(), ctx.size(), pk.data()) == OQS_SUCCESS;
}
}  // namespace qvpn::crypto
