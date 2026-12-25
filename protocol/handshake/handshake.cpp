#include "protocol/handshake/handshake.hpp"
#include <algorithm>
#include <cstring>
#include "common/error.hpp"
#include "crypto/hash/hash.hpp"
#include "crypto/kdf/key_schedule.hpp"
#include "crypto/kem/ml_kem.hpp"
#include "crypto/kem/x25519_kex.hpp"
#include "crypto/symmetric/key_utils.hpp"
#include "protocol/handshake/messages.hpp"
namespace qvpn::protocol {
using Bytes = std::vector<uint8_t>;
namespace {
Bytes B(const char* s) { return Bytes(s, s + std::strlen(s)); }
Bytes Cat(const Bytes& a, const Bytes& b) { Bytes r = a; r.insert(r.end(), b.begin(), b.end()); return r; }
Bytes ComputeFinished(const Bytes& finished_key, const char* label, const Bytes& transcript_hash) {
    return crypto::HmacSha384(finished_key, Cat(B(label), transcript_hash));
}
constexpr const char* kClientFinishedLabel = "qvpn-v1 client finished";
constexpr const char* kServerFinishedLabel = "qvpn-v1 server finished";
bool Contains(const std::vector<uint16_t>& v, uint16_t x) { return std::find(v.begin(), v.end(), x) != v.end(); }
bool Contains(const std::vector<KexMode>& v, uint16_t x) {
    return std::any_of(v.begin(), v.end(), [&](KexMode m) { return static_cast<uint16_t>(m) == x; });
}
}  // namespace

const char* HsErrorName(HsError e) {
    switch (e) {
        case HsError::kNone: return "none";
        case HsError::kMalformed: return "malformed message";
        case HsError::kWrongState: return "message not valid in the current state";
        case HsError::kNoCommonSuite: return "no mutually supported algorithm suite";
        case HsError::kSelectionNotOffered: return "server selected an algorithm the client did not offer or accept";
        case HsError::kSignatureInvalid: return "server signature does not verify against the pinned key";
        case HsError::kConfirmationFailed: return "handshake confirmation (finished MAC) failed";
        case HsError::kBadSession: return "wrong session id";
        case HsError::kInternal: return "internal error";
    }
    return "?";
}
const std::vector<uint8_t>& ServerAuthContext() { static const Bytes c = B("qvpn-v1-server-auth"); return c; }
Bytes TranscriptHash(const Bytes& a, const Bytes& b) { return crypto::Sha384(Cat(a, b)); }
Bytes TranscriptHash(const Bytes& a, const Bytes& b, const Bytes& c) { return crypto::Sha384(Cat(Cat(a, b), c)); }

// =========================== client ===========================
ClientHandshake::ClientHandshake(ClientHandshakeConfig cfg) : cfg_(std::move(cfg)) {
    if (cfg_.kex_preference.empty()) throw qvpn::ProtocolError("client offers no key-exchange mode");
    for (KexMode m : cfg_.kex_preference)
        if (!IsSupportedKexMode(static_cast<uint16_t>(m))) throw qvpn::ProtocolError("client configured an unsupported key-exchange mode");
    if (cfg_.cipher_preference.empty() || cfg_.kdf_preference.empty() || cfg_.cipher_preference.size() > kMaxListEntries || cfg_.kdf_preference.size() > kMaxListEntries)
        throw qvpn::ProtocolError("client must offer 1..8 ciphers and KDFs");
    for (uint16_t c : cfg_.cipher_preference) if (!crypto::FindCipher(c)) throw qvpn::ProtocolError("client configured an unsupported cipher");
    for (uint16_t k : cfg_.kdf_preference) if (!crypto::FindKdf(k)) throw qvpn::ProtocolError("client configured an unsupported KDF");
    if (!crypto::FindSigByPublicKeySize(cfg_.pinned_server_public_key.size()))
        throw qvpn::ProtocolError("the pinned server public key does not match any supported ML-DSA parameter set (expected 1312, 1952 or 2592 bytes)");
}
ClientHandshake::~ClientHandshake() {
    crypto::SecureZero(x25519_priv_);
    crypto::SecureZero(keys_.send_key); crypto::SecureZero(keys_.recv_key); crypto::SecureZero(keys_.rekey_secret);
    crypto::SecureZero(expected_server_finished_);
}
Bytes ClientHandshake::BuildClientHello() {
    if (state_ != State::kInit) return client_hello_wire_;
    ClientHello ch;
    auto rnd = crypto::GenerateRandomBytes(kRandomSize);
    std::copy(rnd.begin(), rnd.end(), ch.random.begin());
    bool need_x = false;
    for (KexMode m : cfg_.kex_preference) {
        ch.kex_modes.push_back(static_cast<uint16_t>(m));
        need_x = need_x || KexModeUsesX25519(static_cast<uint16_t>(m));
    }
    // The pinned key fixes the signature algorithm: offering anything else could only lead to a failed handshake.
    ch.sig_algs = {crypto::FindSigByPublicKeySize(cfg_.pinned_server_public_key.size())->id};
    ch.ciphers = cfg_.cipher_preference;
    ch.kdfs = cfg_.kdf_preference;
    if (need_x) {
        auto kp = crypto::GenerateX25519KeyPair();
        x25519_priv_ = kp.private_key;
        ch.x25519_key_share = kp.public_key;
    }
    hello_ = ch;
    client_hello_wire_ = SerializeClientHello(ch);
    state_ = State::kSentHello;
    return client_hello_wire_;
}
HsError ClientHandshake::ProcessRetry(const Bytes& wire, Bytes* new_hello_out) {
    if (state_ != State::kSentHello) return HsError::kWrongState;
    auto rt = ParseRetry(wire);
    if (!rt) return HsError::kMalformed;
    if (rt->client_random != hello_.random) return HsError::kBadSession;      // not an answer to OUR hello
    if (retries_ >= 2) return HsError::kWrongState;
    if (!hello_.cookie.empty() && hello_.cookie == rt->cookie) return HsError::kWrongState;   // same cookie again: pointless
    ++retries_;
    hello_.cookie = rt->cookie;
    client_hello_wire_ = SerializeClientHello(hello_);
    *new_hello_out = client_hello_wire_;
    return HsError::kNone;
}
HsError ClientHandshake::ProcessServerHello(const Bytes& wire, Bytes* out) {
    if (state_ == State::kSentFinish) {  // retransmitted identical ServerHello -> repeat our answer
        if (wire == server_hello_wire_) { *out = client_finish_wire_; return HsError::kNone; }
        return HsError::kWrongState;
    }
    if (state_ != State::kSentHello) return HsError::kWrongState;
    auto sh = ParseServerHello(wire);
    if (!sh) return HsError::kMalformed;

    // 1. The selection must be something WE offered and accept (never trust the server's choice blindly).
    auto offered_ch = ParseClientHello(client_hello_wire_);  // our own message; cannot fail
    if (!offered_ch) return HsError::kInternal;
    if (!Contains(cfg_.kex_preference, sh->kex_mode) || !Contains(offered_ch->kex_modes, sh->kex_mode) ||
        !Contains(offered_ch->sig_algs, sh->sig_alg) || !Contains(cfg_.cipher_preference, sh->cipher) || !Contains(offered_ch->ciphers, sh->cipher) ||
        !Contains(cfg_.kdf_preference, sh->kdf) || !Contains(offered_ch->kdfs, sh->kdf))
        return HsError::kSelectionNotOffered;
    const crypto::SigInfo sig = *crypto::FindSigById(sh->sig_alg);        // ParseServerHello guarantees it exists

    // 2. Authenticate: the signature must cover OUR ClientHello (as we sent it) + the ServerHello body.
    const size_t unsigned_len = wire.size() - sig.signature;
    Bytes sh_unsigned(wire.begin(), wire.begin() + static_cast<long>(unsigned_len));
    Bytes h_sig = TranscriptHash(client_hello_wire_, sh_unsigned);
    bool ok = false;
    try { ok = crypto::MlDsa::Verify(sig.level, cfg_.pinned_server_public_key, h_sig, ServerAuthContext(), sh->signature); }
    catch (const qvpn::CryptoError&) { ok = false; }
    if (!ok) return HsError::kSignatureInvalid;

    // 3. Key exchange (only after the server is authenticated).
    try {
        Bytes x_ss;
        if (KexModeUsesX25519(sh->kex_mode)) x_ss = crypto::ComputeX25519SharedSecret(x25519_priv_, sh->x25519_public_key);
        auto enc = crypto::MlKem::Encapsulate(KexModeKemLevel(sh->kex_mode), sh->ml_kem_public_key);
        Bytes cf_unfinished = SerializeClientFinishUnfinished(sh->session_id, enc.ciphertext);
        Bytes h_keys = TranscriptHash(client_hello_wire_, wire, cf_unfinished);
        crypto::KeyBlock kb = crypto::DeriveKeyBlock(sh->kex_mode, enc.shared_secret, x_ss, h_keys, sh->kdf);
        crypto::SecureZero(enc.shared_secret); crypto::SecureZero(x_ss);

        ClientFinish cf;
        cf.session_id = sh->session_id;
        cf.ml_kem_ciphertext = enc.ciphertext;
        cf.finished = ComputeFinished(kb.c2s_finished, kClientFinishedLabel, h_keys);
        Bytes cf_wire = SerializeClientFinish(cf);
        Bytes h_final = TranscriptHash(client_hello_wire_, wire, cf_wire);

        // ---- commit (nothing above modified member state) ----
        expected_server_finished_ = ComputeFinished(kb.s2c_finished, kServerFinishedLabel, h_final);
        keys_.session_id = sh->session_id;
        keys_.epoch = 0; keys_.rekey_secret = kb.rekey_secret; keys_.cipher = sh->cipher; keys_.kdf = sh->kdf;
        keys_.send_key = kb.c2s_key; keys_.recv_key = kb.s2c_key;
        std::copy(kb.c2s_iv.begin(), kb.c2s_iv.end(), keys_.send_iv.begin());
        std::copy(kb.s2c_iv.begin(), kb.s2c_iv.end(), keys_.recv_iv.begin());
        crypto::ZeroizeKeyBlock(kb);
        crypto::SecureZero(x25519_priv_);
        server_hello_wire_ = wire;
        client_finish_wire_ = cf_wire;
        selected_mode_ = sh->kex_mode; cipher_ = sh->cipher; kdf_ = sh->kdf;
        session_id_ = sh->session_id;
        state_ = State::kSentFinish;
        *out = cf_wire;
        return HsError::kNone;
    } catch (const qvpn::CryptoError&) {
        return HsError::kMalformed;  // e.g. low-order X25519 point or invalid KEM key from the peer
    }
}
HsError ClientHandshake::ProcessServerConfirm(const Bytes& wire) {
    if (state_ == State::kEstablished) return HsError::kNone;  // duplicate of an already-verified confirm
    if (state_ != State::kSentFinish) return HsError::kWrongState;
    auto sc = ParseServerConfirm(wire);
    if (!sc) return HsError::kMalformed;
    if (sc->session_id != session_id_) return HsError::kBadSession;
    if (!crypto::ConstantTimeEquals(sc->finished, expected_server_finished_)) return HsError::kConfirmationFailed;
    crypto::SecureZero(expected_server_finished_);
    state_ = State::kEstablished;
    return HsError::kNone;
}
session::ChannelKeys ClientHandshake::TakeChannelKeys() {
    if (state_ != State::kEstablished) throw qvpn::ProtocolError("handshake not established");
    if (keys_.send_key.empty()) throw qvpn::ProtocolError("channel keys were already taken");
    session::ChannelKeys k = std::move(keys_);
    keys_ = {};
    return k;
}

// =========================== server ===========================
ServerHandshake::ServerHandshake(ServerHandshakeConfig cfg) : cfg_(std::move(cfg)) {
    if (cfg_.allowed_modes.empty()) throw qvpn::ProtocolError("server allows no key-exchange mode");
    for (KexMode m : cfg_.allowed_modes)
        if (!IsSupportedKexMode(static_cast<uint16_t>(m))) throw qvpn::ProtocolError("server configured an unsupported key-exchange mode");
    if (cfg_.ciphers.empty() || cfg_.kdfs.empty() || cfg_.ciphers.size() > kMaxListEntries || cfg_.kdfs.size() > kMaxListEntries)
        throw qvpn::ProtocolError("server must allow 1..8 ciphers and KDFs");
    for (uint16_t c : cfg_.ciphers) if (!crypto::FindCipher(c)) throw qvpn::ProtocolError("server configured an unsupported cipher");
    for (uint16_t k : cfg_.kdfs) if (!crypto::FindKdf(k)) throw qvpn::ProtocolError("server configured an unsupported KDF");
    auto sig = crypto::FindSigByPublicKeySize(cfg_.identity.public_key.size());
    if (!sig || cfg_.identity.secret_key.size() != sig->secret_key) throw qvpn::ProtocolError("the server identity key is not a supported ML-DSA key");
    sig_ = *sig;
}
ServerHandshake::~ServerHandshake() {
    crypto::SecureZero(x25519_priv_); crypto::SecureZero(ml_kem_secret_);
    crypto::SecureZero(keys_.send_key); crypto::SecureZero(keys_.recv_key); crypto::SecureZero(keys_.rekey_secret);
    crypto::SecureZero(cfg_.identity.secret_key);
}
HsError ServerHandshake::ProcessClientHello(const Bytes& wire, Bytes* out) {
    if (state_ == State::kSentHello) {
        if (wire == client_hello_wire_) { *out = server_hello_wire_; return HsError::kNone; }
        return HsError::kWrongState;
    }
    if (state_ != State::kInit) return HsError::kWrongState;
    auto ch = ParseClientHello(wire);
    if (!ch) return HsError::kMalformed;

    auto mode = SelectKexMode(cfg_.allowed_modes, ch->kex_modes);
    auto cipher = SelectFirstCommon(cfg_.ciphers, ch->ciphers);
    auto kdf = SelectFirstCommon(cfg_.kdfs, ch->kdfs);
    if (!mode || !cipher || !kdf || !Contains(ch->sig_algs, sig_.id)) return HsError::kNoCommonSuite;
    const uint16_t mode_id = static_cast<uint16_t>(*mode);
    if (KexModeUsesX25519(mode_id) && ch->x25519_key_share.size() != 32) return HsError::kMalformed;

    try {
        ServerHello sh;
        do {
            auto sid = crypto::GenerateRandomBytes(8);
            session_id_ = 0;
            for (uint8_t b : sid) session_id_ = (session_id_ << 8) | b;
        } while (session_id_ == 0);
        sh.session_id = session_id_;
        auto rnd = crypto::GenerateRandomBytes(kRandomSize);
        std::copy(rnd.begin(), rnd.end(), sh.random.begin());
        sh.kex_mode = mode_id; sh.sig_alg = sig_.id; sh.cipher = *cipher; sh.kdf = *kdf;
        if (KexModeUsesX25519(mode_id)) {
            auto xk = crypto::GenerateX25519KeyPair();
            x25519_priv_ = xk.private_key;
            sh.x25519_public_key = xk.public_key;
        }
        auto kem = crypto::MlKem::GenerateKeyPair(KexModeKemLevel(mode_id));
        ml_kem_secret_ = kem.secret_key;
        sh.ml_kem_public_key = kem.public_key;
        Bytes sh_unsigned = SerializeServerHelloUnsigned(sh);
        sh.signature = crypto::MlDsa::Sign(sig_.level, cfg_.identity.secret_key, TranscriptHash(wire, sh_unsigned), ServerAuthContext());
        server_hello_wire_ = SerializeServerHello(sh);
        client_hello_wire_ = wire;
        client_x25519_share_ = ch->x25519_key_share;
        selected_mode_ = mode_id; cipher_ = *cipher; kdf_ = *kdf;
        state_ = State::kSentHello;
        *out = server_hello_wire_;
        return HsError::kNone;
    } catch (const qvpn::CryptoError&) {
        return HsError::kInternal;
    }
}
HsError ServerHandshake::ProcessClientFinish(const Bytes& wire, Bytes* out) {
    if (state_ == State::kEstablished) {
        if (wire == client_finish_wire_) { *out = server_confirm_wire_; return HsError::kNone; }
        return HsError::kWrongState;
    }
    if (state_ != State::kSentHello) return HsError::kWrongState;
    auto cf = ParseClientFinish(wire, crypto::GetKemInfo(KexModeKemLevel(selected_mode_)).ciphertext);
    if (!cf) return HsError::kMalformed;
    if (cf->session_id != session_id_) return HsError::kBadSession;
    try {
        // ML-KEM uses implicit rejection: a tampered ciphertext does not throw, it yields a wrong secret,
        // which then fails the finished-MAC check below.
        Bytes ml_ss = crypto::MlKem::Decapsulate(KexModeKemLevel(selected_mode_), ml_kem_secret_, cf->ml_kem_ciphertext);
        Bytes x_ss;
        if (KexModeUsesX25519(selected_mode_)) x_ss = crypto::ComputeX25519SharedSecret(x25519_priv_, client_x25519_share_);
        Bytes cf_unfinished = SerializeClientFinishUnfinished(session_id_, cf->ml_kem_ciphertext);
        Bytes h_keys = TranscriptHash(client_hello_wire_, server_hello_wire_, cf_unfinished);
        crypto::KeyBlock kb = crypto::DeriveKeyBlock(selected_mode_, ml_ss, x_ss, h_keys, kdf_);
        crypto::SecureZero(ml_ss); crypto::SecureZero(x_ss);
        Bytes expected = ComputeFinished(kb.c2s_finished, kClientFinishedLabel, h_keys);
        if (!crypto::ConstantTimeEquals(expected, cf->finished)) {
            crypto::ZeroizeKeyBlock(kb);
            return HsError::kConfirmationFailed;
        }
        Bytes h_final = TranscriptHash(client_hello_wire_, server_hello_wire_, wire);
        ServerConfirm sc{session_id_, ComputeFinished(kb.s2c_finished, kServerFinishedLabel, h_final)};
        server_confirm_wire_ = SerializeServerConfirm(sc);
        client_finish_wire_ = wire;
        keys_.session_id = session_id_;
        keys_.epoch = 0; keys_.rekey_secret = kb.rekey_secret; keys_.cipher = cipher_; keys_.kdf = kdf_;
        keys_.send_key = kb.s2c_key; keys_.recv_key = kb.c2s_key;
        std::copy(kb.s2c_iv.begin(), kb.s2c_iv.end(), keys_.send_iv.begin());
        std::copy(kb.c2s_iv.begin(), kb.c2s_iv.end(), keys_.recv_iv.begin());
        crypto::ZeroizeKeyBlock(kb);
        crypto::SecureZero(x25519_priv_); crypto::SecureZero(ml_kem_secret_);
        state_ = State::kEstablished;
        *out = server_confirm_wire_;
        return HsError::kNone;
    } catch (const qvpn::CryptoError&) {
        return HsError::kMalformed;
    }
}
session::ChannelKeys ServerHandshake::TakeChannelKeys() {
    if (state_ != State::kEstablished) throw qvpn::ProtocolError("handshake not established");
    if (keys_.send_key.empty()) throw qvpn::ProtocolError("channel keys were already taken");
    session::ChannelKeys k = std::move(keys_);
    keys_ = {};
    return k;
}
}  // namespace qvpn::protocol
