#include "protocol/handshake/messages.hpp"
#include <algorithm>
#include "common/error.hpp"
#include "crypto/crypto_provider/algorithms.hpp"
#include "crypto/kem/ml_kem.hpp"
#include "crypto/signatures/ml_dsa.hpp"
#include "protocol/negotiation/suites.hpp"
#include "protocol/packet/packet.hpp"
namespace qvpn::protocol {
namespace {
void WriteList(ByteWriter& w, const std::vector<uint16_t>& v) {
    w.U8(static_cast<uint8_t>(v.size()));
    for (uint16_t x : v) w.U16(x);
}
std::vector<uint16_t> ReadList(ByteReader& r) {
    uint8_t n = r.U8();
    if (n < 1 || n > kMaxListEntries) throw ParseError();
    std::vector<uint16_t> v;
    for (uint8_t i = 0; i < n; ++i) v.push_back(r.U16());
    return v;
}
std::vector<uint8_t> ReadKeyShare(ByteReader& r) {
    uint16_t n = r.U16();
    if (n != 0 && n != 32) throw ParseError();
    return r.Bytes(n);
}
}  // namespace

std::vector<uint8_t> SerializeClientHello(const ClientHello& m) {
    ByteWriter w;
    WriteHeader(w, PacketType::kClientHello, 0);
    w.Array(m.random);
    WriteList(w, m.kex_modes); WriteList(w, m.sig_algs); WriteList(w, m.ciphers); WriteList(w, m.kdfs);
    w.U16(static_cast<uint16_t>(m.x25519_key_share.size()));
    w.Bytes(m.x25519_key_share);
    if (m.cookie.size() != 0 && m.cookie.size() != kCookieSize) throw qvpn::ProtocolError("ClientHello cookie must be empty or 32 bytes");
    w.U8(static_cast<uint8_t>(m.cookie.size()));
    w.Bytes(m.cookie);
    auto out = w.Take();
    if (out.size() < kMinClientHelloSize) out.resize(kMinClientHelloSize, 0);   // zero padding: bounds the amplification factor
    return out;
}
std::optional<ClientHello> ParseClientHello(const std::vector<uint8_t>& wire) {
    if (wire.size() > kMaxHandshakeMessageSize) return std::nullopt;
    try {
        ByteReader r(wire);
        if (ReadExpectedHeader(r, PacketType::kClientHello) != 0) return std::nullopt;
        ClientHello m;
        m.random = r.Array<kRandomSize>();
        m.kex_modes = ReadList(r); m.sig_algs = ReadList(r); m.ciphers = ReadList(r); m.kdfs = ReadList(r);
        m.x25519_key_share = ReadKeyShare(r);
        uint8_t clen = r.U8();
        if (clen != 0 && clen != kCookieSize) return std::nullopt;
        m.cookie = r.Bytes(clen);
        // Canonical form only: padding brings the datagram to EXACTLY 256 bytes (none if it is already longer), all zero.
        const size_t natural = wire.size() - r.Remaining();
        if (wire.size() != std::max(natural, kMinClientHelloSize)) return std::nullopt;
        while (!r.AtEnd()) if (r.U8() != 0) return std::nullopt;
        return m;
    } catch (const ParseError&) { return std::nullopt; }
}

std::vector<uint8_t> SerializeRetry(const Retry& m) {
    if (m.cookie.size() != kCookieSize) throw qvpn::ProtocolError("Retry cookie must be 32 bytes");
    ByteWriter w;
    WriteHeader(w, PacketType::kRetry, 0);
    w.Array(m.client_random);
    w.Bytes(m.cookie);
    return w.Take();
}
std::optional<Retry> ParseRetry(const std::vector<uint8_t>& wire) {
    if (wire.size() != kRetrySize) return std::nullopt;
    try {
        ByteReader r(wire);
        if (ReadExpectedHeader(r, PacketType::kRetry) != 0) return std::nullopt;
        Retry m;
        m.client_random = r.Array<kRandomSize>();
        m.cookie = r.Bytes(kCookieSize);
        r.ExpectEnd();
        return m;
    } catch (const ParseError&) { return std::nullopt; }
}

std::vector<uint8_t> SerializeServerHelloUnsigned(const ServerHello& m) {
    ByteWriter w;
    WriteHeader(w, PacketType::kServerHello, m.session_id);
    w.Array(m.random);
    w.U16(m.kex_mode); w.U16(m.sig_alg); w.U16(m.cipher); w.U16(m.kdf);
    w.U16(static_cast<uint16_t>(m.x25519_public_key.size()));
    w.Bytes(m.x25519_public_key);
    w.Bytes(m.ml_kem_public_key);
    return w.Take();
}
std::vector<uint8_t> SerializeServerHello(const ServerHello& m) {
    auto out = SerializeServerHelloUnsigned(m);
    out.insert(out.end(), m.signature.begin(), m.signature.end());
    return out;
}
std::optional<ServerHello> ParseServerHello(const std::vector<uint8_t>& wire) {
    if (wire.size() > kMaxHandshakeMessageSize) return std::nullopt;
    try {
        ByteReader r(wire);
        ServerHello m;
        m.session_id = ReadExpectedHeader(r, PacketType::kServerHello);
        if (m.session_id == 0) return std::nullopt;
        m.random = r.Array<kRandomSize>();
        m.kex_mode = r.U16(); m.sig_alg = r.U16(); m.cipher = r.U16(); m.kdf = r.U16();
        // Every length below depends on the algorithms named in the message, so unknown ids are rejected first.
        auto sig = crypto::FindSigById(m.sig_alg);
        if (!IsSupportedKexMode(m.kex_mode) || !sig || !crypto::FindCipher(m.cipher) || !crypto::FindKdf(m.kdf)) return std::nullopt;
        uint16_t xlen = r.U16();
        if (xlen != (KexModeUsesX25519(m.kex_mode) ? 32 : 0)) return std::nullopt;  // must match the selected mode
        m.x25519_public_key = r.Bytes(xlen);
        m.ml_kem_public_key = r.Bytes(crypto::GetKemInfo(KexModeKemLevel(m.kex_mode)).public_key);
        m.signature = r.Bytes(sig->signature);
        r.ExpectEnd();
        return m;
    } catch (const ParseError&) { return std::nullopt; }
}

std::vector<uint8_t> SerializeClientFinishUnfinished(uint64_t session_id, const std::vector<uint8_t>& ct) {
    ByteWriter w;
    WriteHeader(w, PacketType::kClientFinish, session_id);
    w.Bytes(ct);
    return w.Take();
}
std::vector<uint8_t> SerializeClientFinish(const ClientFinish& m) {
    auto out = SerializeClientFinishUnfinished(m.session_id, m.ml_kem_ciphertext);
    out.insert(out.end(), m.finished.begin(), m.finished.end());
    return out;
}
std::optional<ClientFinish> ParseClientFinish(const std::vector<uint8_t>& wire, size_t ml_kem_ciphertext_size) {
    if (wire.size() > kMaxHandshakeMessageSize) return std::nullopt;
    try {
        ByteReader r(wire);
        ClientFinish m;
        m.session_id = ReadExpectedHeader(r, PacketType::kClientFinish);
        if (m.session_id == 0) return std::nullopt;
        m.ml_kem_ciphertext = r.Bytes(ml_kem_ciphertext_size);
        m.finished = r.Bytes(kFinishedSize);
        r.ExpectEnd();
        return m;
    } catch (const ParseError&) { return std::nullopt; }
}

std::vector<uint8_t> SerializeServerConfirm(const ServerConfirm& m) {
    ByteWriter w;
    WriteHeader(w, PacketType::kServerConfirm, m.session_id);
    w.Bytes(m.finished);
    return w.Take();
}
std::optional<ServerConfirm> ParseServerConfirm(const std::vector<uint8_t>& wire) {
    if (wire.size() > kMaxHandshakeMessageSize) return std::nullopt;
    try {
        ByteReader r(wire);
        ServerConfirm m;
        m.session_id = ReadExpectedHeader(r, PacketType::kServerConfirm);
        if (m.session_id == 0) return std::nullopt;
        m.finished = r.Bytes(kFinishedSize);
        r.ExpectEnd();
        return m;
    } catch (const ParseError&) { return std::nullopt; }
}
}  // namespace qvpn::protocol
