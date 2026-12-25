// protocol/handshake/messages.hpp - Phase 9 handshake wire messages (strict parsers).
//
//  ClientHello  : header(type=1, session=0) | random[32] | kex[] | sig[] | cipher[] | kdf[] | x25519_key_share
//                 | cookie_len(u8 in {0,32}) | cookie | zero padding so the whole datagram is >= 256 bytes
//                 each list = count(u8, 1..8) then count x u16; key_share = len(u16 in {0,32}) bytes
//  Retry        : header(type=9, session=0) | client_random[32] | cookie[32]            (exactly 74 bytes)
//                 Answers a cookie-less ClientHello. Because it is smaller than the (padded) request, the server cannot be
//                 used as an amplifier; the client repeats its hello with the cookie echoed.
//  ServerHello  : header(type=2, session=S) | random[32] | kex(u16) sig(u16) cipher(u16) kdf(u16)
//                 | x25519_pub (len u16 in {0,32}) | ml_kem_pub[1184] | ml_dsa_signature[3309]
//  ClientFinish : header(type=3, session=S) | ml_kem_ciphertext[1088] | finished[48]
//  ServerConfirm: header(type=4, session=S) | finished[48]
//
// Every parser: exact length, exact version/type, no trailing bytes, nonzero session id where
// required, list/length sanity. Returns nullopt on ANY violation (never throws, never reads OOB).
#pragma once
#include <array>
#include <cstdint>
#include <optional>
#include <vector>
namespace qvpn::protocol {
constexpr size_t kRandomSize = 32;
constexpr size_t kFinishedSize = 48;
constexpr size_t kMaxHandshakeMessageSize = 8192;
constexpr size_t kCookieSize = 32;
constexpr size_t kMinClientHelloSize = 256;
constexpr size_t kRetrySize = 10 + kRandomSize + kCookieSize;

struct ClientHello {
    std::array<uint8_t, kRandomSize> random{};
    std::vector<uint16_t> kex_modes, sig_algs, ciphers, kdfs;
    std::vector<uint8_t> x25519_key_share;  // empty when no offered mode uses X25519
    std::vector<uint8_t> cookie;            // empty (first hello) or kCookieSize bytes echoed from a Retry
};
struct Retry { std::array<uint8_t, kRandomSize> client_random{}; std::vector<uint8_t> cookie; };
struct ServerHello {
    uint64_t session_id = 0;
    std::array<uint8_t, kRandomSize> random{};
    uint16_t kex_mode = 0, sig_alg = 0, cipher = 0, kdf = 0;
    std::vector<uint8_t> x25519_public_key;  // empty in pqc-only mode
    std::vector<uint8_t> ml_kem_public_key;
    std::vector<uint8_t> signature;          // ML-DSA (level = sig_alg) over SHA-384(ClientHello || ServerHello-without-signature)
};
struct ClientFinish { uint64_t session_id = 0; std::vector<uint8_t> ml_kem_ciphertext, finished; };
struct ServerConfirm { uint64_t session_id = 0; std::vector<uint8_t> finished; };

std::vector<uint8_t> SerializeClientHello(const ClientHello& m);
std::optional<ClientHello> ParseClientHello(const std::vector<uint8_t>& wire);

std::vector<uint8_t> SerializeRetry(const Retry& m);
std::optional<Retry> ParseRetry(const std::vector<uint8_t>& wire);

std::vector<uint8_t> SerializeServerHelloUnsigned(const ServerHello& m);  // everything except the signature
std::vector<uint8_t> SerializeServerHello(const ServerHello& m);
std::optional<ServerHello> ParseServerHello(const std::vector<uint8_t>& wire);

std::vector<uint8_t> SerializeClientFinishUnfinished(uint64_t session_id, const std::vector<uint8_t>& ml_kem_ciphertext);
std::vector<uint8_t> SerializeClientFinish(const ClientFinish& m);
// The ciphertext size depends on the negotiated KEM level, which the receiver knows from its own ServerHello.
std::optional<ClientFinish> ParseClientFinish(const std::vector<uint8_t>& wire, size_t ml_kem_ciphertext_size);

std::vector<uint8_t> SerializeServerConfirm(const ServerConfirm& m);
std::optional<ServerConfirm> ParseServerConfirm(const std::vector<uint8_t>& wire);
}  // namespace qvpn::protocol
