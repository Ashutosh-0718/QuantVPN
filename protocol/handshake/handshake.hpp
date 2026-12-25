// protocol/handshake/handshake.hpp - Phase 9 handshake state machines (no I/O: bytes in, bytes out).
//
//   client                                                     server
//     ClientHello  (offers, client random, X25519 share)  ───►   select mode from the INTERSECTION,
//                                                                 pick session id, ephemeral keys,
//                                                                 H = SHA-384(ClientHello || ServerHello-unsigned)
//     ◄───  ServerHello (selection, session id, pubkeys, ML-DSA-65 signature over H)
//     verify signature over H computed from the client's OWN copy of its ClientHello
//     encapsulate to the ML-KEM key, X25519; keys = KDF(secrets, transcript hash)
//     ClientFinish (ciphertext, HMAC "finished" over transcript)  ───►  decapsulate, same keys, check MAC
//     ◄───  ServerConfirm (HMAC over transcript incl. the client's finished)
//     verify -> both sides now KNOW the other derived the same keys over the same transcript.
//
// Downgrade protection: the signature covers the client's offered lists exactly as the client sent
// them. If anyone edits the ClientHello in flight (e.g. deletes "hybrid" so the server picks "pqc"),
// the server signs a different transcript than the one the client holds -> verification fails.
// The client additionally refuses any selection it did not offer or does not accept.
#pragma once
#include <cstdint>
#include <vector>
#include "crypto/signatures/ml_dsa.hpp"
#include "protocol/handshake/messages.hpp"
#include "protocol/negotiation/suites.hpp"
#include "session/channel_keys.hpp"
namespace qvpn::protocol {
enum class HsError {
    kNone, kMalformed, kWrongState, kNoCommonSuite, kSelectionNotOffered,
    kSignatureInvalid, kConfirmationFailed, kBadSession, kInternal
};
const char* HsErrorName(HsError e);

struct ClientHandshakeConfig {
    std::vector<uint8_t> pinned_server_public_key;  // ML-DSA-44/65/87: the key size decides which signature algorithm is accepted
    std::vector<KexMode> kex_preference;            // modes the client offers AND accepts, preference order
    std::vector<uint16_t> cipher_preference = {crypto::kCipherAes256GcmId};   // AEADs offered AND accepted
    std::vector<uint16_t> kdf_preference = {crypto::kKdfHkdfSha384Id};        // KDFs offered AND accepted
};
class ClientHandshake {
public:
    explicit ClientHandshake(ClientHandshakeConfig cfg);
    ~ClientHandshake();
    // Builds (once) and returns the ClientHello; later calls return the identical bytes (safe to retransmit).
    std::vector<uint8_t> BuildClientHello();
    // A server that wants proof of the client's address answers the first hello with a Retry. On a valid one (right
    // client random, 32-byte cookie, at most 2 per handshake) the hello is rebuilt WITH the cookie (same random and
    // X25519 share, so the transcript stays consistent) and Retry is reported via *new_hello_out. Garbage never
    // changes the state.
    HsError ProcessRetry(const std::vector<uint8_t>& wire, std::vector<uint8_t>* new_hello_out);
    // On success *client_finish_out is the message to send. A FAILED call leaves the state untouched,
    // so a forged/garbage ServerHello cannot poison the handshake: the real one is still accepted.
    HsError ProcessServerHello(const std::vector<uint8_t>& wire, std::vector<uint8_t>* client_finish_out);
    HsError ProcessServerConfirm(const std::vector<uint8_t>& wire);
    bool Established() const { return state_ == State::kEstablished; }
    uint16_t SelectedKexMode() const { return selected_mode_; }
    uint16_t SelectedCipher() const { return cipher_; }
    uint16_t SelectedKdf() const { return kdf_; }
    uint64_t SessionId() const { return session_id_; }
    session::ChannelKeys TakeChannelKeys();  // only after Established()
private:
    enum class State { kInit, kSentHello, kSentFinish, kEstablished };
    ClientHandshakeConfig cfg_;
    State state_ = State::kInit;
    ClientHello hello_;
    uint32_t retries_ = 0;
    std::vector<uint8_t> x25519_priv_, client_hello_wire_, server_hello_wire_, client_finish_wire_;
    std::vector<uint8_t> expected_server_finished_;
    session::ChannelKeys keys_;
    uint16_t selected_mode_ = 0, cipher_ = 0, kdf_ = 0;
    uint64_t session_id_ = 0;
};

struct ServerHandshakeConfig {
    crypto::MlDsaKeyPair identity;       // long-term ML-DSA key; the level is derived from the public key size
    std::vector<KexMode> allowed_modes;  // server preference order
    std::vector<uint16_t> ciphers = {crypto::kCipherAes256GcmId};   // server preference order
    std::vector<uint16_t> kdfs = {crypto::kKdfHkdfSha384Id};        // server preference order
};
class ServerHandshake {
public:
    explicit ServerHandshake(ServerHandshakeConfig cfg);
    ~ServerHandshake();
    // A byte-identical retransmitted ClientHello returns the same ServerHello (idempotent).
    HsError ProcessClientHello(const std::vector<uint8_t>& wire, std::vector<uint8_t>* server_hello_out);
    // Failed calls (bad MAC, wrong ciphertext, wrong session) leave the state untouched.
    HsError ProcessClientFinish(const std::vector<uint8_t>& wire, std::vector<uint8_t>* server_confirm_out);
    bool Established() const { return state_ == State::kEstablished; }
    uint16_t SelectedKexMode() const { return selected_mode_; }
    uint16_t SelectedCipher() const { return cipher_; }
    uint16_t SelectedKdf() const { return kdf_; }
    uint64_t SessionId() const { return session_id_; }
    session::ChannelKeys TakeChannelKeys();
private:
    enum class State { kInit, kSentHello, kEstablished };
    ServerHandshakeConfig cfg_;
    State state_ = State::kInit;
    std::vector<uint8_t> client_hello_wire_, server_hello_wire_, client_finish_wire_, server_confirm_wire_;
    std::vector<uint8_t> client_x25519_share_, x25519_priv_, ml_kem_secret_;
    session::ChannelKeys keys_;
    uint16_t selected_mode_ = 0, cipher_ = 0, kdf_ = 0;
    crypto::SigInfo sig_{};
    uint64_t session_id_ = 0;
};

// Exposed for tests and for anyone building a rogue peer in a test: the exact signed message and context.
const std::vector<uint8_t>& ServerAuthContext();
std::vector<uint8_t> TranscriptHash(const std::vector<uint8_t>& a, const std::vector<uint8_t>& b);
std::vector<uint8_t> TranscriptHash(const std::vector<uint8_t>& a, const std::vector<uint8_t>& b, const std::vector<uint8_t>& c);
}  // namespace qvpn::protocol
