// Protocol-logic test of the Phase 8 hybrid handshake: legitimate run plus attacks.
// (The real client/server binaries are exercised by the e2e_netns test.)
#include <optional>
#include "common/error.hpp"
#include "crypto/hybrid/hybrid_kex.hpp"
#include "crypto/kem/ml_kem.hpp"
#include "crypto/kem/x25519_kex.hpp"
#include "crypto/signatures/ml_dsa.hpp"
#include "crypto/symmetric/aes_gcm.hpp"
#include "crypto/symmetric/key_utils.hpp"
#include "protocol/handshake/phase7_handshake.hpp"
#include "protocol/handshake/phase8_handshake.hpp"
#include "test_helpers/check.hpp"
using namespace qvpn;
using namespace qvpn::crypto;
using namespace qvpn::protocol;
using Bytes = std::vector<uint8_t>;

static Bytes Cat(const Bytes& a, const Bytes& b) { Bytes r = a; r.insert(r.end(), b.begin(), b.end()); return r; }

struct Server { X25519KeyPair x; MlKemKeyPair kem; Bytes hello; };
static Server ServerMakeHello(const MlDsaKeyPair& id) {
    Server s{GenerateX25519KeyPair(), MlKem768::GenerateKeyPair(), {}};
    auto sig = MlDsa65::Sign(id.secret_key, Cat(s.x.public_key, s.kem.public_key), P8ServerAuthContext());
    s.hello = BuildP8ServerHello(s.x.public_key, s.kem.public_key, sig);
    return s;
}
struct ClientOut { Bytes response; SessionKeys keys; };
// Mirrors client/main.cpp: parse, VERIFY against the pinned key, only then derive anything.
static std::optional<ClientOut> ClientProcess(const Bytes& hello, const Bytes& pinned_pub, const X25519KeyPair& cx) {
    auto f = ParseP8ServerHello(hello);
    if (!f) return std::nullopt;
    if (!MlDsa65::Verify(pinned_pub, Cat(f->server_x25519_public_key, f->ml_kem_public_key), P8ServerAuthContext(), f->ml_dsa_signature))
        return std::nullopt;
    auto x_ss = ComputeX25519SharedSecret(cx.private_key, f->server_x25519_public_key);
    auto enc = MlKem768::Encapsulate(f->ml_kem_public_key);
    HybridHandshakeContext ctx{f->ml_kem_public_key, enc.ciphertext, cx.public_key, f->server_x25519_public_key};
    return ClientOut{BuildP8ClientResponse(enc.ciphertext), DeriveHybridSessionKeys(enc.shared_secret, x_ss, ctx)};
}
// Mirrors server/main.cpp's second half.
static SessionKeys ServerFinish(const Server& s, const Bytes& client_x_pub, const Bytes& response) {
    auto ct = ParseP8ClientResponse(response);
    CHECK(ct.has_value());
    auto ml_ss = MlKem768::Decapsulate(s.kem.secret_key, *ct);
    auto x_ss = ComputeX25519SharedSecret(s.x.private_key, client_x_pub);
    HybridHandshakeContext ctx{s.kem.public_key, *ct, client_x_pub, s.x.public_key};
    return DeriveHybridSessionKeys(ml_ss, x_ss, ctx);
}
// Can traffic protected with `a` be opened with `b`, in each direction?
static bool Interoperate(const SessionKeys& a, const SessionKeys& b) {
    std::array<uint8_t, 12> n{};
    Bytes aad = {'t'}, msg = {1, 2, 3};
    try {
        auto c2s = AesGcm(a.client_to_server_key).Encrypt(n, msg, aad);
        auto s2c = AesGcm(b.server_to_client_key).Encrypt(n, msg, aad);
        return AesGcm(b.client_to_server_key).Decrypt(n, c2s, aad) == msg &&
               AesGcm(a.server_to_client_key).Decrypt(n, s2c, aad) == msg;
    } catch (const qvpn::CryptoError&) { return false; }
}

int main() {
    auto id = MlDsa65::GenerateKeyPair();
    auto cx = GenerateX25519KeyPair();

    // 1. legitimate handshake: both sides agree, both directions work, directions use different keys
    {
        auto srv = ServerMakeHello(id);
        auto cli = ClientProcess(srv.hello, id.public_key, cx);
        CHECK(cli.has_value());
        auto sk = ServerFinish(srv, cx.public_key, cli->response);
        CHECK(Interoperate(cli->keys, sk));
        CHECK(cli->keys.client_to_server_key != cli->keys.server_to_client_key);
        // a c2s key must NOT open s2c traffic (separate nonce spaces / key separation)
        std::array<uint8_t, 12> n{};
        auto ct = AesGcm(cli->keys.client_to_server_key).Encrypt(n, {9}, {});
        CHECK_THROWS(AesGcm(sk.server_to_client_key).Decrypt(n, ct, {}), qvpn::CryptoError);
    }
    // 2. attacker with its OWN valid ML-DSA keypair and a perfectly well-formed ServerHello
    {
        auto evil = MlDsa65::GenerateKeyPair();
        auto srv = ServerMakeHello(evil);
        CHECK(!ClientProcess(srv.hello, id.public_key, cx).has_value());  // rejected: not the pinned key
    }
    // 3. MITM substitutes the server's X25519 key but keeps the genuine signature
    {
        auto srv = ServerMakeHello(id);
        auto f = *ParseP8ServerHello(srv.hello);
        auto mitm = GenerateX25519KeyPair();
        CHECK(!ClientProcess(BuildP8ServerHello(mitm.public_key, f.ml_kem_public_key, f.ml_dsa_signature), id.public_key, cx));
    }
    // 4. MITM substitutes the ML-KEM public key but keeps the genuine signature
    {
        auto srv = ServerMakeHello(id);
        auto f = *ParseP8ServerHello(srv.hello);
        auto mitm = MlKem768::GenerateKeyPair();
        CHECK(!ClientProcess(BuildP8ServerHello(f.server_x25519_public_key, mitm.public_key, f.ml_dsa_signature), id.public_key, cx));
    }
    // 5. any single flipped bit anywhere in the signed region or signature is rejected
    {
        auto srv = ServerMakeHello(id);
        for (size_t pos : {size_t(14), size_t(14 + 31), size_t(14 + 32), size_t(14 + 32 + 1183), size_t(14 + 32 + 1184), kP8ServerHelloSize - 1}) {
            auto bad = srv.hello; bad[pos] ^= 0x01;
            CHECK(!ClientProcess(bad, id.public_key, cx).has_value());
        }
    }
    // 6. client pinned the wrong server key
    {
        auto srv = ServerMakeHello(id);
        CHECK(!ClientProcess(srv.hello, MlDsa65::GenerateKeyPair().public_key, cx).has_value());
    }
    // 7. signature made under a different context string (cross-protocol reuse) is rejected
    {
        auto s = Server{GenerateX25519KeyPair(), MlKem768::GenerateKeyPair(), {}};
        auto sig = MlDsa65::Sign(id.secret_key, Cat(s.x.public_key, s.kem.public_key), P7ServerAuthContext());
        CHECK(!ClientProcess(BuildP8ServerHello(s.x.public_key, s.kem.public_key, sig), id.public_key, cx).has_value());
    }
    // 8. tampered ClientResponse ciphertext: ML-KEM implicit rejection -> sides end up with different keys
    {
        auto srv = ServerMakeHello(id);
        auto cli = ClientProcess(srv.hello, id.public_key, cx);
        auto bad = cli->response; bad[20] ^= 0x01;
        auto sk = ServerFinish(srv, cx.public_key, bad);
        CHECK(!Interoperate(cli->keys, sk));
    }
    // 9. MITM swaps the client's X25519 hello key: sides end up with different keys
    {
        auto srv = ServerMakeHello(id);
        auto cli = ClientProcess(srv.hello, id.public_key, cx);
        auto mitm = GenerateX25519KeyPair();
        auto sk = ServerFinish(srv, mitm.public_key, cli->response);
        CHECK(!Interoperate(cli->keys, sk));
    }
    // 10. two independent handshakes never produce the same keys (fresh ephemerals)
    {
        auto s1 = ServerMakeHello(id), s2 = ServerMakeHello(id);
        auto c1 = ClientProcess(s1.hello, id.public_key, cx), c2 = ClientProcess(s2.hello, id.public_key, cx);
        CHECK(c1->keys.client_to_server_key != c2->keys.client_to_server_key);
    }
    TEST_PASS("hybrid_handshake");
}
