# Architecture

> Educational / research software. This document describes how the code is organised, how data and control flow through it, and which
> boundaries are deliberate. Protocol details are in `protocol.md`, crypto in `cryptography.md`, threats in `threat-model.md`.

## 1. Big picture

```
 application traffic
        |
 +------v-------+                                   +-------------+
 | TUN device   |                                   | TUN device  |
 +------+-------+                                   +------^------+
        | IPv4 packets                                     | IPv4 packets (validated)
 +------v-------------------------+  UDP datagrams  +-----+-------------------------+
 | quantum-vpn-client              |<--------------->| quantum-vpn-server            |
 |  config + logging + hardening   |                 |  config + logging + hardening |
 |  ClientHandshake  -> keys       |                 |  ServerFrontend (cookie, limits)
 |  Session (SecureChannel epochs, |                 |   -> ServerHandshake -> keys  |
 |   re-key, keepalive, expiry)    |                 |  Session (same code)          |
 |  poll() bridge: TUN <-> UDP     |                 |  poll() bridge: TUN <-> UDP   |
 +---------------------------------+                 +-------------------------------+
```

Both executables are **single-threaded** `poll()` loops (no threads in the product code). The kernel provides the TUN device, UDP sockets and the routing/NAT that
the optional shell scripts configure; the binaries themselves never change routes, sysctls, firewall or DNS.

## 2. Layers and dependency rules

```
 client/ server/            (mains: wire everything together, parse config)
        |
 network/                   UDP socket, TUN device, IPv4 inner-packet validation, TUN<->UDP bridge (poll loop)
        |
 session/                   ReplayWindow, SecureChannel (one key epoch), Session (epochs, re-key, keepalive, expiry)
        |
 protocol/                  packet header, negotiation, strict message parsers, handshake state machines, ServerFrontend
        |
 crypto/                    registry, ML-KEM, ML-DSA, X25519, AEAD, HKDF, key schedule, hashes, identity key store
        |
 common/ config/ logging/ security/     errors, config parser, logger, file-permission and process-hardening helpers
```

Rules that are actually true in the code (checked with `grep` for this document):

* `crypto/` includes nothing from `network/`, `session/` or `protocol/` - cryptography is isolated from networking and from the wire format.
* `session/` includes nothing from `network/` - the session logic is testable with a fake clock and a simulated network (`test_session`).
* `protocol/` message parsing (`messages.*`, `byte_io.hpp`, `packet.hpp`) contains no cryptographic calls; the handshake state machines (`handshake.*`) call into `crypto/` and into `session/channel_keys.hpp`
  (the only upward include, to hand finished keys over).
* Nothing is parsed before a packet authenticates except the 10-byte header and the handshake messages; those parsers return "no value" on any violation and never throw or read out of bounds.

## 3. Components

| Component | Files | Responsibility |
|---|---|---|
| Algorithm registry | `crypto/crypto_provider/algorithms.*` | the one table of KEMs, signatures, ciphers, KDFs: ids, names, sizes; list parsing |
| Primitives (wrappers) | `crypto/kem/*`, `crypto/signatures/ml_dsa.*`, `crypto/symmetric/aead.*`, `crypto/kdf/hkdf.*`, `crypto/hash/*` | thin, size-checked wrappers over liboqs / OpenSSL EVP |
| Key schedule | `crypto/kdf/key_schedule.*` | handshake and re-key key derivation (the project's own composition) |
| Identity store | `crypto/signatures/identity_key_store.*` | create/load the server's ML-DSA key; optional scrypt + AES-GCM encryption at rest |
| Packet / serialization | `protocol/packet/packet.hpp`, `protocol/serialization/byte_io.hpp` | header, types, bounds-checked reader/writer |
| Negotiation | `protocol/negotiation/suites.*` | mode ids, list parsing, server-preference selection |
| Handshake | `protocol/handshake/messages.*`, `handshake.*` | the four messages (+ Retry) and the client/server state machines, transcript binding |
| Front door | `protocol/handshake/server_frontend.*` | stateless cookie, rate limits, half-open table, hands established sessions to the server main |
| Replay / channel | `session/replay_window.*`, `secure_channel.*` | one key epoch: AEAD seal/open, sequence numbers, replay window |
| Session | `session/session.*` | epochs, re-key protocol (retries, glare, grace), keepalive, idle timeout, lifetime, hard packet cap |
| Network | `network/udp/*`, `network/tun/*`, `network/ip_packet.*`, `network/tun_udp_bridge.*` | sockets, TUN, inner-packet filters, the poll loop |
| Host integration (opt-in) | `scripts/qvpn-server-nat.sh`, `scripts/qvpn-client-route.sh` | plan/apply/down for NAT, nftables, routes |
| Hardening | `security/*` | strict file checks, `HardenProcess`, `LockMemory`, `DropPrivileges` |
| Config / logging | `config/*`, `logging/*` | `key = value` parser (own-line `#` comments, last duplicate wins), leveled logger with optional file and address redaction |
| Superseded | `protocol/handshake/phase5..8_*`, `crypto/hybrid`, `crypto/kdf/session_keys.*` | earlier learning steps (X25519, ML-KEM, ML-DSA, hybrid); kept for their tests, not used by the executables |

CMake targets: static libraries `qvpn_common`, `qvpn_security`, `qvpn_crypto`, `qvpn_protocol`, `qvpn_session`, `qvpn_network`; executables `quantum-vpn-server`, `quantum-vpn-client`, `qvpn-fuzz`, `qvpn-bench`; tests under `tests/`.

## 4. Server life cycle

1. Load config (`config/`), check file permissions, create/load the identity key (decrypt if a passphrase is set), log the public key, open the UDP socket and the TUN device, optionally lock memory, then drop privileges (`run_as_user`).
2. **Listening:** every datagram goes to `ServerFrontend::OnDatagram`. Malformed or rate-limited datagrams are dropped; an unverified source gets a Retry; a verified hello starts a `ServerHandshake` in a half-open slot.
3. When the handshake completes, the front door returns the keys (`ChannelKeys` with epoch 0, cipher, KDF and re-key secret) and the negotiated mode. The server main builds a `Session`.
4. **Established:** the bridge loops: UDP in -> `Session::Open` -> inner-packet filter -> TUN; TUN in -> `Session::Protect` -> UDP out; `Session::Poll` drives keepalive, re-key and expiry; `SIGUSR1` requests a re-key. While one session is up, other sources are ignored.
5. On CLOSE, idle timeout, failure or lifetime the keys are wiped and the server goes back to step 2.

## 5. Client life cycle

1. Load config; parse the pinned key (its size selects the signature algorithm); build `ClientHandshake` with the configured modes, ciphers and KDFs.
2. Send ClientHello; on Retry resend it with the cookie; on ServerHello verify the selection and the signature, derive keys, send ClientFinish; on ServerConfirm verify and finish. Any failure ends the attempt (the first attempt failing is fatal).
3. Create the TUN device, optionally drop privileges, build the `Session`, run the bridge. With `reconnect = yes`, a session end triggers a new handshake and the TUN device is kept.

## 6. Data path (per packet)

```
 TUN read -> inner IPv4 check -> Session::Protect (AEAD seal, seq++) -> UDP send
 UDP recv -> header check -> epoch select -> replay pre-check -> AEAD open -> replay window update
          -> type switch: DATA -> inner IPv4 check -> TUN write | REKEY -> re-key state machine | KEEPALIVE | CLOSE
```
Every rejection has its own counter (replay, too old, wrong session, authentication failure, malformed, filtered), logged with throttling.

## 7. Error and failure handling

* Exceptions (`ConfigError`, `CryptoError`, `ProtocolError`, `NetworkError`) are used for setup and programming errors; network input errors are returned as values (`std::optional`, status enums); where a bounds-checked reader throws internally (`ParseError`), the exception is caught at the parser or session boundary, so hostile input is not meant to unwind through the main loop.
* The server never exits because of a bad datagram; the client fails closed on any handshake verification error.
* Secrets are held in `std::vector<uint8_t>` and wiped with `OPENSSL_cleanse` on destruction or after use (best effort).

## 8. Extension points

| To add... | Touch |
|---|---|
| a KEM level / signature / cipher / KDF | registry entry + parser size rule + tests (the matrix test iterates the registry) |
| a new packet type | `packet.hpp`, the channel type whitelist in `secure_channel.cpp`, `session.cpp`, tests and fuzz seeds |
| a fuzz target | `fuzz/fuzz_targets.cpp` (name, invariant, seeds, cost) |
| a benchmark | `benchmarks/bench_main.cpp` |

## 9. Platform notes

Developed for Fedora and tested on Ubuntu 24.04 (x86-64). Requires Linux TUN support and, for the optional scripts, `nftables` and `iproute2`. Not tested on other kernels, on ARM or on IPv6.
