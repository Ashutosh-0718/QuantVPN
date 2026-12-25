# quantum-safe-vpn

> **Educational / research software. Not audited. Not production-ready.**
> It has had no professional security review. Do not use it to protect anything you cannot afford to lose.
> Read [Security limitations](#15-security-limitations) before you run it on a real network. It is a *post-quantum-cryptography-enabled* VPN, **not** a claim of protection against every possible future attack.

## 1. Project name

**quantum-safe-vpn**: a post-quantum hybrid VPN for Linux, written in modern C++20.

## 2. Description

A point-to-point VPN (one server, one client at a time) that tunnels IPv4 traffic over UDP using a TUN device. Keys are agreed with
**NIST-standardised post-quantum cryptography** (ML-KEM, FIPS 203) combined with **X25519** (hybrid mode, the default); the server is authenticated with an
**ML-DSA** signature (FIPS 204) against a pinned public key; traffic is protected with **AES-256-GCM** (or ChaCha20-Poly1305). All cryptographic primitives come from
**liboqs** and **OpenSSL**: this repository implements none of them, only the protocol that composes them.

It was built in 16 phases (status below). Every phase was tested before the next began; the documentation lists what the tests do **not** establish.

| Phase | Topic | Status |
|------:|-------|:------:|
| 1 | Foundation: CMake, logging, config, errors, CLI | ✅ |
| 2 | UDP transport | ✅ |
| 3 | TUN interface + TUN↔UDP bridge | ✅ |
| 4 | AES-256-GCM data channel, nonce generator | ✅ |
| 5 | X25519 + HKDF-SHA-384 key agreement | ✅ |
| 6 | ML-KEM-768 key establishment | ✅ |
| 7 | ML-DSA-65 server authentication (pinned key) | ✅ |
| 8 | Hybrid X25519 + ML-KEM-768 | ✅ |
| 9 | Secure protocol: negotiation, transcript binding, downgrade + replay protection, session IDs, confirmation | ✅ |
| 10 | Key rotation: time / packet-count / manual re-key, session expiry, reconnect | ✅ |
| 11 | Routing, NAT, firewall scripts, inner-packet validation | ✅ |
| 12 | Hardening: cookie, limits, dead-peer detection, key at rest, privilege drop | ✅ |
| 13 | Crypto agility: ML-KEM-512/768/1024, ML-DSA-44/65/87, ChaCha20-Poly1305, HKDF-SHA-512, negotiation (SLH-DSA is reserved but NOT implemented) | ✅ |
| 14 | Testing: fuzzing (8 targets), ASan/UBSan build, security-test mapping | ✅ |
| 15 | Benchmarks: primitives, handshake, data channel, end-to-end; measured on one VM, see docs/benchmarking.md | ✅ |
| **16** | **Documentation: architecture, protocol, cryptography, threat model, security (this release)** | ✅ |

## 3. Architecture

```
 application -> TUN device -> client process <==== UDP ====> server process -> TUN device -> network
                                |  ClientHandshake -> keys          |  ServerFrontend (cookie, limits) -> ServerHandshake -> keys
                                |  Session: SecureChannel epochs,   |  Session (same code)
                                |  re-key, keepalive, expiry        |
```

Layers (each depends only on the ones below): `client/` `server/` -> `network/` (UDP, TUN, inner-packet filter, poll loop) -> `session/` (replay window, secure channel, re-key) ->
`protocol/` (header, negotiation, strict parsers, handshake, cookie front door) -> `crypto/` (registry, ML-KEM, ML-DSA, X25519, AEAD, HKDF, key schedule) -> `common/ config/ logging/ security/`.
Details, components, life cycles and extension points: **[docs/architecture.md](docs/architecture.md)**. Wire formats and message flows: **[docs/protocol.md](docs/protocol.md)**.

Project layout:

```
client/ server/        executables (quantum-vpn-client, quantum-vpn-server)
common/ config/ logging/ security/   errors, config parser, logger, file-permission and process-hardening helpers
crypto/                registry, ML-KEM, ML-DSA, X25519, AEAD, HKDF, key schedule, hashes, identity key store
protocol/              packet header, negotiation, strict message parsers, handshake state machines, cookie front door
session/               ReplayWindow, SecureChannel (one key epoch), Session (epochs, re-key, keepalive, expiry)
network/               UDP, TUN, IPv4 inner-packet validation, poll-based bridge
scripts/               opt-in NAT / firewall / route scripts, end-to-end tests, mutation checks
tests/ fuzz/ benchmarks/   tests, qvpn-fuzz (mutation fuzzer), qvpn-bench + bench_e2e.py
docs/                  architecture, protocol, cryptography, threat-model, security, ROUTING, TESTING, benchmarking
config/                server.conf.example, client.conf.example
```

## 4. Features

* `quantum-vpn-server` / `quantum-vpn-client`: a point-to-point tunnel between **one server and one client at a time**.
* **Algorithm negotiation.** The client offers key-exchange modes (`modes` in `client.conf`), the server picks the
  first of its own `allowed_modes` that the client offered. Available: `hybrid` (X25519 + ML-KEM-768, default) and
  `pqc` (ML-KEM-768 only). Classical-only is recognised and **always refused**.
* **Downgrade protection and transcript binding.** The server's ML-DSA-65 signature covers a SHA-384 hash of the
  *client's own ClientHello* plus the ServerHello, and the session keys are derived from a hash of the entire
  handshake. Editing the offer, the selection, a random, a public key, or the client's X25519 share in flight makes
  the client's verification fail (each case is tested).
* **Server authentication** against a pinned ML-DSA-65 public key (WireGuard-style). The client fails closed.
* **Explicit key confirmation.** Both sides exchange HMAC "finished" values over the transcript; the client releases
  no traffic keys until the server has proven it derived the same keys over the same transcript.
* **Session IDs, versioned packets, replay protection.** Every data packet carries `version | type | session id |
  sequence`, all authenticated. The receiver keeps a 2048-packet replay window and rejects duplicates, packets that
  are too old, wrong-session and malformed packets.
* **Nonces from the sequence number.** No nonce is transmitted and none can repeat (details in [docs/cryptography.md](docs/cryptography.md)).
* **Routing / NAT / firewall (Phase 11), all opt-in.** `scripts/qvpn-server-nat.sh` and `scripts/qvpn-client-route.sh`
  show exactly what they will change (`plan`), change nothing without confirmation (`apply`), and undo exactly that
  (`down`). Server: `ip_forward`, masquerade, and one self-contained nftables table (anti-spoofing, tunnel clients may only
  reach the WAN, MSS clamp, optional host-access block). Client: server host route plus two split default routes. The
  binaries themselves never touch routes, sysctls, firewall or DNS. Full description, exact changes and limits:
  [docs/ROUTING.md](docs/ROUTING.md).
* **Inner-packet validation.** Every decrypted packet must be well-formed IPv4; on the server its source must be inside the
  VPN subnet, on the client its destination must be the client's tunnel address. Anything else is dropped and counted.
* **Key rotation (Phase 10).** Inside a running session the two sides run a fresh ML-KEM-768 (+ X25519 in hybrid mode)
  exchange and move to new keys without dropping the tunnel. Triggers: elapsed time (`rekey_interval`, default 1 h),
  packets sent (`rekey_after_packets`, default 2^30), or manually (`kill -USR1 <pid>` on either side). Lost
  messages are retransmitted, simultaneous re-keys resolve to one, the old keys stay receivable for 10 s and are then
  erased. Details in [docs/protocol.md](docs/protocol.md).
* **Session expiry.** A session ends at `session_lifetime` (default 24 h) no matter how often it was re-keyed, and also
  if the packet hard cap is hit or a peer never confirms a re-key it answered. The end is announced with an authenticated CLOSE.
  A client with `reconnect = yes` then performs a new handshake (fresh session ID, fresh keys) and keeps its TUN device.
* **Authenticated CLOSE and reconnect.** A client that exits cleanly sends a CLOSE; the server then listens for a new
  session (fresh session ID and keys) without restarting.

Also: algorithm negotiation with **crypto-agility** (ML-KEM-512/768/1024, ML-DSA-44/65/87, AES-256-GCM / ChaCha20-Poly1305, HKDF-SHA-384 / -SHA-512; defaults unchanged, extra choices opt-in),
a stateless **cookie front door** against amplification, keepalive / dead-peer detection, an optionally **encrypted identity key at rest**, privilege drop and process hardening,
a mutation **fuzzer**, an ASan/UBSan build option and a measured **benchmark** suite.

## 5. Cryptographic algorithms

| Purpose | Algorithm | Provided by |
|---|---|---|
| Post-quantum KEM | **ML-KEM-768** (default), ML-KEM-512, ML-KEM-1024 (FIPS 203) | liboqs 0.15.0 (pinned commit) |
| Post-quantum signature | **ML-DSA-65** (default), ML-DSA-44, ML-DSA-87 (FIPS 204); SLH-DSA reserved, **not implemented** | liboqs |
| Classical key exchange | X25519 (RFC 7748), in the hybrid modes | OpenSSL |
| KDF | **HKDF-SHA-384** (default), HKDF-SHA-512 (RFC 5869) | OpenSSL |
| Transcript hash / key confirmation | SHA-384 / HMAC-SHA-384 (fixed) | OpenSSL |
| Data encryption | **AES-256-GCM** (default), ChaCha20-Poly1305 (RFC 8439) | OpenSSL |
| Identity key at rest (optional) | scrypt (N=2^15, r=8, p=1) + AES-256-GCM | OpenSSL |

Why these, what ML-KEM and ML-DSA do, why symmetric encryption and hybrid mode are still needed, key derivation, nonces, replay protection, authentication and key rotation:
**[docs/cryptography.md](docs/cryptography.md)**. **No cryptographic primitive is implemented in this repository.** The handshake and key schedule are a custom composition of standard parts that has **not been formally analysed or independently reviewed**.

## 6. Security model

Intended protection: a passive eavesdropper who records traffic today and may have a quantum computer later (hybrid key exchange); an active on-path attacker who modifies, replays, injects or downgrades (signed transcript, pinned server key, AEAD, replay window, key confirmation); spoofed-source floods used for reflection or state exhaustion (cookie, rate limits).
**Not** protected: compromised endpoints, a malicious server or operator, metadata and traffic analysis, volumetric floods, leaks outside the tunnel (no kill switch), and there is **no client authentication**.
Trust anchor: the server public key pinned in the client config, obtained out of band.
Full analysis: **[docs/threat-model.md](docs/threat-model.md)** (assets, adversaries, threat table with test evidence, out-of-scope list) and **[docs/security.md](docs/security.md)** (properties vs evidence, safe operation, limitations).

## 7. Requirements

* Linux (developed for Fedora; tested on Debian/Ubuntu-family), x86-64
* A C++20 compiler (GCC ≥ 11 / Clang ≥ 14), CMake ≥ 3.20, Git
* OpenSSL **development headers**
* Root or `CAP_NET_ADMIN` and `/dev/net/tun` to run the VPN and the TUN tests
* **Network access to GitHub at configure time** (CMake downloads liboqs)

```bash
# Fedora
sudo dnf install gcc-c++ cmake git openssl-devel iproute iputils
# Debian / Ubuntu
sudo apt install build-essential cmake git libssl-dev iproute2 iputils-ping
```

Offline / GitHub blocked? Clone liboqs yourself at commit `97f6b86b1b6d109cfd43cf276ae39c2e776aed80` and run
`cmake .. -DFETCHCONTENT_SOURCE_DIR_LIBOQS=/path/to/liboqs`.

## 8. Installation

```bash
unzip quantum-safe-vpn-phaseNN.zip && cd quantum-safe-vpn      # NN = the phase archive you have
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j"$(nproc)"
cd build && ctest --output-on-failure                         # 40 tests; root-only ones are skipped without sudo
```

The first build compiles liboqs (a few minutes). Executables: `build/quantum-vpn-server`, `build/quantum-vpn-client` (plus `qvpn-fuzz`, `qvpn-bench`).
Optional benchmark tools: `iperf3`. Sanitizer build: `cmake -B build-asan -DQVPN_SANITIZE=ON` (see [docs/TESTING.md](docs/TESTING.md)).

## 9. Server setup

```bash
cp config/server.conf.example server.conf          # edit if needed
sudo build/quantum-vpn-server --config server.conf
```

On first start the server generates its ML-DSA identity (`server_identity.key`, mode 0600, **keep it private**) and logs
`Identity public key (copy into clients' server_public_key_hex): <hex>` (2624, 3904 or 5184 hex characters for ML-DSA-44/65/87). Open **UDP port 51820** (or your `listen_port`) in the server's firewall.
Optional: encrypt the key (`identity_passphrase_file`, `--encrypt-key`), `run_as_user`, `lock_memory`; internet access for the client through the opt-in scripts (below).

## 10. Client setup

Copy the server's public key hex into the client config **over a channel you trust**:

```bash
cp config/client.conf.example client.conf
#   server                = <server IP>
#   server_public_key_hex = <the hex string from the server log>
sudo build/quantum-vpn-client --config client.conf
ping 10.8.0.1          # the server's tunnel address
```

Stop the client with Ctrl-C: it sends an authenticated CLOSE and the server goes back to listening (a client that dies silently is dropped after `idle_timeout`, default 120 s).
Everything on one machine needs the client in a network namespace (`scripts/e2e_netns_test.sh`, run by `sudo ctest -R e2e_netns`).

## 11. Configuration

### Config keys

| `server.conf` | default | meaning |
|---|---|---|
| `listen_port` | required | UDP port |
| `tun_name` / `tun_address` / `tun_prefix` / `mtu` | `qvpn0` / `10.8.0.1` / 24 / 1400 | tunnel interface |
| `identity_key_path` | `server_identity.key` | ML-DSA key (created if missing); its algorithm is inferred from its size |
| `signature_algorithm` | `ml-dsa-65` | `ml-dsa-44`/`ml-dsa-65`/`ml-dsa-87`; used **only** when a new identity key is created, an existing key keeps its own algorithm. `slh-dsa*` is refused with an explanation |
| `allowed_modes` | `hybrid` | comma list, most preferred first: `hybrid`, `hybrid-512`, `hybrid-1024`, `pqc`, `pqc-512`, `pqc-1024` (`hybrid-768`/`pqc-768` also accepted) |
| `ciphers` | `aes-256-gcm` | comma list, most preferred first: `aes-256-gcm`, `chacha20-poly1305` |
| `kdfs` | `hkdf-sha384` | comma list, most preferred first: `hkdf-sha384`, `hkdf-sha512` |
| `log_level` | `info` | `debug`/`info`/`warn`/`error` |
| `rekey_interval` | `3600` | seconds of an epoch before a re-key is started (>= 1) |
| `rekey_after_packets` | `1073741824` | packets sent in an epoch before a re-key is started (>= 16); sending stops at twice this without a completed re-key |
| `session_lifetime` | `86400` | seconds until the session ends, re-keyed or not (>= 1) |
| `keepalive_interval` / `idle_timeout` | `25` / `120` | seconds, both sides; `0` = off; `idle_timeout` must be >= 3 x `keepalive_interval` |
| `require_cookie` | `yes` | address-validation Retry before any handshake work (server). `no` re-opens the amplification hole |
| `max_half_open` / `handshake_timeout` | `8` / `10` | handshakes in progress at once (1-1024) / seconds each may take (1-120) |
| `handshake_rate_per_source` / `handshake_rate_global` | `1` / `20` | cookie-verified hellos per second per source (burst 3x) / overall (burst 2x) |
| `identity_passphrase_file` | unset | file (mode 0600, yours) with a passphrase of 8-1024 bytes; the identity key is then stored encrypted |
| `run_as_user` | unset | drop root to this user after TUN/socket/log file are open (server: before accepting clients; client: right after the TUN device is up) |
| `lock_memory` | `no` | `mlockall`; the program refuses to start if the kernel refuses |
| `log_file` / `redact_addresses` | unset / `no` | also log to a file created 0600 / replace `ip:port` by a per-run pseudonym `<peer-xxxxxxxx>` |

`quantum-vpn-server --config server.conf --encrypt-key` converts an existing plaintext identity key (same identity, same
public key) to the encrypted format and exits. A plaintext key plus a configured passphrase is refused (no silent downgrade),
and an encrypted key without a passphrase is refused. **Back up the passphrase: without it the identity is gone.**
Keys, passphrase files and log files must be regular files you own with mode 0600 and not symlinks; the config file must not be
writable by group/others. These are hard errors, not warnings.

`kill -USR1 <pid>` triggers a manual re-key of the current session in either binary. `client.conf` additionally has
`reconnect = yes|no` (default `no`): when the session ends by lifetime, failure or server CLOSE, handshake again and keep
the TUN device. (The very first connection attempt failing is always fatal.) The client accepts the same `rekey_*` and
`session_lifetime` keys; the two sides enforce their own values independently.

`client.conf`: `server`, `port`, `server_public_key_hex` (required; 2624, 3904 or 5184 hex chars for ML-DSA-44/65/87), `modes` (default `hybrid`; the
modes the client offers and accepts), `ciphers` (default `aes-256-gcm`), `kdfs` (default `hkdf-sha384`; both are offered and accepted, any order), plus the same `tun_*`, `mtu` and `log_level` keys (client default address `10.8.0.2`).
A typo or an unsupported mode name is a hard configuration error, never a silent fallback.

## 12. Running the VPN

```bash
sudo build/quantum-vpn-server --config server.conf       # machine A
sudo build/quantum-vpn-client --config client.conf       # machine B
kill -USR1 <pid>                                          # optional: manual re-key (either side)
```

**Giving the client Internet access (optional, opt-in).** The tunnel by itself only connects 10.8.0.1 and 10.8.0.2. Read [docs/ROUTING.md](docs/ROUTING.md) first; each script starts with `plan`, which changes nothing:

```bash
sudo scripts/qvpn-server-nat.sh plan  --wan <wan-interface> --tun qvpn0      # then: apply   (undo: down)
sudo scripts/qvpn-client-route.sh plan  --server-ip <server IPv4> --tun qvpn0   # then: apply   (undo: down)
```

There is **no kill switch** and DNS is not managed; see the limitations.

## 13. Testing

```bash
cd build && ctest --output-on-failure        # 40 tests; run with sudo to include the TUN and network-namespace end-to-end tests
```
Unit, integration, security and end-to-end tests, always-on `CHECK` assertions, fake-clock session tests, 8 fuzz targets (`qvpn-fuzz`, seeded mutation fuzzing, not coverage-guided), ASan/UBSan build, and mutation checks (frontend 11/11, re-key 11, fuzzer 5/5).
Tests that need privileges exit 77 and are reported as *skipped*. Run the `e2e_*` tests one at a time. Which test covers which security claim, the fuzz results and what is **not** established: **[docs/TESTING.md](docs/TESTING.md)**.

## 14. Benchmarking

`build/qvpn-bench all --pin 0` (in-process, no root) and `sudo python3 benchmarks/bench_e2e.py build` (real binaries in a network namespace, needs iperf3).
On a 2-vCPU 2.3 GHz cloud VM: the complete in-process handshake takes about 0.21 ms (PQC) and 0.42 ms (hybrid), because X25519 (about 100 us per peer through OpenSSL here) costs
far more than ML-KEM-768 (about 7-9 us per operation); the handshake moves about 6 KB. The data channel adds 36 bytes per packet (64 with IPv4+UDP). Through a real tunnel over a veth pair the
VM reached roughly 0.8-1.4 Gbit/s TCP, with packet loss and many TCP retransmits under heavy load that were not investigated. **These numbers are not a claim about speed on other hardware and no
comparison with other VPNs was made.** "Classical" has no column of its own: classical-only key exchange is refused by design.

## 15. Security limitations

The honest, complete list is in **[docs/security.md](docs/security.md#4-known-limitations-consolidated)**; the most important ones:

* Not audited; the handshake and key schedule are a **custom design**, not formally analysed.
* **No client authentication**; one client at a time; a wrong or attacker-supplied pinned key defeats everything.
* **No kill switch**; DNS/IPv6 leaks are not handled; firewall rules are runtime-only.
* Volumetric floods are not defended; an on-path attacker can always cause timeouts.
* Re-keying does not recover from an active key compromise.
* The identity key is plaintext by default (mode 0600) unless you configure a passphrase; wiping secrets is best-effort; privilege drop is partial (no seccomp).
* Metadata (sizes, timing, endpoints) is visible; IPv4 UDP only.
* SLH-DSA is not implemented; ML-KEM-512 is weaker and opt-in; `pqc` mode has no classical backstop.
* liboqs is research-oriented; ML-KEM/ML-DSA are comparatively young assumptions.
* Fuzzing is short and blind; no side-channel testing; benchmarks are from one noisy VM.

## 16. Future work

Ideas, none of which is implemented or promised: independent security review and a formal analysis of the handshake; client authentication / multiple clients; a kill switch and DNS management; IPv6; SLH-DSA (needs fragmentation of large handshake messages);
coverage-guided fuzzing (libFuzzer/AFL++) and longer campaigns; seccomp/sandboxing; profiling and tuning the data path (the benchmark showed packet loss under load that was not investigated); packaging (RPM/DEB, systemd units).

## 17. License

MIT. See `LICENSE`. liboqs (MIT) and OpenSSL (Apache-2.0) are fetched or linked separately under their own licences.
