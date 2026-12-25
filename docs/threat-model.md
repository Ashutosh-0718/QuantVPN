# Threat model

> Educational / research software. Not audited. This document states what the design **intends** to resist, what it does not, and which
> test (if any) covers each claim. A claim without a test is marked *untested*. Nothing here is a guarantee against every possible future quantum attack.

## 1. What is being protected

| Asset | Why it matters |
|---|---|
| **Confidentiality and integrity of tunnelled IP packets** | the purpose of the VPN |
| **Server identity key** (ML-DSA private key, `server_identity.key`) | whoever holds it can impersonate the server to every client that pinned its public key |
| **Session keys** (per-direction AEAD keys, finished-MAC keys, re-key secret) | decrypt/forge one session's traffic |
| **Availability** of the server's UDP port and handshake capacity | a VPN that cannot be reached protects nothing |
| **The pinned server public key in each client config** | if an attacker can substitute it, authentication is void |

## 2. Trust assumptions

1. The **client obtains the server's public key over a trustworthy channel** (out of band). There is no PKI, no certificate and no trust-on-first-use: the pinned key *is* the trust anchor.
2. The **endpoints are not compromised** (no malware, no root attacker, no stolen disk, no hostile hypervisor).
3. **liboqs (ML-KEM, ML-DSA) and OpenSSL (X25519, AES-GCM, ChaCha20-Poly1305, HKDF, SHA-2, HMAC, RNG) are correct and constant-time enough.** This project implements none of them and verifies none of this.
4. The Linux kernel's TUN device, UDP stack and CSPRNG behave as documented.
5. The ML-KEM and ML-DSA hardness assumptions hold (they are comparatively young; this is why the default is hybrid).
6. The **server operator is honest**: the server sees all client traffic in clear. Authentication proves *which key* answered, not that its owner is trustworthy.

## 3. Adversaries

| ID | Adversary | Capabilities assumed |
|---|---|---|
| A1 | **Passive network eavesdropper** | records all packets, now and forever ("harvest now, decrypt later"); has no quantum computer today but may have one later |
| A2 | **Active on-path attacker (MITM)** | can drop, delay, reorder, replay, modify and inject packets between client and server; cannot break the primitives or steal keys |
| A3 | **Off-path attacker** | can send packets with arbitrary (including spoofed) source addresses to the server; cannot see the traffic |
| A4 | **Malicious unauthenticated client** | can complete handshakes with the server (there is no client authentication) and send arbitrary tunnel traffic |
| A5 | **Future quantum adversary** | can break X25519 (and any classical-only scheme) on recorded data; assumed *not* able to break ML-KEM or AES-256 |
| A6 | **Local unprivileged user on an endpoint** | can read world-readable files, list processes, try to read secret files |
| A7 | **Authenticated-but-buggy/hostile peer** | holds valid session keys (e.g. a compromised client) and sends malformed tunnel or re-key payloads |

## 4. Threats, mitigations, evidence

| # | Threat | Adversary | Mitigation in this design | Test evidence |
|---|---|---|---|---|
| T1 | Record traffic now, decrypt after X25519 is broken | A1, A5 | session keys derive from ML-KEM **and** X25519 (hybrid, default); PQC-only mode available | key-schedule tests (every input changes every output); `test_hybrid_handshake`; no test can show quantum resistance |
| T2 | Impersonate the server | A2 | ML-DSA signature over the full transcript, verified against the **pinned** key; client fails closed | `test_handshake_v1` (attacker with its own valid key, swapped keys, bit flips across ServerHello), `test_negotiation_matrix`, `e2e_netns` wrong-key cases |
| T3 | Downgrade the algorithms | A2 | the signature covers the client's offers and the server's selection; the client checks the selection against its own preferences *and* what it offered; classical-only is refused | `test_handshake_v1`, `test_negotiation_matrix` (every axis), fuzz `handshake_flow` |
| T4 | Replay a recorded handshake / packets | A2 | fresh session id and randoms per handshake; AEAD sequence numbers + 2048-packet replay window checked before and advanced after authentication | `test_replay_window`, `test_secure_channel`, `test_tun_secure_bridge`, `test_session`, fuzz `channel` |
| T5 | Modify packets in flight | A2 | AEAD tag over header (AAD) and payload | single-bit-flip tests over every byte of a packet; fuzz `channel` |
| T6 | Make the two sides derive different keys silently | A2 | finished-MAC exchange (both directions) over the transcript before any data flows | tampered ClientFinish/ServerConfirm tests; fuzz `handshake_flow` |
| T7 | Use the server as a reflection/amplification point | A3 | ClientHello padded to 256 B; unverified sources only receive a 74-byte Retry (stateless HMAC cookie bound to address:port and client random); no KEM/signature work or state before the cookie | `test_server_frontend`, fuzz `frontend` |
| T8 | Exhaust handshake state or CPU | A3, A4 | `max_half_open` cap, per-source and global rate limits, handshake timeout | `test_server_frontend`, `e2e_flood` (see limits below) |
| T9 | Spoof inner source addresses through the tunnel | A4 | server drops inner packets whose source is outside the VPN subnet or is .0/.1/.255; nftables anti-spoofing in the optional script | `test_ip_packet`, `e2e_routing`, `e2e_firewall`, fuzz `ip` |
| T10 | Reach the server host or the LAN through the tunnel | A4 | optional nftables table: tunnel clients may only reach the WAN; host-access block (opt-in) | `e2e_firewall`, `e2e_routing` |
| T11 | Steal the identity key from disk | A6 | file mode 0600 enforced (hard error otherwise); optional scrypt + AES-256-GCM encryption at rest | `test_identity_key_store`, `test_key_protection`, `e2e_hardening` |
| T12 | Read secrets from a core dump / memory | A6 | `PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`, `umask 077`, optional `mlockall`, best-effort zeroization | `test_process_hardening`, `e2e_hardening` (a same-uid process cannot read the environment) |
| T13 | Parser bugs reachable from the network | A2, A3, A7 | strict bounds-checked reader; exact lengths; canonical encodings; nothing is parsed before authentication except the handshake messages and the 10-byte header | `test_handshake_messages`, `test_malformed_input`, fuzz `messages`/`header`/`session` (ASan+UBSan) |
| T14 | Key compromise of one epoch exposes other epochs | A2 | re-key mixes fresh ML-KEM/X25519 secrets; old keys erased after 10 s | `test_session`, `e2e_netns` re-key cases |
| T15 | Nonce reuse | - | nonce = per-direction IV ‖ 64-bit sequence, one key per direction and epoch; the sender throws rather than wrap | `test_secure_channel` (exhaustion refuses), `test_session` |
| T16 | Misconfiguration that silently weakens security | operator | unknown algorithm names, duplicates, typos and unsupported combinations are hard errors; no silent fallback | `test_config`, `test_suites`, `test_crypto_agility`, `test_example_configs` |

## 5. Explicitly out of scope (no protection claimed)

* **Endpoint compromise**: malware, a root attacker, a stolen unencrypted identity key, a hostile hypervisor, cold-boot attacks.
* **A malicious or compromised VPN server** (it sees everything) and the **server operator's logs**.
* **Client authentication**: anyone who can reach the port can establish a tunnel (A4 is *accepted*, only constrained by the inner-packet filter, the firewall script and the single-client limit).
* **Traffic analysis and metadata**: packet sizes, timing, volume, the fact that a VPN is in use and the endpoints' IP addresses are visible. There is no padding or cover traffic.
* **Volumetric denial of service**: floods that saturate the link or the CPU (the cookie only stops *amplification* and *state* exhaustion). Needs upstream filtering.
* **On-path denial of service**: an attacker who drops packets can always end a session (idle timeout, failed re-key).
* **Side channels** (timing, cache, power) in the underlying libraries: assumed handled by them, not measured here.
* **DNS and IPv6 leaks, kill switch**: the scripts warn about DNS but do not manage it; IPv6 blocking is untested; there is no kill switch. See `docs/ROUTING.md`.
* **Formal security of the protocol.** The handshake and key schedule are a custom composition of standard parts, reviewed only by the author and the tests. No proof, no third-party audit.
* **Compliance** (FIPS validation, Common Criteria, export/crypto regulations) of this code or of the liboqs build.

## 6. Residual risks worth knowing before running it

1. A wrong or attacker-supplied pinned key defeats everything else.
2. The identity key is stored in plaintext by default (mode 0600) unless a passphrase file is configured.
3. Quantum resistance is only as good as ML-KEM/ML-DSA and the liboqs implementation; `pqc`-only mode has no classical backstop.
4. The system has not been reviewed by anyone outside this project. Do not protect anything you cannot afford to lose.
