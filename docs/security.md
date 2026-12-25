# Security

> **Educational / research software. Not audited, not production-ready.** This document lists what the project claims, how each claim was checked,
> how to operate it more safely, and everything known to be weak. It follows the development rules of the specification: no invented primitives,
> no logged secrets, validated network input, fail closed, and **no security property claimed without a test**.

## 1. Security properties and their evidence

| Property | Mechanism | Evidence (tests) | Not established |
|---|---|---|---|
| Server authentication | ML-DSA signature over the transcript, pinned public key | `test_handshake_v1`, `test_negotiation_matrix`, `e2e_netns` (wrong / placeholder key refused) | no client authentication; trust in the pinned key is out of band |
| Downgrade resistance | signed offers + selection, client-side checks, classical-only never accepted | `test_handshake_v1`, `test_negotiation_matrix` (3 axes x edits), fuzz `handshake_flow`, 4 manual mutation checks | not formally analysed |
| Hybrid key exchange | keys depend on ML-KEM and X25519 secrets | key-schedule tests, `test_hybrid_handshake` | quantum resistance cannot be tested; relies on ML-KEM |
| Key confirmation | finished MACs both ways | tampered ClientFinish/ServerConfirm tests | - |
| Confidentiality / integrity of data | AES-256-GCM or ChaCha20-Poly1305, AAD = header | every-bit-flip tests, known-answer tests, fuzz `channel` | side channels of the libraries |
| Replay protection | sequence numbers + 2048-packet window, advanced only after authentication | `test_replay_window` (400 000 randomized ops vs reference model), through the real stack, re-key traffic replay | packets delayed beyond the window are dropped |
| No nonce reuse | per-direction key and IV, 64-bit counter, refuses to wrap | `test_secure_channel`, `test_session` | - |
| Forward secrecy across epochs | fresh KEM/DH per re-key, old keys erased after 10 s | `test_session`, `e2e_netns` | erasure is best-effort; active compromise not healed |
| Amplification resistance | padding + stateless cookie + 74-byte Retry | `test_server_frontend`, fuzz `frontend`, 11/11 mutants (`mutation_check_frontend.sh`) | volumetric floods not defended |
| Input validation | strict, canonical, exact-length parsers; inner-packet validation | `test_handshake_messages`, `test_malformed_input`, `test_ip_packet`, 8 fuzz targets, ASan/UBSan | fuzzing is blind (not coverage-guided) and short |
| Secrets not logged | log events never include key material | `test_session` (log events only) | the daemons' complete logs were not scanned systematically |
| Key at rest | optional scrypt + AES-256-GCM; strict file permissions (hard errors) | `test_identity_key_store`, `test_key_protection` | plaintext by default; passphrase file must be protected by you |
| Process hardening | no core dumps, non-dumpable, umask 077, optional `mlockall`, privilege drop | `test_process_hardening`, `e2e_hardening` | no seccomp, no sandbox; client handshake runs as root |
| Fail-closed configuration | unknown/duplicate/unsupported values are errors | `test_config`, `test_suites`, `test_crypto_agility`, `test_example_configs` | - |

Tests are described in `docs/TESTING.md`; measured performance is in `docs/benchmarking.md`.

## 2. Secure-development rules and how they were applied

| Rule | How |
|---|---|
| Never invent primitives; never implement ML-KEM/ML-DSA | liboqs and OpenSSL only; the repository contains composition code only |
| No hard-coded secrets | keys are generated per handshake / per identity; the only constants are public labels and salts |
| Never log secrets | log calls take lengths, ids and names, never key bytes (the identity *public* key is logged on purpose); optional endpoint redaction |
| Never reuse an AEAD nonce | see `cryptography.md` section 7 |
| Validate all network input | exact-length, exact-type parsers; counters for every drop reason |
| Fail safely | no reply on invalid handshake messages; client aborts on any verification failure; sender refuses instead of wrapping counters |
| Secure randomness | `RAND_bytes` for keys, randoms, session ids, cookies secrets |
| Crypto code isolated from networking | `crypto/` does not include `network/`, `session/` or `protocol/` (checked by `grep`); protocol parsing (`protocol/*/messages`, `byte_io`) has no crypto calls |
| Clear interfaces | registry (`crypto_provider`), `SecureChannel`, `Session`, `ServerFrontend`, `ClientHandshake` / `ServerHandshake` |
| Maintain crypto-agility | one algorithm registry, negotiated and signed (see `cryptography.md` section 10) |
| Don't claim untested properties / don't fabricate benchmarks | this table; benchmark numbers are copied from raw output kept in `benchmarks/results/` |

## 3. Operating it more safely

1. **Pin the right key.** Copy `server_public_key_hex` from the server log over a channel you trust (not the same untrusted network). Compare it on both machines.
2. **Protect the identity key.** `chmod 600` is enforced, but also encrypt it: set `identity_passphrase_file` (a separate file, mode 0600, on a different path/medium if you can) and run `quantum-vpn-server --encrypt-key` once. Back up the passphrase; without it the identity is gone. If a key leaks, generate a new one and re-pin every client.
3. **Run unprivileged where possible.** Set `run_as_user`; consider `lock_memory = yes`; keep `log_level = info` (not `debug`) in production; use `log_file` and `redact_addresses = yes` if logs leave the machine.
4. **Keep `require_cookie = yes`** (default). Turning it off re-opens amplification.
5. **Firewall:** allow only the UDP port in; use the opt-in scripts (`plan` first) for NAT and anti-spoofing; know their limits (`docs/ROUTING.md`). There is **no kill switch**: if the client dies, traffic uses the normal route.
6. **Keep defaults unless you have a reason.** Hybrid + ML-DSA-65 + AES-256-GCM + HKDF-SHA-384. Enabling `pqc` removes the classical backstop; ML-KEM-512 is NIST category 1 only; ChaCha20-Poly1305 mainly helps CPUs without AES instructions.
7. **Rebuild with the pinned liboqs** and update when liboqs publishes security fixes; this project does not track them automatically.
8. **Do not expose it as a multi-user service**: one client at a time, no client authentication.

## 4. Known limitations (consolidated)

**Protocol / design**
* No client authentication; one session at a time; a refused handshake gets no reply (indistinguishable from loss).
* The handshake, key schedule and hybrid combiner are a **custom design**, not formally verified or independently reviewed.
* Re-key does not recover from an active key compromise (the next epoch is authenticated only by the current keys).
* Session ends are announced by CLOSE only; an on-path attacker can always cause timeouts. The epoch counter is 16 bits.
* Packet sizes and timing are visible; no padding, no cover traffic; IPv4 UDP only.
* One signature algorithm per server identity; SLH-DSA reserved and not implemented; the transcript hash / finished MACs are fixed to SHA-384.

**Availability**
* Volumetric floods are not defended (sandbox: about 7 % loss at about 5 000 junk packets per second on 2 vCPUs, none at about 1 000/s). A verified attacker can occupy handshake slots.
* Under heavy iperf3 load in the benchmark VM the tunnel dropped packets (UDP 2-21 % at 200 Mbit/s; many TCP retransmits); the cause was not investigated (`docs/benchmarking.md`).

**Host**
* No kill switch; IPv6 blocking untested; DNS not managed; firewall rules are runtime-only and do not integrate with ufw/firewalld/Docker; no per-client addressing.
* Privilege drop is partial: no seccomp, no chroot/namespaces; the client handshake runs as root before the TUN device exists; the TUN device and socket stay open in the server after the drop.
* Key and passphrase wiping is best-effort; swap and allocator copies are not controlled (except with `lock_memory`). Address redaction is pseudonymisation only.

**Testing**
* Blind (not coverage-guided), short fuzz campaigns; compiled binaries' socket and TUN loops are covered by end-to-end tests but not fuzzed; no side-channel testing; loss/reordering are simulated, not tested on real impaired networks; no soak tests.
* liboqs and OpenSSL internals are trusted, not audited here.

**Cryptography / dependencies**
* liboqs is a research-oriented library whose own documentation advises caution for production; it is used inside a hybrid by default. Its constant-time behaviour is assumed.
* The post-quantum assumptions (ML-KEM, ML-DSA) are comparatively young and could be weakened by future cryptanalysis.

## 5. Reporting a vulnerability

This is a learning project without a security team or a support commitment. If you find a flaw, open an issue (or contact the maintainer) with a minimal reproduction, ideally a failing `qvpn-fuzz --replay` input or a test. Do not deploy it to protect real users before an independent security review.
