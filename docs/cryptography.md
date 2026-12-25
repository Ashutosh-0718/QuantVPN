# Cryptography

> Educational / research software. No cryptographic primitive is implemented in this repository: ML-KEM and ML-DSA come from **liboqs**
> (pinned commit, minimal build), everything else from **OpenSSL**. The only cryptographic *logic* written here is the composition: the
> key schedule, the transcript binding, the hybrid combination, the nonce construction and the identity-key-at-rest format.
> That composition is **not formally analysed and not independently reviewed.**

## 1. The building blocks and what each one is for

| Job | Primitive | Standard | Why this one |
|---|---|---|---|
| Establish a shared secret that survives a quantum adversary | **ML-KEM** (-768 default; -512, -1024 optional) | NIST FIPS 203 | the standardised lattice KEM; small enough (1184-byte key, 1088-byte ciphertext at level 768) to fit a single UDP datagram |
| Authenticate the server | **ML-DSA** (-65 default; -44, -87 optional) | NIST FIPS 204 | the standardised lattice signature; fits one datagram (3309-byte signature at level 65). SLH-DSA (hash-based) was considered but its 8-50 KB signatures do not fit the datagram limit, so it is reserved but **not implemented** |
| Classical key exchange (hybrid safety net) | **X25519** | RFC 7748 | mature, fast, tiny shares; protects the session if a flaw is found in ML-KEM |
| Turn secrets into keys | **HKDF** with SHA-384 (default) or SHA-512 | RFC 5869 | standard extract-and-expand; domain separation through distinct labels |
| Hash the handshake transcript, confirm keys | **SHA-384**, **HMAC-SHA-384** (fixed, not negotiated) | FIPS 180-4, RFC 2104 | one fixed hash keeps the signed/confirmed transcript unambiguous whatever KDF is negotiated |
| Encrypt and authenticate data | **AES-256-GCM** (default) or **ChaCha20-Poly1305** | NIST SP 800-38D, RFC 8439 | standard AEADs; ChaCha20 is the alternative for CPUs without AES instructions |
| Randomness | `RAND_bytes` | OpenSSL | the system CSPRNG via OpenSSL |
| Protect the identity key at rest (optional) | **scrypt** (N=2^15, r=8, p=1) + AES-256-GCM | RFC 7914 | memory-hard passphrase stretching; header authenticated as AAD |

The choices are conservative on purpose: NIST-standardised PQC parameter sets, NIST/IETF classical primitives, no custom ciphers, no
truncated or home-made MACs.

## 2. What ML-KEM does (and does not)

A **key encapsulation mechanism** has three operations:

1. `KeyGen() -> (public key, secret key)`
2. `Encapsulate(public key) -> (ciphertext, shared secret)`
3. `Decapsulate(secret key, ciphertext) -> shared secret`

In the handshake the *server* generates a fresh ML-KEM key pair per handshake and sends the public key in the ServerHello; the *client*
encapsulates to it and sends the ciphertext in the ClientFinish; the server decapsulates. Both now hold the same 32-byte secret, which an
eavesdropper cannot compute. ML-KEM's security is based on a lattice problem (module learning-with-errors) that is believed hard for classical *and* quantum
computers; X25519's discrete-log problem is not, which is the reason for adding ML-KEM. ML-KEM does **not** authenticate anyone (anybody can
encapsulate to a public key) and its output is not used directly as an encryption key: it only feeds the key schedule.
The key pair is ephemeral (new for every handshake) and the code wipes it after use on a best-effort basis, so recorded traffic does not depend on the server's long-term identity key, which only signs.

## 3. What ML-DSA does (and does not)

A **signature scheme** lets the holder of a private key produce a signature that anyone with the public key can verify. The server signs
`SHA-384(ClientHello ‖ ServerHello-without-signature)` with context string `qvpn-v1-server-auth`; the client verifies it against the public key
**pinned in its configuration** (obtained out of band). This proves that the party that selected these algorithms, chose this ML-KEM public key
and answered *this* client's hello holds the private key. It does **not** prove the server is trustworthy, and it authenticates the *server only*: there is no client authentication.
The signature algorithm is a property of the server's identity key (its size selects ML-DSA-44/65/87); the client offers exactly the algorithm
of the key it pinned.

## 4. Why symmetric encryption is still needed

Public-key primitives (KEM, signatures) are slow, produce large outputs and can only protect small messages. They are used once per
session (and once per re-key) to agree on keys and authenticate. The actual traffic, many gigabytes, is protected by a **symmetric AEAD** keyed
with the derived 256-bit keys. Symmetric ciphers with 256-bit keys are not known to be broken by quantum computers: the best known quantum attack (Grover) roughly halves the
effective key length, leaving about 128 bits, which is still considered safe. This is why the quantum-relevant work is in the key exchange, not the data channel.

## 5. Why hybrid mode is useful

`hybrid` derives the session keys from **both** an ML-KEM secret and an X25519 secret. An attacker must break *both* to recover the keys:

* if X25519 falls to a quantum computer, ML-KEM still protects recorded traffic;
* if a weakness is found in ML-KEM or in its liboqs implementation (the schemes and implementations are young), X25519 still protects against today's attackers.

The cost is one more key share and a few hundred microseconds of CPU (measured: `docs/benchmarking.md`). The `pqc` mode (ML-KEM only) exists for comparison and for
environments that require it, and it has **no classical backstop**. Classical-only is refused by the protocol. The combination is a hand-composed
concatenate-then-KDF construction, which is a common approach but not a formally analysed one.

## 6. Key derivation

```
IKM  = ss_ML-KEM                      (pqc modes)
IKM  = ss_ML-KEM ‖ ss_X25519          (hybrid modes; ML-KEM secret first)

H_keys  = SHA-384( ClientHello ‖ ServerHello ‖ ClientFinish-without-MAC )          // everything negotiated and exchanged, incl. the KEM ciphertext
PRK_i   = HKDF-Extract(salt = "qvpn-v1-hkdf-salt", IKM)                           // hash = negotiated KDF (SHA-384 or SHA-512)
output  = HKDF-Expand( "qvpn-v1" ‖ " c2s key" | " s2c key" | " c2s iv" | " s2c iv" | " c2s finished" | " s2c finished" | " rekey secret"
                       ‖ mode_id(2) ‖ H_keys,  length )
```

Outputs: two 32-byte AEAD keys (one per direction), two 4-byte nonce prefixes, two 48-byte finished-MAC keys, one 48-byte re-key secret.
Each is a separate HKDF call with a distinct label, so no output reveals another. The transcript hash covers both hellos (so the offered lists, the selection, the randoms and the session id),
every public key, the signature and the ciphertext: **the keys are bound to everything that was negotiated**, and an attacker who changes any of it changes the keys. Raw KEM/DH outputs are never used as keys.

**Key confirmation.** Each side sends `HMAC-SHA-384(finished_key, label ‖ transcript)` (client: over `H_keys`; server: over `H_final`, which also covers the client's MAC). The client releases traffic keys to the
data path only after the server's MAC verifies, so a tampered ciphertext or transcript is detected at handshake time instead of appearing later as silent packet loss.

**Re-key derivation:** `IKM = old_rekey_secret ‖ ss_ML-KEM [‖ ss_X25519]`, salt `qvpn-v1-rekey-salt`, info prefix `qvpn-v1 rekey`, plus the mode, the **new epoch number** and the re-key transcript hash.
Mixing the old secret means the new epoch is derived from, and authenticated by, the current session; the fresh secrets make epochs independent of each other.
See `docs/protocol.md` section 7.

## 7. Nonces and replay protection

* **Nonce (12 bytes)** = 4-byte per-direction IV from the key schedule ‖ 8-byte big-endian packet sequence number. There is one key per direction **per epoch**, the sender increments
  the counter for every packet and the counter restarts at 0 only with new keys, so a (key, nonce) pair is never reused. If the counter would reach 2^64-1 the sender throws instead of wrapping.
  No nonce is transmitted; the sequence number is sent in the clear but authenticated (it is part of the AAD and of the nonce).
* **Replay window:** 2048 packets (bitmap, RFC 6479 style). A packet is checked against the window **before** decryption (cheap rejection) and the window advances only **after** the tag verifies,
  so forged packets cannot move it. Duplicates, packets older than the window, wrong-session and wrong-epoch packets are dropped and counted.
* **AAD** = the 20 header bytes `version ‖ type ‖ session id ‖ epoch ‖ sequence`, so none of these can be altered without detection.

## 8. Authentication, in one paragraph

Server authentication = ML-DSA signature over the transcript, verified with the **pinned** public key; the client aborts if it fails and sends nothing further that depends on the server's secrets.
There is no client authentication: any party that reaches the UDP port can obtain a tunnel (it can still not read other sessions' traffic). The cookie in the front door proves address *reachability*, not identity.

## 9. Key rotation

A **key epoch** is one set of per-direction keys. A re-key runs a fresh ML-KEM (and X25519 in hybrid) exchange inside the existing tunnel, authenticated by the current epoch's keys, and
switches to the next epoch without dropping packets. Triggers: elapsed time (`rekey_interval`, default 1 h), packets sent (`rekey_after_packets`, default 2^30), or `kill -USR1`.
The old epoch stays receivable for 10 s and is then erased. A session ends at `session_lifetime` (default 24 h) regardless. **Limit:** an attacker holding the *current* epoch's keys can take part in
the next re-key, so rotation limits the damage of a *past* key leak (forward secrecy) but does not heal an *active* compromise; recovery needs a new handshake. Protocol detail: `docs/protocol.md`.

## 10. Crypto-agility

Algorithms are identified by 16-bit ids from one registry (`crypto/crypto_provider/algorithms.*`): key-exchange modes, signature algorithms, ciphers, KDFs. The client offers lists, the server selects
the first of **its own** preference list that the client also offered, and the choice is covered by the signature (downgrade protection). Unknown ids, duplicate entries and disjoint lists are
rejected, never mapped to a default. Weak or unimplemented options are not silently available: ML-KEM-512 only when both sides list it; SLH-DSA reserved but refused. The transcript hash and finished MACs stay SHA-384 whatever is negotiated.
Adding an algorithm means adding a registry entry, a parser size rule and tests (the matrix test iterates the whole registry).

## 11. What is *not* established

* No formal proof or independent review of the handshake, the key schedule or the hybrid combiner.
* Constant-time behaviour, side-channel resistance and memory zeroization of liboqs/OpenSSL are assumed; this project's own zeroization is best-effort (`OPENSSL_cleanse`) and cannot reach copies made by the allocator, swap or the OS.
* The key schedule has no independent known-answer vectors (it is project-specific); the primitives it uses do (AES-GCM, ChaCha20-Poly1305, X25519, HKDF, SHA-384/HMAC).
* ML-KEM/ML-DSA correctness relies on liboqs; the tests check round trips, sizes and rejection of tampering, not the lattice mathematics.
* The post-quantum guarantees rest on the hardness assumptions behind ML-KEM and ML-DSA, which are comparatively young.
