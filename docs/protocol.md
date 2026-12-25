# Wire protocol (version 4)

> Educational / research software. This is the protocol **as implemented**; the authoritative sources are `protocol/packet/packet.hpp`,
> `protocol/handshake/messages.*`, `protocol/handshake/handshake.*`, `protocol/handshake/server_frontend.*` and `session/*`. All integers are big-endian.
> Versions 1-3 are refused. The protocol is a custom design and has not been formally analysed.

## 1. Transport and limits

* One UDP datagram = one protocol packet; IPv4 only. Handshake messages are at most 8192 bytes (`kMaxHandshakeMessageSize`); the largest (ServerHello with ML-DSA-87 + ML-KEM-1024) is about 6.2 KB and relies on IP fragmentation on a 1500-byte path.
* The tunnel carries raw IPv4 packets from the TUN device (default MTU 1400, configurable with `mtu`).
* One client session at a time per server.

## 2. Common header (10 bytes, every packet)

```
 0        1        2                       10
 +--------+--------+------------------------+
 | version| type   | session_id (u64)       |
 +--------+--------+------------------------+
```

`version` = 4. `session_id` is 0 in ClientHello and Retry, nonzero in every later packet (chosen by the server from the CSPRNG, never 0).

| type | name | direction | protected by |
|---:|---|---|---|
| 1 | ClientHello | C -> S | nothing (covered by the transcript) |
| 2 | ServerHello | S -> C | ML-DSA signature |
| 3 | ClientFinish | C -> S | HMAC (finished) |
| 4 | ServerConfirm | S -> C | HMAC (finished) |
| 5 | DATA | both | AEAD |
| 6 | REKEY | both | AEAD (current epoch) |
| 7 | KEEPALIVE | both | AEAD |
| 8 | CLOSE | both | AEAD |
| 9 | RETRY | S -> C | none (stateless cookie, 74 bytes) |

Parsers require the exact version, the exact expected type, exact lengths and no trailing bytes; any violation returns "malformed" and the datagram is dropped. Nothing but the header and these handshake messages is parsed before a packet authenticates.

## 3. Algorithm identifiers

| Kind | Ids |
|---|---|
| Key-exchange mode | 1 classical-only (**known, never accepted**), 2 `pqc` ML-KEM-768, 3 `hybrid` X25519+ML-KEM-768, 4 `pqc-512`, 5 `pqc-1024`, 6 `hybrid-512`, 7 `hybrid-1024` |
| Signature | 1 ML-DSA-65, 2 SLH-DSA (**reserved, rejected**), 3 ML-DSA-44, 4 ML-DSA-87 |
| Cipher | 1 AES-256-GCM, 2 ChaCha20-Poly1305 |
| KDF | 1 HKDF-SHA-384, 2 HKDF-SHA-512 |

Sizes (bytes): ML-KEM-512/768/1024 public key 800/1184/1568, ciphertext 768/1088/1568; ML-DSA-44/65/87 public key 1312/1952/2592, signature 2420/3309/4627.

## 4. Handshake

```
 client                                                                  server
   | ClientHello (1) [no cookie]  -------------------------------------->|  drop if malformed / rate limited
   |<------------------------------------------------------ Retry (9)    |  stateless cookie, 74 bytes
   | ClientHello (1) [cookie]  --------------------------------------->  |  cookie valid -> allocate handshake slot
   |<-------------------------------------------------- ServerHello (2)  |  select suite, fresh KEM keys, sign
   | verify selection + signature (pinned key); encapsulate; derive keys |
   | ClientFinish (3)  -------------------------------------------------->|  decapsulate; derive; verify MAC
   |<------------------------------------------------ ServerConfirm (4)  |
   | verify MAC -> tunnel up                                              |
```

### 4.1 ClientHello (>= 256 bytes)
```
 header(type 1, session 0) | random[32]
 | kex list | sig list | cipher list | kdf list        each: count(u8, 1..8) then count x u16
 | x25519_share: len(u16, 0 or 32) bytes              (empty if no offered mode uses X25519)
 | cookie_len(u8, 0 or 32) | cookie
 | zero padding up to exactly 256 bytes if shorter (canonical: extra zeros are rejected)
```
The client offers its configured modes (`modes`), exactly **one** signature algorithm (that of its pinned key), and its `ciphers` and `kdfs`, each in its own preference order.
The padding makes the 74-byte Retry always smaller than the request, so the server cannot be used to amplify.

### 4.2 Retry (74 bytes)
`header(type 9, session 0) | client_random[32] | cookie[32]`, where `cookie = truncate32( HMAC-SHA-384(secret, "qvpn-v3 retry cookie" ‖ source address:port ‖ client_random) )`.
The server keeps two 32-byte secrets (current, previous), rotated every 10 s, so a cookie is valid for at most two periods. The client repeats its hello with the cookie echoed. The second hello, **with** the cookie, is the hello that enters the transcript.

### 4.3 ServerHello
```
 header(type 2, session S) | random[32] | kex(u16) sig(u16) cipher(u16) kdf(u16)
 | x25519_pub: len(u16 = 32 for hybrid modes, 0 for pqc) | ml_kem_public_key | signature
```
The server selects, for each of kex / cipher / kdf, the **first entry of its own preference list that the client offered** (no common entry = silently no reply and a log line). The signature algorithm is that of its identity key and must be in the client's list.
Field lengths of the key and signature follow from the selected ids, so unknown ids are rejected before any length is used.
`signature = ML-DSA.Sign(identity key, SHA-384(ClientHello ‖ ServerHello-without-signature), context "qvpn-v1-server-auth")`.

The client then checks, in this order: the selection is in **its own** preference list; it was in the lists it **offered**; the signature verifies against the pinned key over *its own copy* of the ClientHello. Only then does it do the key exchange.

### 4.4 ClientFinish
`header(type 3, session S) | ml_kem_ciphertext | finished[48]`, with `finished = HMAC-SHA-384(finished_key_c2s, "qvpn-v1 client finished" ‖ H_keys)` and
`H_keys = SHA-384(ClientHello ‖ ServerHello ‖ header+ciphertext)`.

### 4.5 ServerConfirm
`header(type 4, session S) | finished[48]`, with `finished = HMAC-SHA-384(finished_key_s2c, "qvpn-v1 server finished" ‖ H_final)` and `H_final = SHA-384(ClientHello ‖ ServerHello ‖ ClientFinish)`.

### 4.6 Key derivation
See `docs/cryptography.md` section 6. Both sides end with the same two AEAD keys, two nonce prefixes, finished keys and the epoch-0 re-key secret.

### 4.7 Errors
There are no alert messages. A malformed message, a rate-limited source, a missing common suite or a failed verification produces **no reply**; the client times out (about 5 s) and prints the local reason. This is deliberate (nothing to amplify or probe) but means a refusal looks like packet loss on the wire.

## 5. Data channel (types 5-8)

```
 header(10) | epoch(u16) | sequence(u64) | ciphertext | tag(16)
 AAD   = the 20 bytes version | type | session_id | epoch | sequence
 nonce = iv(4, per direction and epoch, from the key schedule) | sequence(u64)
```
Overhead 36 bytes per packet (plus 28 for IPv4/UDP). The receiver: checks version, type, session id and epoch; checks the replay window (cheap, before crypto); decrypts and verifies the tag; **only then** marks the sequence as seen.
Types: DATA carries one inner IPv4 packet (validated again after decryption: well-formed IPv4; server: source inside the VPN subnet; client: destination is the client's tunnel address); KEEPALIVE carries nothing; CLOSE ends the session;
REKEY is described below. A packet with a type outside 5-8 is never accepted on the channel.

## 6. Liveness and session end

* **KEEPALIVE** is sent after `keepalive_interval` (25 s) of sending nothing; the session ends (`timed out`) after `idle_timeout` (120 s) without an *authenticated, non-replayed* packet. Replayed, forged and junk packets never reset the timer.
* **CLOSE** (authenticated) ends the session on request, at `session_lifetime` (24 h), on failure, or at the hard packet cap. The sender sends it twice; if both are lost the peer learns at its own lifetime/idle timeout.
* After a session ends the server listens again; a client with `reconnect = yes` performs a new handshake (new session id, new keys).

## 7. Re-key (REKEY, type 6; payloads are carried in a channel packet of the current epoch)

```
 Request : msg(u8 = 1) | new_epoch(u16) | x25519_pub: len(u16 = 0 or 32) bytes | ml_kem_public_key
 Response: msg(u8 = 2) | new_epoch(u16) | x25519_pub: len(u16) bytes | ml_kem_ciphertext | MAC(48)
```
The KEM level and whether X25519 is used follow from the negotiated mode, so the lengths are exact. `new_epoch` must be `epoch + 1`. The response MAC is `HMAC-SHA-384` over the re-key transcript with a key from the **new** keys' finished material and the label `qvpn-v1 rekey response`.
New keys: `DeriveRekeyBlock(old_rekey_secret, mode, new_epoch, ml_kem_secret, x25519_secret, transcript, kdf)`.

Sequence: initiator sends Request -> responder encapsulates, derives, **holds** the new keys (receive only) and sends Response -> initiator verifies the MAC, derives, switches *sending* to the new epoch, sends a KEEPALIVE under the new keys ->
responder authenticates it under the new keys, only now switches sending and keeps the old epoch receivable for 10 s -> initiator sees an authenticated new-epoch packet and completes.
Rules: only the **current** epoch can start a re-key; a request for any epoch other than `epoch + 1` is dropped; the client's request wins if both sides start at once; retransmit every 1 s (5 tries) then back off 5 s; unconfirmed keys on the responder are dropped after 30 s;
a duplicate request receives the cached response; malformed re-key payloads from an authenticated peer are counted and ignored. The 16-bit epoch counter stops re-keying after 65 535 epochs.

## 8. Versioning and compatibility

The version byte is checked on every packet. The protocol changed incompatibly in v2 (secure handshake), v3 (cookie, wire layout) and v4 (negotiated cipher/KDF/signature, more KEM modes); there is no backward compatibility
and no fallback to an older version. Adding an algorithm does not need a new version (a new id and size rule); changing a message layout does.
