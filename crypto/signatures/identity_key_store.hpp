// crypto/signatures/identity_key_store.hpp — persistent server ML-DSA-65 identity.
// Plaintext file layout: secret key || public key (ML-DSA-44: 2560+1312, -65: 4032+1952, -87: 4896+2592 bytes).
// Encrypted file layout ("QVPNKEY1"): magic(8) | log2N(1) | r(1) | p(1) | 0(1) | salt(16) | nonce(12) | AES-256-GCM(secret||public) | tag(16)
//   key = scrypt(passphrase, salt, N, r, p); the whole header is authenticated as GCM AAD.
// Both are created O_EXCL / written atomically with mode 0600 and must pass the strict permission check on load.
#pragma once
#include <string>
#include "crypto/signatures/ml_dsa.hpp"
namespace qvpn::crypto {
// Loads the identity at `path`, or generates and stores a new one if the file does not exist.
// `passphrase` empty  -> plaintext file (an encrypted file is refused with a clear message).
// `passphrase` set    -> encrypted file (a plaintext file is refused: run EncryptIdentityFile / --encrypt-key first).
// Throws CryptoError if the file exists but is malformed or the passphrase is wrong (never silently regenerates).
// A NEW key is generated at `new_key_level` (default ML-DSA-65); an existing file's algorithm is identified by its size.
MlDsaKeyPair LoadOrGenerateServerIdentity(const std::string& path, const std::string& passphrase = "", MlDsaLevel new_key_level = MlDsaLevel::k65);
// Converts an existing plaintext identity file to the encrypted format, atomically (temp file + rename).
// scrypt cost is log2N (default 15 = 32 MiB); accepted range on load is 14..17.
void EncryptIdentityFile(const std::string& path, const std::string& passphrase, unsigned log2n = 15);
bool IsEncryptedIdentityFile(const std::string& path);
}  // namespace qvpn::crypto
