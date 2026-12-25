#include "crypto/signatures/identity_key_store.hpp"
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <openssl/evp.h>
#include <array>
#include <cerrno>
#include <cstring>
#include <optional>
#include "common/error.hpp"
#include "crypto/symmetric/aes_gcm.hpp"
#include "crypto/symmetric/key_utils.hpp"
#include "logging/logger.hpp"
#include "security/file_security.hpp"
namespace qvpn::crypto {
namespace {
// Every supported ML-DSA parameter set has a distinct (secret || public) size, so the file size identifies the algorithm.
const MlDsaLevel kLevels[] = {MlDsaLevel::k44, MlDsaLevel::k65, MlDsaLevel::k87};
size_t PlainSizeOf(MlDsaLevel l) { const SigInfo& s = GetSigInfo(l); return s.secret_key + s.public_key; }
std::optional<MlDsaLevel> LevelForPlainSize(size_t n) { for (auto l : kLevels) if (PlainSizeOf(l) == n) return l; return std::nullopt; }
constexpr char kMagic[8] = {'Q', 'V', 'P', 'N', 'K', 'E', 'Y', '1'};
constexpr size_t kHeaderSize = 8 + 4 + 16 + 12;
size_t MaxEncSize() { return kHeaderSize + PlainSizeOf(MlDsaLevel::k87) + kGcmTagSize; }
constexpr unsigned kMinLog2N = 14, kMaxLog2N = 17, kMaxR = 16, kMaxP = 4;

std::vector<uint8_t> ReadAll(const std::string& path, size_t max_size) {
    security::RequireSecretFile(path);
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) throw CryptoError("cannot open identity key file: " + std::string(std::strerror(errno)));
    std::vector<uint8_t> buf(max_size + 1); size_t total = 0;
    for (;;) {
        ssize_t n = ::read(fd, buf.data() + total, buf.size() - total);
        if (n < 0) { if (errno == EINTR) continue; int e = errno; ::close(fd); SecureZero(buf);
            throw CryptoError("cannot read identity key file: " + std::string(std::strerror(e))); }
        if (n == 0) break;
        total += static_cast<size_t>(n); if (total >= buf.size()) break;
    }
    ::close(fd);
    buf.resize(total);
    return buf;
}
// Atomic create: write temp file (0600, O_EXCL) -> fsync -> rename (replace=true) or link (replace=false, never clobbers).
void WriteFileAtomic(const std::string& path, const std::vector<uint8_t>& data, bool replace) {
    const std::string tmp = path + ".tmp." + std::to_string(::getpid());
    int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) throw CryptoError("cannot create identity key file: " + std::string(std::strerror(errno)));
    size_t off = 0;
    while (off < data.size()) {
        ssize_t n = ::write(fd, data.data() + off, data.size() - off);
        if (n < 0) { if (errno == EINTR) continue; int e = errno; ::close(fd); ::unlink(tmp.c_str());
            throw CryptoError("cannot write identity key file: " + std::string(std::strerror(e))); }
        off += static_cast<size_t>(n);
    }
    if (::fsync(fd) != 0) { int e = errno; ::close(fd); ::unlink(tmp.c_str()); throw CryptoError(std::string("fsync failed: ") + std::strerror(e)); }
    ::close(fd);
    int rc = replace ? ::rename(tmp.c_str(), path.c_str()) : ::link(tmp.c_str(), path.c_str());
    int e = errno;
    if (!replace) ::unlink(tmp.c_str());
    if (rc != 0) { if (replace) ::unlink(tmp.c_str()); throw CryptoError("cannot install identity key file: " + std::string(std::strerror(e))); }
}
std::vector<uint8_t> DeriveKey(const std::string& pass, const uint8_t* salt, unsigned log2n, unsigned r, unsigned p) {
    std::vector<uint8_t> key(kAes256KeySize);
    const uint64_t n = 1ull << log2n;
    const uint64_t maxmem = 128ull * n * r * 2 + (8u << 20);   // OpenSSL needs ~128*N*r; give headroom
    if (EVP_PBE_scrypt(pass.data(), pass.size(), salt, 16, n, r, p, maxmem, key.data(), key.size()) != 1)
        throw CryptoError("scrypt key derivation failed");
    return key;
}
std::vector<uint8_t> Encrypt(const std::vector<uint8_t>& plain, const std::string& pass, unsigned log2n) {
    std::vector<uint8_t> out(kMagic, kMagic + 8);
    out.push_back(static_cast<uint8_t>(log2n)); out.push_back(8); out.push_back(1); out.push_back(0);
    auto salt = GenerateRandomBytes(16), nonce_v = GenerateRandomBytes(12);
    out.insert(out.end(), salt.begin(), salt.end()); out.insert(out.end(), nonce_v.begin(), nonce_v.end());
    auto key = DeriveKey(pass, salt.data(), log2n, 8, 1);
    std::array<uint8_t, kGcmNonceSize> nonce{}; std::copy(nonce_v.begin(), nonce_v.end(), nonce.begin());
    std::vector<uint8_t> aad(out.begin(), out.begin() + kHeaderSize);
    auto ct = AesGcm(key).Encrypt(nonce, plain, aad);
    SecureZero(key);
    out.insert(out.end(), ct.begin(), ct.end());
    return out;
}
MlDsaKeyPair Split(std::vector<uint8_t>& buf) {
    const auto level = LevelForPlainSize(buf.size());
    if (!level) { SecureZero(buf); throw CryptoError("identity key has a size that matches no supported ML-DSA parameter set"); }
    const SigInfo& si = GetSigInfo(*level);
    MlDsaKeyPair kp;
    kp.secret_key.assign(buf.begin(), buf.begin() + static_cast<long>(si.secret_key));
    kp.public_key.assign(buf.begin() + static_cast<long>(si.secret_key), buf.begin() + static_cast<long>(buf.size()));
    SecureZero(buf);
    return kp;
}
bool HasMagic(const std::vector<uint8_t>& b) { return b.size() >= 8 && std::memcmp(b.data(), kMagic, 8) == 0; }
MlDsaKeyPair Load(const std::string& path, const std::string& pass) {
    auto buf = ReadAll(path, MaxEncSize());
    if (HasMagic(buf)) {
        if (pass.empty()) throw CryptoError("identity key file is encrypted: set identity_passphrase_file in the config");
        if (buf.size() < kHeaderSize + kGcmTagSize || !LevelForPlainSize(buf.size() - kHeaderSize - kGcmTagSize))
            throw CryptoError("encrypted identity key file has the wrong size; refusing to overwrite it");
        const unsigned log2n = buf[8], r = buf[9], p = buf[10];
        if (log2n < kMinLog2N || log2n > kMaxLog2N || r != 8 || p != 1 || buf[11] != 0) throw CryptoError("encrypted identity key file has unsupported/unsafe KDF parameters");
        auto key = DeriveKey(pass, buf.data() + 12, log2n, r, p);
        std::array<uint8_t, kGcmNonceSize> nonce{}; std::copy(buf.begin() + 28, buf.begin() + 40, nonce.begin());
        std::vector<uint8_t> aad(buf.begin(), buf.begin() + kHeaderSize), ct(buf.begin() + kHeaderSize, buf.end()), plain;
        try { plain = AesGcm(key).Decrypt(nonce, ct, aad); }
        catch (const CryptoError&) { SecureZero(key); throw CryptoError("cannot decrypt identity key: wrong passphrase or corrupted file"); }
        SecureZero(key);
        if (!LevelForPlainSize(plain.size())) { SecureZero(plain); throw CryptoError("decrypted identity key has the wrong size"); }
        return Split(plain);
    }
    if (!pass.empty()) { SecureZero(buf); throw CryptoError("identity key file is NOT encrypted but a passphrase is configured; run the server once with --encrypt-key (refusing to silently use a plaintext key)"); }
    if (!LevelForPlainSize(buf.size())) { SecureZero(buf); throw CryptoError("identity key file has the wrong size; refusing to overwrite it"); }
    return Split(buf);
}
}  // namespace
bool IsEncryptedIdentityFile(const std::string& path) {
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return false;
    uint8_t m[8]; ssize_t n = ::read(fd, m, 8); ::close(fd);
    return n == 8 && std::memcmp(m, kMagic, 8) == 0;
}
MlDsaKeyPair LoadOrGenerateServerIdentity(const std::string& path, const std::string& passphrase, MlDsaLevel new_key_level) {
    struct stat st{};
    if (::lstat(path.c_str(), &st) == 0) return Load(path, passphrase);
    if (errno != ENOENT) throw CryptoError("cannot access identity key file: " + std::string(std::strerror(errno)));
    MlDsaKeyPair kp = MlDsa::GenerateKeyPair(new_key_level);
    std::vector<uint8_t> plain = kp.secret_key; plain.insert(plain.end(), kp.public_key.begin(), kp.public_key.end());
    try {
        if (passphrase.empty()) WriteFileAtomic(path, plain, false);
        else { auto enc = Encrypt(plain, passphrase, 15); WriteFileAtomic(path, enc, false); }
    } catch (...) { SecureZero(plain); throw; }
    SecureZero(plain);
    logging::Logger::Instance().Info("generated new server identity key at " + path + (passphrase.empty() ? " (mode 0600, NOT encrypted)" : " (mode 0600, encrypted with scrypt+AES-256-GCM)"));
    return kp;
}
void EncryptIdentityFile(const std::string& path, const std::string& passphrase, unsigned log2n) {
    if (passphrase.size() < 8) throw CryptoError("passphrase too short");
    if (log2n < kMinLog2N || log2n > kMaxLog2N) throw CryptoError("scrypt cost out of range");
    auto buf = ReadAll(path, MaxEncSize());
    if (HasMagic(buf)) throw CryptoError("identity key file is already encrypted");
    if (!LevelForPlainSize(buf.size())) { SecureZero(buf); throw CryptoError("identity key file has the wrong size"); }
    try { auto enc = Encrypt(buf, passphrase, log2n); WriteFileAtomic(path, enc, true); } catch (...) { SecureZero(buf); throw; }
    SecureZero(buf);
}
}  // namespace qvpn::crypto
