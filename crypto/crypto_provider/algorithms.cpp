#include "crypto/crypto_provider/algorithms.hpp"
#include <algorithm>
#include <cctype>
#include "common/error.hpp"
namespace qvpn::crypto {
namespace {
const KemInfo kKems[] = {
    {MlKemLevel::k512, "ML-KEM-512", "ML-KEM-512", 1, 800, 1632, 768, 32},
    {MlKemLevel::k768, "ML-KEM-768", "ML-KEM-768", 3, 1184, 2400, 1088, 32},
    {MlKemLevel::k1024, "ML-KEM-1024", "ML-KEM-1024", 5, 1568, 3168, 1568, 32}};
const SigInfo kSigs[] = {
    {kSigMlDsa44Id, MlDsaLevel::k44, "ML-DSA-44", "ML-DSA-44", 2, 1312, 2560, 2420},
    {kSigMlDsa65Id, MlDsaLevel::k65, "ML-DSA-65", "ML-DSA-65", 3, 1952, 4032, 3309},
    {kSigMlDsa87Id, MlDsaLevel::k87, "ML-DSA-87", "ML-DSA-87", 5, 2592, 4896, 4627}};
const CipherInfo kCiphers[] = {{kCipherAes256GcmId, "aes-256-gcm", 32, 12, 16}, {kCipherChaCha20Poly1305Id, "chacha20-poly1305", 32, 12, 16}};
const KdfInfo kKdfs[] = {{kKdfHkdfSha384Id, "hkdf-sha384", "SHA384", 48}, {kKdfHkdfSha512Id, "hkdf-sha512", "SHA512", 64}};
std::string Norm(std::string s) {
    s.erase(std::remove_if(s.begin(), s.end(), [](unsigned char c) { return std::isspace(c); }), s.end());
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return std::tolower(c); });
    return s;
}
template <typename F> std::vector<uint16_t> ParseList(const std::string& csv, const char* what, F find) {
    std::vector<uint16_t> out;
    size_t pos = 0;
    while (pos <= csv.size()) {
        size_t comma = csv.find(',', pos);
        std::string tok = Norm(csv.substr(pos, comma == std::string::npos ? std::string::npos : comma - pos));
        auto info = find(tok);
        if (!info) throw qvpn::ConfigError(std::string("unknown ") + what + " '" + tok + "'");
        if (std::find(out.begin(), out.end(), info->id) != out.end()) throw qvpn::ConfigError(std::string("duplicate ") + what + " '" + tok + "'");
        out.push_back(info->id);
        if (comma == std::string::npos) break;
        pos = comma + 1;
    }
    if (out.empty() || out.size() > 8) throw qvpn::ConfigError(std::string(what) + " list must contain 1..8 entries");
    return out;
}
}  // namespace
const KemInfo& GetKemInfo(MlKemLevel l) { for (const auto& k : kKems) if (k.level == l) return k; throw qvpn::CryptoError("unknown KEM level"); }
const SigInfo& GetSigInfo(MlDsaLevel l) { for (const auto& s : kSigs) if (s.level == l) return s; throw qvpn::CryptoError("unknown signature level"); }
std::optional<SigInfo> FindSigById(uint16_t id) { for (const auto& s : kSigs) if (s.id == id) return s; return std::nullopt; }
std::optional<SigInfo> FindSigByPublicKeySize(size_t n) { for (const auto& s : kSigs) if (s.public_key == n) return s; return std::nullopt; }
std::optional<SigInfo> FindSigBySecretKeySize(size_t n) { for (const auto& s : kSigs) if (s.secret_key == n) return s; return std::nullopt; }
std::optional<SigInfo> FindSigByName(const std::string& name) {
    const std::string n = Norm(name);
    if (n.rfind("slh-dsa", 0) == 0 || n.rfind("sphincs", 0) == 0)
        throw qvpn::ConfigError("SLH-DSA is not supported: its signatures (7.8-49 KB) do not fit the 8 KiB handshake datagram limit "
                                "and the protocol has no handshake fragmentation (identifier 0x0002 is reserved)");
    for (const auto& s : kSigs) { std::string m = Norm(s.name); if (m == n) return s; }
    return std::nullopt;
}
std::optional<CipherInfo> FindCipher(uint16_t id) { for (const auto& c : kCiphers) if (c.id == id) return c; return std::nullopt; }
std::optional<CipherInfo> FindCipherByName(const std::string& n) { for (const auto& c : kCiphers) if (Norm(c.name) == Norm(n)) return c; return std::nullopt; }
std::optional<KdfInfo> FindKdf(uint16_t id) { for (const auto& k : kKdfs) if (k.id == id) return k; return std::nullopt; }
std::optional<KdfInfo> FindKdfByName(const std::string& n) { for (const auto& k : kKdfs) if (Norm(k.name) == Norm(n)) return k; return std::nullopt; }
std::vector<uint16_t> ParseCipherList(const std::string& csv) { return ParseList(csv, "cipher", [](const std::string& t) { return FindCipherByName(t); }); }
std::vector<uint16_t> ParseKdfList(const std::string& csv) { return ParseList(csv, "KDF", [](const std::string& t) { return FindKdfByName(t); }); }
}  // namespace qvpn::crypto
