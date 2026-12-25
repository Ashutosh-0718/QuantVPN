#include "protocol/negotiation/suites.hpp"
#include <algorithm>
#include <cctype>
#include "common/error.hpp"
namespace qvpn::protocol {
bool IsSupportedKexMode(uint16_t id) { return id >= 0x0002 && id <= 0x0007; }
bool KexModeUsesX25519(uint16_t id) { return id == 0x0003 || id == 0x0006 || id == 0x0007; }
crypto::MlKemLevel KexModeKemLevel(uint16_t id) {
    switch (id) {
        case 0x0004: case 0x0006: return crypto::MlKemLevel::k512;
        case 0x0002: case 0x0003: return crypto::MlKemLevel::k768;
        case 0x0005: case 0x0007: return crypto::MlKemLevel::k1024;
        default: throw qvpn::CryptoError("unsupported key-exchange mode");
    }
}
std::string KexModeName(uint16_t id) {
    switch (id) {
        case 0x0002: return "pqc (ML-KEM-768)";
        case 0x0003: return "hybrid (X25519 + ML-KEM-768)";
        case 0x0004: return "pqc (ML-KEM-512)";
        case 0x0005: return "pqc (ML-KEM-1024)";
        case 0x0006: return "hybrid (X25519 + ML-KEM-512)";
        case 0x0007: return "hybrid (X25519 + ML-KEM-1024)";
        default: return "unsupported(" + std::to_string(id) + ")";
    }
}
std::vector<KexMode> ParseKexModeList(const std::string& csv) {
    std::vector<KexMode> out;
    size_t pos = 0;
    while (pos <= csv.size()) {
        size_t comma = csv.find(',', pos);
        std::string tok = csv.substr(pos, comma == std::string::npos ? std::string::npos : comma - pos);
        tok.erase(std::remove_if(tok.begin(), tok.end(), [](unsigned char c) { return std::isspace(c); }), tok.end());
        std::transform(tok.begin(), tok.end(), tok.begin(), [](unsigned char c) { return std::tolower(c); });
        KexMode m;
        if (tok == "hybrid" || tok == "hybrid-768") m = KexMode::kHybridX25519MlKem768;
        else if (tok == "pqc" || tok == "pqc-768") m = KexMode::kMlKem768;
        else if (tok == "hybrid-512") m = KexMode::kHybridX25519MlKem512;
        else if (tok == "hybrid-1024") m = KexMode::kHybridX25519MlKem1024;
        else if (tok == "pqc-512") m = KexMode::kMlKem512;
        else if (tok == "pqc-1024") m = KexMode::kMlKem1024;
        else throw qvpn::ConfigError("unknown or unsupported key-exchange mode '" + tok + "' (allowed: hybrid, pqc, hybrid-512, hybrid-768, hybrid-1024, pqc-512, pqc-768, pqc-1024)");
        if (std::find(out.begin(), out.end(), m) != out.end()) throw qvpn::ConfigError("duplicate key-exchange mode '" + tok + "'");
        out.push_back(m);
        if (comma == std::string::npos) break;
        pos = comma + 1;
    }
    if (out.empty() || out.size() > kMaxListEntries) throw qvpn::ConfigError("mode list must contain 1..8 entries");
    return out;
}
std::optional<uint16_t> SelectFirstCommon(const std::vector<uint16_t>& pref, const std::vector<uint16_t>& offer) {
    for (uint16_t p : pref) if (std::find(offer.begin(), offer.end(), p) != offer.end()) return p;
    return std::nullopt;
}
std::optional<KexMode> SelectKexMode(const std::vector<KexMode>& pref, const std::vector<uint16_t>& offer) {
    for (KexMode m : pref)
        if (std::find(offer.begin(), offer.end(), static_cast<uint16_t>(m)) != offer.end()) return m;
    return std::nullopt;
}
}  // namespace qvpn::protocol
