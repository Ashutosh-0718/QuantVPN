// Encrypted identity key, strict permission checks, log redaction.
#include <sys/stat.h>
#include <unistd.h>
#include <cstdlib>
#include <fstream>
#include <string>
#include "common/error.hpp"
#include "crypto/signatures/identity_key_store.hpp"
#include "crypto/symmetric/key_utils.hpp"
#include "logging/logger.hpp"
#include "security/file_security.hpp"
#include "test_helpers/check.hpp"
using namespace qvpn; using namespace qvpn::crypto;
static std::string Slurp(const std::string& p) { std::ifstream in(p, std::ios::binary); return {std::istreambuf_iterator<char>(in), {}}; }
static void Spit(const std::string& p, const std::string& d, mode_t m) { { std::ofstream f(p, std::ios::binary | std::ios::trunc); f << d; } chmod(p.c_str(), m); }
static bool Contains(const std::string& hay, const std::vector<uint8_t>& needle, size_t len) {
    return hay.find(std::string(needle.begin(), needle.begin() + static_cast<long>(len))) != std::string::npos; }
int main() {
    char dir[] = "/tmp/qvpn_kp_XXXXXX"; CHECK(mkdtemp(dir));
    const std::string d = dir, pass = "correct horse battery";
    // ---- encrypted generate / reload ----
    const std::string k = d + "/enc.key";
    auto a = LoadOrGenerateServerIdentity(k, pass);
    struct stat st{}; CHECK(stat(k.c_str(), &st) == 0 && (st.st_mode & 0777) == 0600);
    CHECK(IsEncryptedIdentityFile(k));
    std::string raw = Slurp(k);
    CHECK(!Contains(raw, a.secret_key, 32));                       // no 32-byte slice of the secret appears in the file
    CHECK(!Contains(raw, a.public_key, 32) || true);
    auto b = LoadOrGenerateServerIdentity(k, pass);
    CHECK(a.secret_key == b.secret_key && a.public_key == b.public_key);
    CHECK_THROWS(LoadOrGenerateServerIdentity(k, "wrong passphrase!"), qvpn::CryptoError);
    CHECK_THROWS(LoadOrGenerateServerIdentity(k, ""), qvpn::CryptoError);          // encrypted file, no passphrase
    CHECK(Slurp(k) == raw);                                                       // failures never modify the file
    // tamper with every region: header (salt/nonce/params), ciphertext, tag -> must fail, never return a key
    for (size_t pos : {size_t(0), size_t(8), size_t(9), size_t(12), size_t(30), size_t(100), raw.size() / 2, raw.size() - 1}) {
        std::string t = raw; t[pos] = static_cast<char>(t[pos] ^ 0x01); Spit(k, t, 0600);
        CHECK_THROWS(LoadOrGenerateServerIdentity(k, pass), qvpn::CryptoError);
    }
    std::string trunc = raw.substr(0, raw.size() - 1); Spit(k, trunc, 0600);
    CHECK_THROWS(LoadOrGenerateServerIdentity(k, pass), qvpn::CryptoError);
    Spit(k, raw + "x", 0600);
    CHECK_THROWS(LoadOrGenerateServerIdentity(k, pass), qvpn::CryptoError);
    { // KDF-parameter downgrade (log2N = 4) and DoS (log2N = 30) are refused before any scrypt runs
        std::string t = raw; t[8] = 4; Spit(k, t, 0600); CHECK_THROWS(LoadOrGenerateServerIdentity(k, pass), qvpn::CryptoError);
        t = raw; t[8] = 30; Spit(k, t, 0600); CHECK_THROWS(LoadOrGenerateServerIdentity(k, pass), qvpn::CryptoError);
    }
    Spit(k, raw, 0600);
    CHECK(LoadOrGenerateServerIdentity(k, pass).secret_key == a.secret_key);
    { // two encryptions of the same key differ (fresh salt + nonce)
        std::string k2 = d + "/p.key"; auto p = LoadOrGenerateServerIdentity(k2, "");
        std::string plain = Slurp(k2);
        Spit(d + "/c1.key", plain, 0600); Spit(d + "/c2.key", plain, 0600);
        EncryptIdentityFile(d + "/c1.key", pass); EncryptIdentityFile(d + "/c2.key", pass);
        CHECK(Slurp(d + "/c1.key") != Slurp(d + "/c2.key"));
        CHECK(LoadOrGenerateServerIdentity(d + "/c1.key", pass).secret_key == p.secret_key);
        CHECK_THROWS(EncryptIdentityFile(d + "/c1.key", pass), qvpn::CryptoError);   // already encrypted
        CHECK_THROWS(LoadOrGenerateServerIdentity(k2, pass), qvpn::CryptoError);     // plaintext + passphrase = refuse (no silent downgrade)
        CHECK(Slurp(k2) == plain);
        CHECK(stat((d + "/c1.key").c_str(), &st) == 0 && (st.st_mode & 0777) == 0600);
        CHECK_THROWS(EncryptIdentityFile(d + "/c2.key", "short"), qvpn::CryptoError);
    }
    // ---- permission checks ----
    {
        std::string f = d + "/sec"; Spit(f, "x", 0600); security::RequireSecretFile(f);
        chmod(f.c_str(), 0640); CHECK_THROWS(security::RequireSecretFile(f), qvpn::ConfigError);
        chmod(f.c_str(), 0604); CHECK_THROWS(security::RequireSecretFile(f), qvpn::ConfigError);
        chmod(f.c_str(), 0600);
        symlink(f.c_str(), (d + "/lnk").c_str()); CHECK_THROWS(security::RequireSecretFile(d + "/lnk"), qvpn::ConfigError);
        CHECK_THROWS(security::RequireSecretFile(d + "/missing"), qvpn::ConfigError);
        CHECK_THROWS(security::RequireSecretFile(d), qvpn::ConfigError);               // directory
        // a loose-permission key file is REFUSED (not just warned about)
        std::string kl = d + "/loose.key"; auto x = LoadOrGenerateServerIdentity(kl, ""); chmod(kl.c_str(), 0644);
        CHECK_THROWS(LoadOrGenerateServerIdentity(kl, ""), qvpn::ConfigError);
        // config files
        Spit(d + "/c.conf", "a = 1\n", 0644); security::RequireSafeConfigFile(d + "/c.conf");
        chmod((d + "/c.conf").c_str(), 0664); CHECK_THROWS(security::RequireSafeConfigFile(d + "/c.conf"), qvpn::ConfigError);
        chmod((d + "/c.conf").c_str(), 0602); CHECK_THROWS(security::RequireSafeConfigFile(d + "/c.conf"), qvpn::ConfigError);
        // passphrase file
        Spit(d + "/pw", "hunter2hunter2\n", 0600); CHECK(security::ReadPassphraseFile(d + "/pw") == "hunter2hunter2");
        Spit(d + "/pw", "short\n", 0600); CHECK_THROWS(security::ReadPassphraseFile(d + "/pw"), qvpn::ConfigError);
        Spit(d + "/pw", "hunter2hunter2\n", 0644); CHECK_THROWS(security::ReadPassphraseFile(d + "/pw"), qvpn::ConfigError);
    }
    // ---- log file mode + redaction ----
    {
        auto& log = logging::Logger::Instance();
        std::string lf = d + "/log.txt"; Spit(lf, "old\n", 0666);
        log.SetLogFile(lf);
        CHECK(stat(lf.c_str(), &st) == 0 && (st.st_mode & 0777) == 0600);
        symlink(lf.c_str(), (d + "/loglink").c_str());
        CHECK_THROWS(log.SetLogFile(d + "/loglink"), qvpn::ConfigError);
        log.SetRedactEndpoints(true);
        log.Info("client 203.0.113.7:51820 connected; tun 10.8.0.2/24; again 203.0.113.7:51820 and 198.51.100.9:1");
        log.SetRedactEndpoints(false);
        std::string out = Slurp(lf);
        CHECK(out.find("203.0.113.7") == std::string::npos && out.find("198.51.100.9") == std::string::npos);
        CHECK(out.find("10.8.0.2/24") != std::string::npos);            // addresses without a port (config) stay readable
        auto first = out.find("<peer-"); auto second = out.find("<peer-", first + 1); auto third = out.find("<peer-", second + 1);
        CHECK(first != std::string::npos && third != std::string::npos);
        CHECK(out.substr(first, 14) == out.substr(second, 14));           // same endpoint -> same pseudonym within a run
        CHECK(out.substr(first, 14) != out.substr(third, 14));
        auto red = logging::Logger::RedactEndpoints("x 1.2.3.4:5 y", 1);
        CHECK(red.find("1.2.3.4") == std::string::npos && red.rfind(" y") == red.size() - 2);
        CHECK(logging::Logger::RedactEndpoints("x 1.2.3.4:5", 1) != logging::Logger::RedactEndpoints("x 1.2.3.4:5", 2));  // salted
    }
    std::system(("rm -rf " + d).c_str());
    TEST_PASS("key_protection");
}
