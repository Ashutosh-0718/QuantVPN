#include <sys/stat.h>
#include <unistd.h>
#include <cstdlib>
#include <fstream>
#include "common/error.hpp"
#include "crypto/signatures/identity_key_store.hpp"
#include "crypto/signatures/ml_dsa.hpp"
#include "test_helpers/check.hpp"
using namespace qvpn::crypto;
int main() {
    char dir[] = "/tmp/qvpn_idk_XXXXXX";
    CHECK(mkdtemp(dir) != nullptr);
    std::string path = std::string(dir) + "/id.key";
    auto a = LoadOrGenerateServerIdentity(path);
    struct stat st{};
    CHECK(stat(path.c_str(), &st) == 0);
    CHECK((st.st_mode & 0777) == 0600);
    CHECK(st.st_size == static_cast<off_t>(kMlDsa65SecretKeySize + kMlDsa65PublicKeySize));
    auto b = LoadOrGenerateServerIdentity(path);  // reload, must be the same identity
    CHECK(a.public_key == b.public_key && a.secret_key == b.secret_key);
    auto sig = MlDsa65::Sign(b.secret_key, {1, 2, 3}, {});
    CHECK(MlDsa65::Verify(a.public_key, {1, 2, 3}, {}, sig));
    // a corrupt/truncated file must be refused, and must NOT be overwritten
    { std::ofstream f(path, std::ios::binary | std::ios::trunc); f << "garbage"; }
    CHECK_THROWS(LoadOrGenerateServerIdentity(path), qvpn::CryptoError);
    std::ifstream in(path); std::string content((std::istreambuf_iterator<char>(in)), {});
    CHECK(content == "garbage");
    unlink(path.c_str());
    // Phase 13: every ML-DSA level can be generated, stored (plain and encrypted), reloaded and used
    for (auto lvl : {MlDsaLevel::k44, MlDsaLevel::k65, MlDsaLevel::k87}) {
        const auto info = GetSigInfo(lvl);
        for (const char* pass : {"", "correct horse battery staple"}) {
            unlink(path.c_str());
            auto g = LoadOrGenerateServerIdentity(path, pass, lvl);
            CHECK(g.public_key.size() == info.public_key && g.secret_key.size() == info.secret_key);
            CHECK(stat(path.c_str(), &st) == 0 && (st.st_mode & 0777) == 0600);
            if (*pass == 0) CHECK(st.st_size == static_cast<off_t>(info.public_key + info.secret_key));
            // reload ignores the requested level for an existing key: the stored algorithm wins
            auto r = LoadOrGenerateServerIdentity(path, pass, MlDsaLevel::k65);
            CHECK(r.public_key == g.public_key && r.secret_key == g.secret_key);
            auto sg = MlDsa::Sign(lvl, r.secret_key, {7}, {1});
            CHECK(MlDsa::Verify(lvl, g.public_key, {7}, {1}, sg));
            if (*pass) {
                CHECK_THROWS(LoadOrGenerateServerIdentity(path, "wrong passphrase", lvl), qvpn::CryptoError);
                CHECK_THROWS(LoadOrGenerateServerIdentity(path, "", lvl), qvpn::CryptoError);
                std::ifstream f(path, std::ios::binary); std::string raw((std::istreambuf_iterator<char>(f)), {});
                CHECK(raw.find(std::string(g.secret_key.begin(), g.secret_key.begin() + 32)) == std::string::npos);  // not stored in clear
                // a flipped byte anywhere in the ciphertext is detected
                std::string bad = raw; bad[bad.size() / 2] ^= 1;
                { std::ofstream o(path, std::ios::binary | std::ios::trunc); o << bad; }
                CHECK_THROWS(LoadOrGenerateServerIdentity(path, pass, lvl), qvpn::CryptoError);
            }
        }
    }
    unlink(path.c_str()); rmdir(dir);
    TEST_PASS("identity_key_store");
}
