#include "security/file_security.hpp"
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <openssl/crypto.h>
#include <cerrno>
#include <cstring>
#include "common/error.hpp"
namespace qvpn::security {
void RequireSecretFile(const std::string& path) {
    struct stat st{};
    if (::lstat(path.c_str(), &st) != 0) throw ConfigError("cannot stat secret file " + path + ": " + std::strerror(errno));
    if (S_ISLNK(st.st_mode)) throw ConfigError("secret file " + path + " is a symbolic link; refusing to follow it");
    if (!S_ISREG(st.st_mode)) throw ConfigError("secret file " + path + " is not a regular file");
    if (st.st_uid != ::geteuid()) throw ConfigError("secret file " + path + " is not owned by the user running this program");
    if ((st.st_mode & 077) != 0) throw ConfigError("secret file " + path + " is accessible by group/others; run: chmod 600 " + path);
}
void RequireSafeConfigFile(const std::string& path) {
    struct stat st{};
    if (::stat(path.c_str(), &st) != 0) throw ConfigError("cannot stat config file " + path + ": " + std::strerror(errno));
    if (!S_ISREG(st.st_mode)) throw ConfigError("config file " + path + " is not a regular file");
    if (st.st_uid != 0 && st.st_uid != ::geteuid()) throw ConfigError("config file " + path + " is owned by another user");
    if ((st.st_mode & 022) != 0) throw ConfigError("config file " + path + " is writable by group/others; run: chmod go-w " + path);
}
std::string ReadPassphraseFile(const std::string& path) {
    RequireSecretFile(path);
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) throw ConfigError("cannot open passphrase file " + path + ": " + std::strerror(errno));
    std::string s(1026, '\0'); size_t total = 0;
    for (;;) {
        ssize_t n = ::read(fd, s.data() + total, s.size() - total);
        if (n < 0) { if (errno == EINTR) continue; int e = errno; ::close(fd); WipeString(s); throw ConfigError(std::string("cannot read passphrase file: ") + std::strerror(e)); }
        if (n == 0) break;
        total += static_cast<size_t>(n); if (total == s.size()) break;
    }
    ::close(fd);
    s.resize(total);
    if (!s.empty() && s.back() == '\n') s.pop_back();
    if (s.size() < 8 || s.size() > 1024) { WipeString(s); throw ConfigError("passphrase must be 8..1024 bytes"); }
    return s;
}
void WipeString(std::string& s) { if (!s.empty()) OPENSSL_cleanse(s.data(), s.size()); s.clear(); }
}  // namespace qvpn::security
