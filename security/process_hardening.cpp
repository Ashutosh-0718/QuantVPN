#include "security/process_hardening.hpp"
#include <grp.h>
#include <pwd.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>
#include <cerrno>
#include <cstring>
#include "common/error.hpp"
namespace qvpn::security {
void HardenProcess() {
    if (::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) throw ConfigError(std::string("prctl(PR_SET_DUMPABLE) failed: ") + std::strerror(errno));
    struct rlimit rl{0, 0};
    if (::setrlimit(RLIMIT_CORE, &rl) != 0) throw ConfigError(std::string("setrlimit(RLIMIT_CORE) failed: ") + std::strerror(errno));
    ::umask(077);
}
void LockMemory() {
    if (::mlockall(MCL_CURRENT | MCL_FUTURE) != 0) throw ConfigError(std::string("mlockall failed (check RLIMIT_MEMLOCK / CAP_IPC_LOCK): ") + std::strerror(errno));
}
void DropPrivileges(const std::string& user) {
    if (::geteuid() != 0) throw ConfigError("run_as_user requires starting as root");
    struct passwd* pw = ::getpwnam(user.c_str());
    if (!pw) throw ConfigError("run_as_user: no such user: " + user);
    if (pw->pw_uid == 0) throw ConfigError("run_as_user must not be root");
    if (::setgroups(0, nullptr) != 0) throw ConfigError(std::string("setgroups failed: ") + std::strerror(errno));
    if (::setgid(pw->pw_gid) != 0) throw ConfigError(std::string("setgid failed: ") + std::strerror(errno));
    if (::setuid(pw->pw_uid) != 0) throw ConfigError(std::string("setuid failed: ") + std::strerror(errno));
    if (::setuid(0) == 0 || ::setgid(0) == 0) throw ConfigError("privilege drop did not stick; aborting");  // must fail
    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) throw ConfigError(std::string("PR_SET_NO_NEW_PRIVS failed: ") + std::strerror(errno));
    if (::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) throw ConfigError("prctl(PR_SET_DUMPABLE) failed after privilege drop");
}
}  // namespace qvpn::security
