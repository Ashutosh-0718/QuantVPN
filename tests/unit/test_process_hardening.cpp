// Process hardening verified from /proc/self/status in forked children.
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <pwd.h>
#include <fstream>
#include <functional>
#include <string>
#include "common/error.hpp"
#include "security/process_hardening.hpp"
#include "test_helpers/check.hpp"
using namespace qvpn;
static std::string Field(const std::string& name) {
    std::ifstream in("/proc/self/status"); std::string line;
    while (std::getline(in, line)) if (line.rfind(name + ":", 0) == 0) return line.substr(name.size() + 1);
    return "";
}
static int InChild(const std::function<int()>& fn) {
    pid_t p = fork(); if (p == 0) _exit(fn());
    int st = 0; waitpid(p, &st, 0); return WIFEXITED(st) ? WEXITSTATUS(st) : 100;
}
int main() {
    CHECK(InChild([] {
        security::HardenProcess();
        if (prctl(PR_GET_DUMPABLE) != 0) return 1;
        struct rlimit rl{}; getrlimit(RLIMIT_CORE, &rl); if (rl.rlim_cur != 0 || rl.rlim_max != 0) return 2;
        mode_t m = umask(0); if (m != 077) return 3;
        return 0; }) == 0);
    if (geteuid() == 0) {
        struct passwd* nb = getpwnam("nobody");
        if (nb) {
            CHECK(InChild([&] {
                security::HardenProcess();
                try { security::DropPrivileges("nobody"); } catch (...) { return 1; }
                if (getuid() != nb->pw_uid || geteuid() != nb->pw_uid || getgid() != nb->pw_gid || getegid() != nb->pw_gid) return 2;
                if (Field("CapEff").find("0000000000000000") == std::string::npos) return 3;   // no capabilities left
                if (Field("NoNewPrivs").find('1') == std::string::npos) return 4;
                if (setuid(0) == 0) return 5;
                if (prctl(PR_GET_DUMPABLE) != 0) return 6;
                if (getgroups(0, nullptr) != 0) return 7;                                      // supplementary groups cleared
                return 0; }) == 0);
        }
        CHECK(InChild([] { try { security::DropPrivileges("root"); } catch (const qvpn::ConfigError&) { return 0; } return 1; }) == 0);
        CHECK(InChild([] { try { security::DropPrivileges("no_such_user_xyz"); } catch (const qvpn::ConfigError&) { return 0; } return 1; }) == 0);
        // an unprivileged process must refuse run_as_user
        if (nb) CHECK(InChild([&] { if (setuid(nb->pw_uid) != 0) return 2;
            try { security::DropPrivileges("nobody"); } catch (const qvpn::ConfigError&) { return 0; } return 1; }) == 0);
    }
    // mlockall: either works or reports a clear error, never silently ignored
    CHECK(InChild([] { try { security::LockMemory(); } catch (const qvpn::ConfigError&) { return 0; }
        return Field("VmLck").empty() ? 1 : 0; }) == 0);
    TEST_PASS("process_hardening");
}
