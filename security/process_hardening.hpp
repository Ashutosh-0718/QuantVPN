// security/process_hardening.hpp — reduce what a compromised or crashing daemon can leak or do.
#pragma once
#include <string>
namespace qvpn::security {
// Call first thing in main(): PR_SET_DUMPABLE=0 (no ptrace attach by same-uid processes, no core dump),
// RLIMIT_CORE=0, umask 077. Throws on failure.
void HardenProcess();
// mlockall(MCL_CURRENT|MCL_FUTURE) so key material is never swapped out. Throws if the kernel refuses
// (typically RLIMIT_MEMLOCK); the caller decides whether that is fatal.
void LockMemory();
// Permanently drops root: setgroups([]), setgid, setuid to `user`, then PR_SET_NO_NEW_PRIVS and verifies
// that root cannot be regained. Call AFTER the TUN device, sockets and log file are open.
void DropPrivileges(const std::string& user);
}  // namespace qvpn::security
