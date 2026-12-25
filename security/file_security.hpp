// security/file_security.hpp — strict checks for files that hold secrets or configure the daemon.
#pragma once
#include <string>
#include <vector>
#include <cstdint>
namespace qvpn::security {
// Secret files (identity key, passphrase file): must be a regular file (NOT a symlink), owned by the effective
// user, with no group/other permission bits. Throws qvpn::ConfigError with an actionable message otherwise.
void RequireSecretFile(const std::string& path);
// Config files: must be a regular file owned by root or the effective user and not writable by group/others
// (a writable config lets another local user redirect keys, routes or the log file). Throws ConfigError.
void RequireSafeConfigFile(const std::string& path);
// Reads a passphrase file (RequireSecretFile first). One trailing newline is removed. Throws if shorter than 8 bytes
// or longer than 1024. Caller should wipe the returned string with WipeString.
std::string ReadPassphraseFile(const std::string& path);
void WipeString(std::string& s);
}  // namespace qvpn::security
