// logging/logger.hpp - leveled logger. Never log keys/secrets/plaintext.
#pragma once
#include <fstream>
#include <mutex>
#include <optional>
#include <cstdint>
#include <string>
namespace qvpn::logging {
enum class Level { kDebug = 0, kInfo = 1, kWarn = 2, kError = 3 };
const char* LevelTag(Level level);
std::optional<Level> ParseLevel(const std::string& text);
class Logger {
public:
    static Logger& Instance();
    void SetLevel(Level level);
    // Opens (creates with mode 0600, tightens an existing file to 0600, refuses symlinks) and appends to `path`.
    void SetLogFile(const std::string& path);
    // Replaces "a.b.c.d:port" endpoints in every message by a per-run pseudonym "<peer-xxxxxxxx>" (stable within one run,
    // not linkable across runs; the salt is never logged). Pseudonymisation only: IPv4 space is small, so this is not
    // protection against someone who also holds the process memory.
    void SetRedactEndpoints(bool on);
    static std::string RedactEndpoints(const std::string& message, uint64_t salt);
    void Debug(const std::string& m);
    void Info(const std::string& m);
    void Warn(const std::string& m);
    void Error(const std::string& m);
    Logger(const Logger&) = delete;
    Logger& operator=(const Logger&) = delete;
private:
    Logger() = default;
    void Log(Level level, const std::string& message);
    std::mutex mutex_;
    bool redact_ = false;
    uint64_t salt_ = 0;
    Level min_level_ = Level::kInfo;
    std::optional<std::ofstream> log_file_;
};
}  // namespace qvpn::logging
