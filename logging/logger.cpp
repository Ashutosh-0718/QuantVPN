#include "logging/logger.hpp"
#include <chrono>
#include <ctime>
#include <iomanip>
#include <cstdio>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <iostream>
#include <random>
#include <regex>
#include <sstream>
#include "common/error.hpp"
namespace qvpn::logging {
const char* LevelTag(Level l) {
    switch (l) {
        case Level::kDebug: return "DEBUG";
        case Level::kInfo: return "INFO ";
        case Level::kWarn: return "WARN ";
        case Level::kError: return "ERROR";
    }
    return "?????";
}
std::optional<Level> ParseLevel(const std::string& t) {
    if (t == "debug") return Level::kDebug;
    if (t == "info") return Level::kInfo;
    if (t == "warn" || t == "warning") return Level::kWarn;
    if (t == "error") return Level::kError;
    return std::nullopt;
}
namespace {
std::string Timestamp() {
    using namespace std::chrono;
    auto now = system_clock::now();
    auto t = system_clock::to_time_t(now);
    auto ms = duration_cast<milliseconds>(now.time_since_epoch()) % 1000;
    std::tm tm_buf{};
    localtime_r(&t, &tm_buf);
    std::ostringstream oss;
    oss << std::put_time(&tm_buf, "%Y-%m-%d %H:%M:%S") << "." << std::setfill('0') << std::setw(3) << ms.count();
    return oss.str();
}
}  // namespace
Logger& Logger::Instance() { static Logger i; return i; }
void Logger::SetLevel(Level l) { std::lock_guard<std::mutex> lk(mutex_); min_level_ = l; }
void Logger::SetLogFile(const std::string& p) {
    std::lock_guard<std::mutex> lk(mutex_);
    int fd = ::open(p.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) throw qvpn::ConfigError("could not open log file (symlinks are refused): " + p);
    ::fchmod(fd, 0600);
    ::close(fd);
    log_file_.emplace(p, std::ios::app);
    if (!log_file_->is_open()) { log_file_.reset(); throw qvpn::ConfigError("could not open log file: " + p); }
}
namespace {
uint64_t Mix(uint64_t x) { x += 0x9e3779b97f4a7c15ull; x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ull; x = (x ^ (x >> 27)) * 0x94d049bb133111ebull; return x ^ (x >> 31); }
}
void Logger::SetRedactEndpoints(bool on) {
    std::lock_guard<std::mutex> lk(mutex_);
    redact_ = on;
    if (on && salt_ == 0) { std::random_device rd; salt_ = (static_cast<uint64_t>(rd()) << 32) ^ rd(); salt_ |= 1; }
}
std::string Logger::RedactEndpoints(const std::string& m, uint64_t salt) {
    static const std::regex re(R"(\b(\d{1,3}\.){3}\d{1,3}:\d{1,5}\b)");
    std::string out; auto last = m.cbegin();
    for (std::sregex_iterator it(m.begin(), m.end(), re), end; it != end; ++it) {
        out.append(last, it->prefix().second);
        uint64_t h = salt;
        for (unsigned char c : it->str()) h = Mix(h ^ c);
        char tag[32]; std::snprintf(tag, sizeof tag, "<peer-%08x>", static_cast<unsigned>(h & 0xffffffffu));
        out += tag; last = it->suffix().first;
    }
    out.append(last, m.cend());
    return out;
}
void Logger::Debug(const std::string& m) { Log(Level::kDebug, m); }
void Logger::Info(const std::string& m) { Log(Level::kInfo, m); }
void Logger::Warn(const std::string& m) { Log(Level::kWarn, m); }
void Logger::Error(const std::string& m) { Log(Level::kError, m); }
void Logger::Log(Level level, const std::string& message) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (level < min_level_) return;
    const std::string& msg = redact_ ? RedactEndpoints(message, salt_) : message;
    std::ostringstream line;
    line << "[" << Timestamp() << "] [" << LevelTag(level) << "] " << msg;
    if (level >= Level::kWarn) std::cerr << line.str() << std::endl; else std::cout << line.str() << std::endl;
    if (log_file_) *log_file_ << line.str() << std::endl;
}
}  // namespace qvpn::logging
