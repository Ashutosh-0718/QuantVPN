// config/config.hpp - minimal `key = value` parser.
#pragma once
#include <cstdint>
#include <string>
#include <unordered_map>
namespace qvpn::config {
class Config {
public:
    static Config LoadFromFile(const std::string& path);
    std::string GetString(const std::string& key) const;
    int64_t GetInt(const std::string& key) const;
    bool GetBool(const std::string& key) const;
    std::string GetStringOr(const std::string& key, const std::string& fallback) const;
    int64_t GetIntOr(const std::string& key, int64_t fallback) const;
    bool GetBoolOr(const std::string& key, bool fallback) const;
    bool Has(const std::string& key) const;
    size_t size() const { return values_.size(); }
private:
    std::unordered_map<std::string, std::string> values_;
    const std::string& RequireRaw(const std::string& key) const;
};
}  // namespace qvpn::config
