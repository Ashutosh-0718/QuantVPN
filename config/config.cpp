#include "config/config.hpp"
#include <algorithm>
#include <cctype>
#include <fstream>
#include <sstream>
#include "common/error.hpp"
namespace qvpn::config {
namespace {
std::string Trim(const std::string& s) {
    size_t a = 0, b = s.size();
    while (a < b && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
    while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
    return s.substr(a, b - a);
}
}  // namespace
Config Config::LoadFromFile(const std::string& path) {
    std::ifstream file(path);
    if (!file.is_open()) throw qvpn::ConfigError("could not open config file: " + path);
    Config c;
    std::string line;
    int n = 0;
    while (std::getline(file, line)) {
        ++n;
        std::string t = Trim(line);
        if (t.empty() || t[0] == '#') continue;
        size_t eq = t.find('=');
        if (eq == std::string::npos) {
            std::ostringstream o; o << path << ":" << n << ": expected 'key = value', got: " << t;
            throw qvpn::ConfigError(o.str());
        }
        std::string k = Trim(t.substr(0, eq)), v = Trim(t.substr(eq + 1));
        if (k.empty()) { std::ostringstream o; o << path << ":" << n << ": empty key"; throw qvpn::ConfigError(o.str()); }
        c.values_[k] = v;
    }
    return c;
}
const std::string& Config::RequireRaw(const std::string& k) const {
    auto it = values_.find(k);
    if (it == values_.end()) throw qvpn::ConfigError("missing required config key: " + k);
    return it->second;
}
std::string Config::GetString(const std::string& k) const { return RequireRaw(k); }
int64_t Config::GetInt(const std::string& k) const {
    const std::string& raw = RequireRaw(k);
    try {
        size_t used = 0;
        int64_t r = std::stoll(raw, &used);
        if (used != raw.size()) throw std::invalid_argument("trailing");
        return r;
    } catch (const std::exception&) {
        throw qvpn::ConfigError("config key '" + k + "' is not a valid integer: " + raw);
    }
}
bool Config::GetBool(const std::string& k) const {
    std::string l = RequireRaw(k);
    std::transform(l.begin(), l.end(), l.begin(), [](unsigned char c) { return std::tolower(c); });
    if (l == "true" || l == "1" || l == "yes" || l == "on") return true;
    if (l == "false" || l == "0" || l == "no" || l == "off") return false;
    throw qvpn::ConfigError("config key '" + k + "' is not a valid boolean: " + l);
}
std::string Config::GetStringOr(const std::string& k, const std::string& f) const { auto it = values_.find(k); return it == values_.end() ? f : it->second; }
int64_t Config::GetIntOr(const std::string& k, int64_t f) const { return Has(k) ? GetInt(k) : f; }
bool Config::GetBoolOr(const std::string& k, bool f) const { return Has(k) ? GetBool(k) : f; }
bool Config::Has(const std::string& k) const { return values_.find(k) != values_.end(); }
}  // namespace qvpn::config
