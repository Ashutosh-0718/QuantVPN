// protocol/handshake/wire_util.hpp — tiny helpers for the provisional "prefix || fixed-size body" messages.
// Parsing is strict: exact total size AND exact prefix, otherwise nullopt (never throws on network input).
#pragma once
#include <cstdint>
#include <cstring>
#include <optional>
#include <string>
#include <vector>
namespace qvpn::protocol::detail {
inline std::vector<uint8_t> Cat(const std::string& prefix, const std::vector<uint8_t>& body) {
    std::vector<uint8_t> out(prefix.begin(), prefix.end());
    out.insert(out.end(), body.begin(), body.end());
    return out;
}
// Returns the body if `msg` is exactly prefix || (body_size bytes).
inline std::optional<std::vector<uint8_t>> Strip(const std::string& prefix, size_t body_size,
                                                 const std::vector<uint8_t>& msg) {
    if (msg.size() != prefix.size() + body_size) return std::nullopt;
    if (std::memcmp(msg.data(), prefix.data(), prefix.size()) != 0) return std::nullopt;
    return std::vector<uint8_t>(msg.begin() + static_cast<long>(prefix.size()), msg.end());
}
}  // namespace qvpn::protocol::detail
