// session/replay_window.hpp - sliding-window anti-replay (RFC 6479 style bitmap).
//
// Usage contract (important): call Check() BEFORE decrypting (cheap early reject), and call
// Update() ONLY AFTER the packet authenticated. Updating on an unauthenticated packet would let
// an attacker advance the window and cause legitimate packets to be rejected.
#pragma once
#include <array>
#include <cstdint>
namespace qvpn::session {
class ReplayWindow {
public:
    static constexpr uint64_t kWindowSize = 2048;  // packets of reordering tolerated
    bool Check(uint64_t seq) const;                // true = would be accepted
    void Update(uint64_t seq);                     // mark as seen (call after authentication)
    bool HasAny() const { return any_; }
    uint64_t Highest() const { return highest_; }
private:
    bool Bit(uint64_t seq) const;
    void SetBit(uint64_t seq);
    void ClearBit(uint64_t seq);
    std::array<uint64_t, kWindowSize / 64> words_{};
    uint64_t highest_ = 0;
    bool any_ = false;
};
}  // namespace qvpn::session
