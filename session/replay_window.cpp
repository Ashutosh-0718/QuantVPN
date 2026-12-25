#include "session/replay_window.hpp"
namespace qvpn::session {
bool ReplayWindow::Bit(uint64_t seq) const { uint64_t i = seq % kWindowSize; return (words_[i / 64] >> (i % 64)) & 1; }
void ReplayWindow::SetBit(uint64_t seq) { uint64_t i = seq % kWindowSize; words_[i / 64] |= (uint64_t(1) << (i % 64)); }
void ReplayWindow::ClearBit(uint64_t seq) { uint64_t i = seq % kWindowSize; words_[i / 64] &= ~(uint64_t(1) << (i % 64)); }
bool ReplayWindow::Check(uint64_t seq) const {
    if (!any_) return true;
    if (seq > highest_) return true;
    if (highest_ - seq >= kWindowSize) return false;  // too old: fell out of the window
    return !Bit(seq);                                 // inside the window: accept only if not seen
}
void ReplayWindow::Update(uint64_t seq) {
    if (!any_) { words_.fill(0); SetBit(seq); highest_ = seq; any_ = true; return; }
    if (seq > highest_) {
        if (seq - highest_ >= kWindowSize) {
            words_.fill(0);
        } else {
            for (uint64_t s = highest_ + 1;; ++s) { ClearBit(s); if (s == seq) break; }  // slots being reused
        }
        highest_ = seq;
        SetBit(seq);
        return;
    }
    if (highest_ - seq >= kWindowSize) return;  // outside the window: ignore
    SetBit(seq);
}
}  // namespace qvpn::session
