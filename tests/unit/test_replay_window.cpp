#include <random>
#include <set>
#include "session/replay_window.hpp"
#include "test_helpers/check.hpp"
using qvpn::session::ReplayWindow;
constexpr uint64_t W = ReplayWindow::kWindowSize;
int main() {
    { // basics
        ReplayWindow w;
        CHECK(w.Check(0)); w.Update(0);
        CHECK(!w.Check(0));
        CHECK(w.Check(1)); w.Update(1);
        CHECK(!w.Check(0) && !w.Check(1) && w.Check(2));
    }
    { // strictly increasing: each accepted exactly once
        ReplayWindow w;
        for (uint64_t s = 0; s < 10000; ++s) { CHECK(w.Check(s)); w.Update(s); CHECK(!w.Check(s)); }
    }
    { // exact window edges
        ReplayWindow w; w.Update(5000);
        CHECK(w.Check(5000 - (W - 1)));   // oldest slot still inside the window
        CHECK(!w.Check(5000 - W));        // one older: fell out
        CHECK(!w.Check(5000 - W - 1000));
        CHECK(w.Check(4999)); w.Update(4999); CHECK(!w.Check(4999));   // reordered packet accepted once
        CHECK(!w.Check(5000));
    }
    { // a jump of >= W forgets everything old; jumps < W keep the remembered bits
        ReplayWindow w; w.Update(100); w.Update(101);
        w.Update(101 + 5);        CHECK(!w.Check(100) && !w.Check(101));
        w.Update(101 + 5 + W);    CHECK(!w.Check(100) && !w.Check(101 + 5)); CHECK(w.Check(101 + 5 + W - 1));
    }
    { // first packet may have any sequence number; then it behaves normally
        ReplayWindow w; w.Update(1000000); CHECK(!w.Check(1000000)); CHECK(w.Check(1000001)); CHECK(!w.Check(1000000 - W));
    }
    { // very large values, no overflow
        ReplayWindow w; w.Update(UINT64_MAX - 5); CHECK(!w.Check(UINT64_MAX - 5)); CHECK(w.Check(UINT64_MAX - 4));
        w.Update(UINT64_MAX - 1); CHECK(w.Check(UINT64_MAX - 3)); CHECK(!w.Check(UINT64_MAX - 1));
        w.Update(UINT64_MAX); CHECK(!w.Check(UINT64_MAX));
    }
    { // Update() of a rejected value must not corrupt state
        ReplayWindow w; w.Update(10000); w.Update(3); w.Update(10000);
        CHECK(!w.Check(10000) && w.Check(9999) && !w.Check(3));
    }
    { // randomized comparison against a trivially-correct reference model
        std::mt19937_64 rng(2026);
        ReplayWindow w; std::set<uint64_t> seen; uint64_t highest = 0; bool any = false;
        uint64_t base = 1000;
        for (int i = 0; i < 400000; ++i) {
            uint64_t s;
            switch (rng() % 10) {
                case 0: base += rng() % (3 * W); s = base; break;                    // jump forward
                case 1: s = base + rng() % 50; break;                                // near the frontier
                default: { int64_t off = static_cast<int64_t>(rng() % (2 * W + 400)) - static_cast<int64_t>(W + 200);
                           s = static_cast<uint64_t>(static_cast<int64_t>(base) + off); }  // around the window edges
            }
            bool expected = !any || s > highest || (highest - s < W && !seen.count(s));
            CHECK(w.Check(s) == expected);
            if (expected) { w.Update(s); seen.insert(s); if (!any || s > highest) highest = s; any = true; }
            if (s > base) base = s;
        }
    }
    TEST_PASS("replay_window");
}
