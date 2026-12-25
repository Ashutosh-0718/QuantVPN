// fuzz/fuzz_targets.hpp - Phase 14: fuzz targets for every parser / state machine that sees attacker-controlled bytes.
//
// A target takes arbitrary bytes and must (a) never crash, hang or trip a sanitizer, (b) never let an exception other than
// the documented "malformed input" ones escape, and (c) uphold the invariants listed next to it in fuzz_targets.cpp.
// A violated invariant calls FuzzFail(), which aborts with the target name so the driver can save the input.
#pragma once
#include <cstdint>
#include <functional>
#include <string>
#include <vector>
namespace qvpn::fuzz {
using Bytes = std::vector<uint8_t>;
struct Target {
    std::string name;
    std::string what;                              // one line: what is being attacked / which invariant is checked
    std::function<void(const Bytes&)> run;
    std::function<std::vector<Bytes>()> seeds;     // valid (or near-valid) inputs the mutator starts from
    int cost = 1;                                  // relative cost of one execution (the default iteration budget is divided by it)
};
const std::vector<Target>& AllTargets();
[[noreturn]] void FuzzFail(const std::string& what);
}  // namespace qvpn::fuzz
