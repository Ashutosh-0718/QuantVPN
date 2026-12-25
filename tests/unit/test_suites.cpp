#include "common/error.hpp"
#include "protocol/negotiation/suites.hpp"
#include "test_helpers/check.hpp"
using namespace qvpn::protocol;
int main() {
    auto l = ParseKexModeList("hybrid");
    CHECK(l.size() == 1 && l[0] == KexMode::kHybridX25519MlKem768);
    l = ParseKexModeList(" PQC , Hybrid ");
    CHECK(l.size() == 2 && l[0] == KexMode::kMlKem768 && l[1] == KexMode::kHybridX25519MlKem768);
    // a typo or a weak/unknown name must be a hard error, never a silent fallback
    for (const char* bad : {"", "x25519", "classical", "hybrid,", ",hybrid", "hybrid,,pqc", "hybird", "none", "all"})
        CHECK_THROWS(ParseKexModeList(bad), qvpn::ConfigError);
    CHECK_THROWS(ParseKexModeList("pqc,pqc,pqc,pqc,pqc,pqc,pqc,pqc,pqc"), qvpn::ConfigError);  // > 8 entries

    CHECK(IsSupportedKexMode(2) && IsSupportedKexMode(3));
    CHECK(!IsSupportedKexMode(1));  // classical-only is a known ID that is NEVER accepted
    CHECK(!IsSupportedKexMode(0) && !IsSupportedKexMode(8) && !IsSupportedKexMode(0xffff));
    CHECK(KexModeUsesX25519(3) && !KexModeUsesX25519(2) && !KexModeUsesX25519(1));

    using K = KexMode;
    const std::vector<K> hybrid_first = {K::kHybridX25519MlKem768, K::kMlKem768};
    CHECK(*SelectKexMode(hybrid_first, {2, 3}) == K::kHybridX25519MlKem768);   // server preference wins
    CHECK(*SelectKexMode(hybrid_first, {2}) == K::kMlKem768);
    CHECK(*SelectKexMode({K::kMlKem768}, {3, 2}) == K::kMlKem768);
    CHECK(!SelectKexMode({K::kMlKem768}, {3}).has_value());
    CHECK(!SelectKexMode(hybrid_first, {}).has_value());
    CHECK(!SelectKexMode(hybrid_first, {1, 7, 0xffff}).has_value());            // unknown / classical-only ids never match
    CHECK(*SelectKexMode(hybrid_first, {0xffff, 1, 2}) == K::kMlKem768);        // unknown ids are skipped, not fatal
    CHECK(!KexModeName(3).empty() && KexModeName(99).find("unsupported") != std::string::npos);
    TEST_PASS("suites");
}
