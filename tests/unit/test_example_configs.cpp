// The shipped example configs must load as-is (apart from the two placeholders a user has to fill in).
#include <fstream>
#include "common/error.hpp"
#include "config/config.hpp"
#include "test_helpers/check.hpp"
using qvpn::config::Config;
int main() {
    const std::string dir = std::string(QVPN_SOURCE_DIR) + "/config/";
    for (const char* name : {"server.conf.example", "client.conf.example"}) {
        Config c = Config::LoadFromFile(dir + name);
        for (const char* k : {"port", "listen_port", "tun_prefix", "mtu", "rekey_interval", "rekey_after_packets", "session_lifetime"})
            if (c.Has(k)) { CHECK(c.GetInt(k) > 0); }              // throws on "86400  # comment"
        if (c.Has("reconnect")) { const auto v = c.GetString("reconnect"); CHECK(v == "yes" || v == "no"); }
        CHECK(c.GetInt("rekey_interval") == 3600 && c.GetInt("session_lifetime") == 86400);
        CHECK(c.GetInt("rekey_after_packets") == 1073741824);
    }
    TEST_PASS("example_configs");
}
