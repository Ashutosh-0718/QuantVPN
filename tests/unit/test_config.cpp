#include <unistd.h>
#include <cstdlib>
#include <fstream>
#include "common/error.hpp"
#include "config/config.hpp"
#include "test_helpers/check.hpp"
using qvpn::config::Config;
static std::string WriteTemp(const std::string& body) {
    char path[] = "/tmp/qvpn_cfg_XXXXXX";
    int fd = mkstemp(path); close(fd);
    std::ofstream(path) << body;
    return path;
}
int main() {
    auto p = WriteTemp("# comment\n\n  listen_port =  51820 \nname=hello world\nflag = yes\noff = 0\nbad_int = 12x\nbad_bool = maybe\n");
    Config c = Config::LoadFromFile(p);
    CHECK(c.size() == 6);
    CHECK(c.GetInt("listen_port") == 51820);
    CHECK(c.GetString("name") == "hello world");
    CHECK(c.GetBool("flag") == true);
    CHECK(c.GetBool("off") == false);
    CHECK(c.Has("name") && !c.Has("nope"));
    CHECK(c.GetIntOr("nope", 7) == 7);
    CHECK(c.GetStringOr("nope", "x") == "x");
    CHECK(c.GetBoolOr("nope", true) == true);
    CHECK_THROWS(c.GetString("nope"), qvpn::ConfigError);
    CHECK_THROWS(c.GetInt("bad_int"), qvpn::ConfigError);
    CHECK_THROWS(c.GetBool("bad_bool"), qvpn::ConfigError);
    unlink(p.c_str());
    auto q = WriteTemp("this line has no equals sign\n");
    CHECK_THROWS(Config::LoadFromFile(q), qvpn::ConfigError);
    unlink(q.c_str());
    auto r = WriteTemp(" = value\n");
    CHECK_THROWS(Config::LoadFromFile(r), qvpn::ConfigError);
    unlink(r.c_str());
    CHECK_THROWS(Config::LoadFromFile("/nonexistent/qvpn.conf"), qvpn::ConfigError);
    TEST_PASS("config");
}
