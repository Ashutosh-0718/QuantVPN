// Always-on assertions. (<cassert> is compiled out under -DNDEBUG, i.e. in Release builds,
// which would make tests silently vacuous.)
#pragma once
#include <cstdio>
#include <cstdlib>
#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::fprintf(stderr, "CHECK FAILED %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            std::exit(1);                                                        \
        }                                                                        \
    } while (0)
#define CHECK_THROWS(expr, ExType)                                               \
    do {                                                                         \
        bool threw_ = false;                                                     \
        try { (void)(expr); } catch (const ExType&) { threw_ = true; }           \
        if (!threw_) {                                                           \
            std::fprintf(stderr, "CHECK_THROWS FAILED %s:%d: %s did not throw %s\n", __FILE__, __LINE__, #expr, #ExType); \
            std::exit(1);                                                        \
        }                                                                        \
    } while (0)
#define TEST_PASS(name) do { std::printf("PASS: %s\n", name); return 0; } while (0)
#define TEST_SKIP(why) do { std::printf("SKIP: %s\n", why); return 77; } while (0)
