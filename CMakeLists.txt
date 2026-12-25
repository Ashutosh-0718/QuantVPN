cmake_minimum_required(VERSION 3.20)
project(quantum_safe_vpn VERSION 0.16.1 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()
add_compile_options(-Wall -Wextra)

find_package(Threads REQUIRED)
find_package(OpenSSL REQUIRED)

# ---- liboqs (ML-KEM / ML-DSA). Pinned; minimal build. ----
include(FetchContent)
set(OQS_MINIMAL_BUILD "KEM_ml_kem_512;KEM_ml_kem_768;KEM_ml_kem_1024;SIG_ml_dsa_44;SIG_ml_dsa_65;SIG_ml_dsa_87" CACHE STRING "" FORCE)
set(OQS_BUILD_ONLY_LIB ON CACHE BOOL "" FORCE)
set(OQS_USE_OPENSSL OFF CACHE BOOL "" FORCE)
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
FetchContent_Declare(liboqs
  GIT_REPOSITORY https://github.com/open-quantum-safe/liboqs.git
  GIT_TAG        97f6b86b1b6d109cfd43cf276ae39c2e776aed80
  GIT_SHALLOW    FALSE)
FetchContent_MakeAvailable(liboqs)
set(LIBOQS_GENERATED_INCLUDE_DIR "${liboqs_BINARY_DIR}/include")

# ---- Phase 14: optional AddressSanitizer + UndefinedBehaviorSanitizer for OUR code (liboqs stays uninstrumented) ----
option(QVPN_SANITIZE "Build this project's code with -fsanitize=address,undefined" OFF)
if(QVPN_SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer -g)
  add_link_options(-fsanitize=address,undefined)
endif()

include_directories(${CMAKE_SOURCE_DIR})

add_library(qvpn_common STATIC logging/logger.cpp config/config.cpp)

add_library(qvpn_security STATIC security/file_security.cpp security/process_hardening.cpp)
target_link_libraries(qvpn_security PUBLIC qvpn_common OpenSSL::Crypto)

add_library(qvpn_crypto STATIC
  crypto/symmetric/aes_gcm.cpp crypto/symmetric/aead.cpp crypto/symmetric/key_utils.cpp crypto/crypto_provider/algorithms.cpp
  crypto/kem/x25519_kex.cpp crypto/kem/ml_kem.cpp
  crypto/kdf/hkdf.cpp crypto/kdf/session_keys.cpp crypto/kdf/key_schedule.cpp
  crypto/hash/hash.cpp
  crypto/signatures/ml_dsa.cpp crypto/signatures/identity_key_store.cpp
  crypto/hybrid/hybrid_kex.cpp)
target_include_directories(qvpn_crypto PUBLIC ${LIBOQS_GENERATED_INCLUDE_DIR})
target_link_libraries(qvpn_crypto PUBLIC qvpn_common qvpn_security OpenSSL::Crypto oqs)

# Handshake + wire formats. (phase5..8 are the superseded earlier handshakes, kept for reference/tests.)
add_library(qvpn_protocol STATIC
  protocol/handshake/phase5_handshake.cpp protocol/handshake/phase6_handshake.cpp
  protocol/handshake/phase7_handshake.cpp protocol/handshake/phase8_handshake.cpp
  protocol/negotiation/suites.cpp protocol/handshake/messages.cpp protocol/handshake/handshake.cpp
  protocol/handshake/server_frontend.cpp)
target_link_libraries(qvpn_protocol PUBLIC qvpn_crypto qvpn_common)

# Data channel: session id, sequence-derived nonces, replay window.
add_library(qvpn_session STATIC session/replay_window.cpp session/secure_channel.cpp session/session.cpp)
target_link_libraries(qvpn_session PUBLIC qvpn_protocol qvpn_crypto)

add_library(qvpn_network STATIC
  network/udp/socket_address.cpp network/udp/udp_socket.cpp
  network/tun/tun_interface.cpp network/ip_packet.cpp network/tun_udp_bridge.cpp)
target_link_libraries(qvpn_network PUBLIC qvpn_session qvpn_common qvpn_crypto)

add_executable(quantum-vpn-server server/main.cpp)
target_link_libraries(quantum-vpn-server PRIVATE qvpn_security qvpn_network qvpn_session qvpn_protocol qvpn_crypto qvpn_common Threads::Threads)
add_executable(quantum-vpn-client client/main.cpp)
target_link_libraries(quantum-vpn-client PRIVATE qvpn_security qvpn_network qvpn_session qvpn_protocol qvpn_crypto qvpn_common Threads::Threads)

# Phase 14: mutation fuzzer for every attacker-facing parser / state machine (see docs/TESTING.md)
add_executable(qvpn-fuzz fuzz/fuzz_main.cpp fuzz/fuzz_targets.cpp)
target_link_libraries(qvpn-fuzz PRIVATE qvpn_security qvpn_network qvpn_session qvpn_protocol qvpn_crypto qvpn_common Threads::Threads)

# Phase 15: benchmark suite (in-process part; the real-binary part is scripts/bench_e2e.sh). Not run by ctest.
add_executable(qvpn-bench benchmarks/bench_main.cpp)
target_link_libraries(qvpn-bench PRIVATE qvpn_security qvpn_session qvpn_protocol qvpn_crypto qvpn_common Threads::Threads)

enable_testing()
if(EXISTS "${CMAKE_SOURCE_DIR}/tests/CMakeLists.txt")
  add_subdirectory(tests)
endif()
