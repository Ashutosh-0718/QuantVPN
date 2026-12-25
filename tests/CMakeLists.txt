set(QVPN_TEST_LIBS qvpn_security qvpn_network qvpn_session qvpn_protocol qvpn_crypto qvpn_common Threads::Threads)

function(qvpn_add_test name src)
  add_executable(${name} ${src})
  target_link_libraries(${name} PRIVATE ${QVPN_TEST_LIBS})
  target_include_directories(${name} PRIVATE ${CMAKE_SOURCE_DIR}/tests)
  add_test(NAME ${name} COMMAND ${name})
  set_tests_properties(${name} PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 120)
endfunction()

# ---- unit: foundation + crypto (Phases 1-8) ----
qvpn_add_test(test_config                unit/test_config.cpp)
qvpn_add_test(test_example_configs       unit/test_example_configs.cpp)
target_compile_definitions(test_example_configs PRIVATE QVPN_SOURCE_DIR="${CMAKE_SOURCE_DIR}")
qvpn_add_test(test_socket_address        unit/test_socket_address.cpp)
qvpn_add_test(test_udp_socket            unit/test_udp_socket.cpp)
qvpn_add_test(test_tun_interface         unit/test_tun_interface.cpp)
qvpn_add_test(test_aes_gcm               unit/test_aes_gcm.cpp)
qvpn_add_test(test_key_utils             unit/test_key_utils.cpp)
qvpn_add_test(test_x25519                unit/test_x25519.cpp)
qvpn_add_test(test_hkdf_session_keys     unit/test_hkdf_session_keys.cpp)
qvpn_add_test(test_ml_kem                unit/test_ml_kem.cpp)
qvpn_add_test(test_ml_dsa                unit/test_ml_dsa.cpp)
qvpn_add_test(test_identity_key_store    unit/test_identity_key_store.cpp)
qvpn_add_test(test_key_protection        unit/test_key_protection.cpp)
qvpn_add_test(test_process_hardening    unit/test_process_hardening.cpp)
qvpn_add_test(test_malformed_input       security/test_malformed_input.cpp)
qvpn_add_test(test_hybrid_kex            unit/test_hybrid_kex.cpp)
qvpn_add_test(test_handshake_wire        unit/test_handshake_wire.cpp)
# ---- unit: Phase 9 ----
qvpn_add_test(test_hash_hmac             unit/test_hash_hmac.cpp)
qvpn_add_test(test_key_schedule          unit/test_key_schedule.cpp)
qvpn_add_test(test_byte_io_packet        unit/test_byte_io_packet.cpp)
qvpn_add_test(test_suites                unit/test_suites.cpp)
qvpn_add_test(test_crypto_agility        unit/test_crypto_agility.cpp)
qvpn_add_test(test_handshake_messages    unit/test_handshake_messages.cpp)
qvpn_add_test(test_replay_window         unit/test_replay_window.cpp)
qvpn_add_test(test_secure_channel        unit/test_secure_channel.cpp)
qvpn_add_test(test_ip_packet             unit/test_ip_packet.cpp)

# ---- integration ----
qvpn_add_test(test_udp_loopback          integration/test_udp_loopback.cpp)
qvpn_add_test(test_hybrid_handshake      integration/test_hybrid_handshake.cpp)
qvpn_add_test(test_server_frontend      integration/test_server_frontend.cpp)
qvpn_add_test(test_handshake_v1          integration/test_handshake_v1.cpp)
qvpn_add_test(test_negotiation_matrix    integration/test_negotiation_matrix.cpp)
qvpn_add_test(test_tun_secure_bridge     integration/test_tun_secure_bridge.cpp)
qvpn_add_test(test_session               integration/test_session.cpp)

# ---- end-to-end with the real binaries (needs root + netns; self-skips otherwise) ----
add_test(NAME e2e_netns
         COMMAND ${CMAKE_SOURCE_DIR}/scripts/e2e_netns_test.sh $<TARGET_FILE_DIR:quantum-vpn-server>)
set_tests_properties(e2e_netns PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 300)
add_test(NAME e2e_agility
         COMMAND ${CMAKE_SOURCE_DIR}/scripts/e2e_agility_test.sh $<TARGET_FILE_DIR:quantum-vpn-server>)
set_tests_properties(e2e_agility PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 300)
add_test(NAME e2e_routing
         COMMAND ${CMAKE_SOURCE_DIR}/scripts/e2e_routing_test.sh $<TARGET_FILE_DIR:quantum-vpn-server>)
set_tests_properties(e2e_routing PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 300)
add_test(NAME e2e_hardening
         COMMAND ${CMAKE_SOURCE_DIR}/scripts/e2e_hardening_test.sh $<TARGET_FILE_DIR:quantum-vpn-server>)
set_tests_properties(e2e_hardening PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 300)
add_test(NAME e2e_flood
         COMMAND ${CMAKE_SOURCE_DIR}/scripts/e2e_flood_test.sh $<TARGET_FILE_DIR:quantum-vpn-server>)
set_tests_properties(e2e_flood PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 120)
add_test(NAME e2e_firewall COMMAND ${CMAKE_SOURCE_DIR}/scripts/e2e_firewall_test.sh)
set_tests_properties(e2e_firewall PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 120)

# Phase 14: short deterministic fuzz run as a regression test (the long campaigns are run by hand, see docs/TESTING.md)
add_test(NAME fuzz_smoke COMMAND qvpn-fuzz --target all --iters 3000 --seed 14 --out ${CMAKE_BINARY_DIR}/fuzz-findings)
set_tests_properties(fuzz_smoke PROPERTIES TIMEOUT 300)
