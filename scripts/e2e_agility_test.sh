#!/bin/bash
# Phase 13 end-to-end: REAL binaries negotiate NON-default algorithms across a veth pair / network namespace.
#  case 1: ML-DSA-87 identity + hybrid-1024 + ChaCha20-Poly1305 + HKDF-SHA-512 -> authenticated tunnel carrying traffic
#  case 2: ML-DSA-44 identity, ML-KEM-512 (explicit opt-in on both sides) + AES-GCM + HKDF-SHA-384 -> tunnel works
#  case 3: no common cipher / no common KDF / pinned-key algorithm differs from the server's -> refused, no session
# Needs root, `ip`, /dev/net/tun. Exits 77 (skip) otherwise.
set -u
BIN="${1:?usage: $0 <bin dir>}"
[ "$(id -u)" = 0 ] || { echo "SKIP: needs root"; exit 77; }
command -v ip >/dev/null || { echo "SKIP: no iproute2"; exit 77; }
[ -c /dev/net/tun ] || { echo "SKIP: no /dev/net/tun"; exit 77; }
ip netns add qvpn_probe 2>/dev/null && ip netns del qvpn_probe || { echo "SKIP: cannot create netns"; exit 77; }
W=$(mktemp -d /tmp/qvpn_agil_XXXXXX); NS=qvpn_agil_c; SP=""; CP=""
cleanup() { [ -n "$CP" ] && kill -TERM "$CP" 2>/dev/null; [ -n "$SP" ] && kill -TERM "$SP" 2>/dev/null; sleep 0.5
  ip netns del $NS 2>/dev/null; ip link del qvs0 2>/dev/null; rm -rf "$W"; }
trap cleanup EXIT
fail() { echo "FAIL: $*"; echo "--- server.log"; cut -c1-300 "$W/server.log" 2>/dev/null; echo "--- client.log"; cut -c1-300 "$W/client.log" 2>/dev/null; exit 1; }
ip netns add $NS && ip link add qvs0 type veth peer name qvc0 && ip link set qvc0 netns $NS || fail "netns setup"
ip addr add 192.168.77.1/24 dev qvs0 && ip link set qvs0 up
ip netns exec $NS ip addr add 192.168.77.2/24 dev qvc0; ip netns exec $NS ip link set qvc0 up; ip netns exec $NS ip link set lo up

start_server() {   # $1 = extra server config lines; fresh identity each time
  rm -f "$W/id.key"
  printf 'listen_port = 51820\nlog_level = info\ntun_name = qvsrv0\ntun_address = 10.8.0.1\ntun_prefix = 24\nidentity_key_path = %s/id.key\n%s\n' "$W" "$1" > "$W/server.conf"
  "$BIN/quantum-vpn-server" --config "$W/server.conf" > "$W/server.log" 2>&1 & SP=$!
  for _ in $(seq 1 80); do grep -q "Listening on UDP" "$W/server.log" 2>/dev/null && break; sleep 0.1; done
  grep -q "Listening on UDP" "$W/server.log" || fail "server did not start"
  HEX=$(grep -o "server_public_key_hex): [0-9a-f]*" "$W/server.log" | awk '{print $2}')
}
stop_server() { kill -TERM "$SP" 2>/dev/null; wait "$SP" 2>/dev/null; SP=""; }
write_client() {   # $1 = pinned hex, $2 = extra client config lines
  printf 'server = 192.168.77.1\nport = 51820\nlog_level = info\ntun_name = qvcli0\ntun_address = 10.8.0.2\ntun_prefix = 24\nserver_public_key_hex = %s\n%s\n' "$1" "$2" > "$W/client.conf"
}
run_client_expect_up() {
  : > "$W/client.log"
  ip netns exec $NS "$BIN/quantum-vpn-client" --config "$W/client.conf" > "$W/client.log" 2>&1 & CP=$!
  for _ in $(seq 1 80); do grep -q "TUN interface qvcli0 is up" "$W/client.log" 2>/dev/null && return 0; sleep 0.1; done
  fail "client did not come up"
}
wait_server_session() { for _ in $(seq 1 100); do grep -q "Session established" "$W/server.log" 2>/dev/null && return 0; sleep 0.1; done; fail "server never logged an established session"; }
stop_client() { kill -TERM "$CP" 2>/dev/null; wait "$CP" 2>/dev/null; CP=""; }
expect_refused() {   # $1 = description, $2 = grep pattern in server.log
  timeout 20 ip netns exec $NS "$BIN/quantum-vpn-client" --config "$W/client.conf" > "$W/client.log" 2>&1
  [ $? -ne 0 ] || fail "$1: client exited 0"
  grep -q "Session established" "$W/client.log" && fail "$1: client established a session"
  grep -q "Session established" "$W/server.log" && fail "$1: server established a session"
  grep -q "$2" "$W/server.log" || fail "$1: server log lacks '$2'"
}
ping_ok() { OUT=$(ip netns exec $NS ping -c 5 -W 2 -i 0.2 10.8.0.1 2>&1); echo "$OUT" | grep -q " 0% packet loss" || fail "$1: ping lost packets: $OUT"
  OUT=$(ip netns exec $NS ping -c 3 -W 2 -s 1200 -M do 10.8.0.1 2>&1); echo "$OUT" | grep -q " 0% packet loss" || fail "$1: large ping lost packets: $OUT"; }

# ---- case 1: everything non-default; the client lists the options in the OPPOSITE order -> server preference must win
start_server $'signature_algorithm = ml-dsa-87\nallowed_modes = hybrid-1024,pqc-768\nciphers = chacha20-poly1305,aes-256-gcm\nkdfs = hkdf-sha512'
[ "${#HEX}" = 5184 ] || fail "ML-DSA-87 public key should be 5184 hex chars, got ${#HEX}"
grep -q "identity algorithm: ML-DSA-87" "$W/server.log" || fail "server did not report ML-DSA-87"
write_client "$HEX" $'modes = pqc-768,hybrid-1024\nciphers = aes-256-gcm,chacha20-poly1305\nkdfs = hkdf-sha384,hkdf-sha512'
run_client_expect_up
grep -q "Pinned server key: ML-DSA-87" "$W/client.log" || fail "client did not identify ML-DSA-87"
grep -q "Session established.*hybrid (X25519 + ML-KEM-1024), cipher chacha20-poly1305, kdf hkdf-sha512" "$W/client.log" || fail "client negotiated unexpected suite"
wait_server_session
grep -q "Session established.*hybrid (X25519 + ML-KEM-1024), cipher chacha20-poly1305, kdf hkdf-sha512" "$W/server.log" || fail "server negotiated unexpected suite"
ping_ok "case 1"
stop_client; stop_server
echo "PASS case 1: ML-DSA-87 + hybrid-1024 + ChaCha20-Poly1305 + HKDF-SHA-512, server preference honoured, traffic flows"

# ---- case 2: ML-DSA-44 + ML-KEM-512 (explicit on both sides)
start_server $'signature_algorithm = ml-dsa-44\nallowed_modes = pqc-512'
[ "${#HEX}" = 2624 ] || fail "ML-DSA-44 public key should be 2624 hex chars, got ${#HEX}"
write_client "$HEX" 'modes = pqc-512'
run_client_expect_up
grep -q "Session established.*pqc (ML-KEM-512), cipher aes-256-gcm, kdf hkdf-sha384" "$W/client.log" || fail "case 2 suite wrong"
wait_server_session
grep -q "Session established.*pqc (ML-KEM-512), cipher aes-256-gcm, kdf hkdf-sha384" "$W/server.log" || fail "case 2 server suite wrong"
ping_ok "case 2"
stop_client; stop_server
echo "PASS case 2: ML-DSA-44 + PQC-only ML-KEM-512 tunnel carried traffic"

# ---- case 3: mismatches fail closed
start_server $'ciphers = chacha20-poly1305'
write_client "$HEX" 'ciphers = aes-256-gcm'
expect_refused "cipher mismatch" "no mutually supported algorithm suite"
stop_server
start_server $'kdfs = hkdf-sha512'
write_client "$HEX" 'kdfs = hkdf-sha384'
expect_refused "kdf mismatch" "no mutually supported algorithm suite"
stop_server
start_server $'signature_algorithm = ml-dsa-87'
OTHER=$(python3 -c "import os;print(os.urandom(1312).hex())")    # an ML-DSA-44-sized pinned key against an ML-DSA-87 server
write_client "$OTHER" ''
expect_refused "signature algorithm mismatch" "no mutually supported algorithm suite"
stop_server
echo "PASS case 3: cipher / KDF / signature-algorithm mismatches refused, no session"

# ---- case 4: SLH-DSA is reserved but NOT implemented: the server must refuse to start with an explanation
rm -f "$W/id.key"
printf 'listen_port = 51820\nlog_level = info\ntun_name = qvsrv0\ntun_address = 10.8.0.1\ntun_prefix = 24\nidentity_key_path = %s/id.key\nsignature_algorithm = slh-dsa-sha2-128s\n' "$W" > "$W/server.conf"
timeout 10 "$BIN/quantum-vpn-server" --config "$W/server.conf" > "$W/server.log" 2>&1
[ $? -ne 0 ] || fail "server started with an unsupported signature algorithm"
grep -qi "slh-dsa" "$W/server.log" || fail "no explanation for the SLH-DSA refusal"
[ ! -e "$W/id.key" ] || fail "an identity key was created for an unsupported algorithm"
echo "PASS case 4: SLH-DSA refused with an explanation"
