#!/bin/bash
# End-to-end test with the REAL server and client binaries.
# The client runs in a network namespace joined to the host by a veth pair, so tunnel traffic
# genuinely crosses UDP instead of being short-circuited by the kernel's local routing.
# Needs: root (CAP_NET_ADMIN), `ip`, /dev/net/tun.  Exits 77 (skip) if they are unavailable.
#
# Usage: e2e_netns_test.sh <directory containing quantum-vpn-server and quantum-vpn-client>
set -u
BIN="${1:?usage: $0 <bin dir>}"
[ "$(id -u)" = 0 ] || { echo "SKIP: needs root"; exit 77; }
command -v ip >/dev/null || { echo "SKIP: no iproute2"; exit 77; }
[ -c /dev/net/tun ] || { echo "SKIP: no /dev/net/tun"; exit 77; }
ip netns add qvpn_probe 2>/dev/null && ip netns del qvpn_probe || { echo "SKIP: cannot create netns"; exit 77; }

W=$(mktemp -d /tmp/qvpn_e2e_XXXXXX)
NS=qvpn_e2e_c
SP=""; CP=""
cleanup() {
  [ -n "$CP" ] && kill -TERM "$CP" 2>/dev/null
  [ -n "$SP" ] && kill -TERM "$SP" 2>/dev/null
  sleep 0.5
  ip netns del $NS 2>/dev/null; ip link del qvs0 2>/dev/null
  rm -rf "$W"
}
trap cleanup EXIT
fail() { echo "FAIL: $*"; echo "--- server.log"; cat "$W/server.log" 2>/dev/null; echo "--- client.log"; cat "$W/client.log" 2>/dev/null; exit 1; }

ip netns add $NS && ip link add qvs0 type veth peer name qvc0 && ip link set qvc0 netns $NS || fail "netns setup"
ip addr add 192.168.77.1/24 dev qvs0 && ip link set qvs0 up
ip netns exec $NS ip addr add 192.168.77.2/24 dev qvc0
ip netns exec $NS ip link set qvc0 up; ip netns exec $NS ip link set lo up

cat > "$W/server.conf" <<CFG
listen_port = 51820
log_level = info
tun_name = qvsrv0
tun_address = 10.8.0.1
tun_prefix = 24
identity_key_path = $W/server_identity.key
CFG

start_server() {
  "$BIN/quantum-vpn-server" --config "$W/server.conf" > "$W/server.log" 2>&1 &
  SP=$!
  for _ in $(seq 1 50); do grep -q "Listening on UDP" "$W/server.log" 2>/dev/null && return 0; sleep 0.1; done
  fail "server did not start"
}
stop_server() { kill -TERM "$SP" 2>/dev/null; wait "$SP" 2>/dev/null; SP=""; }
write_client_conf() {   # $1 = pinned key hex, $2 = modes (default hybrid)
  cat > "$W/client.conf" <<CFG
server = 192.168.77.1
port = 51820
log_level = info
tun_name = qvcli0
tun_address = 10.8.0.2
tun_prefix = 24
server_public_key_hex = $1
modes = ${2:-hybrid}
CFG
}

# ---------- Case 1: client pins the WRONG key -> must refuse, no tunnel ----------
start_server
HEX=$(grep -o "server_public_key_hex): [0-9a-f]*" "$W/server.log" | awk '{print $2}')
[ "${#HEX}" = 3904 ] || fail "could not read the server public key from its log"
WRONG="${HEX:0:100}$( [ "${HEX:100:1}" = 0 ] && echo 1 || echo 0 )${HEX:101}"
write_client_conf "$WRONG"
timeout 20 ip netns exec $NS "$BIN/quantum-vpn-client" --config "$W/client.conf" > "$W/client.log" 2>&1
RC=$?
[ $RC -ne 0 ] || fail "client with a wrong pinned key exited 0"
grep -q "SERVER AUTHENTICATION FAILED" "$W/client.log" || fail "client did not report an authentication failure"
grep -q "Session established" "$W/client.log" && fail "client established a session with an unauthenticated server"
echo "PASS case 1: wrong pinned key rejected (exit $RC), no session"
stop_server

# ---------- Case 2: placeholder / missing key -> client must refuse to start ----------
write_client_conf "REPLACE_WITH_YOUR_SERVERS_ML_DSA_65_PUBLIC_KEY_HEX"
timeout 10 ip netns exec $NS "$BIN/quantum-vpn-client" --config "$W/client.conf" > "$W/client.log" 2>&1
[ $? -ne 0 ] || fail "client started with a placeholder server key"
echo "PASS case 2: placeholder key refused"

# ---------- Case 3: correct key, default (hybrid) -> authenticated tunnel with real traffic ----------
start_server
HEX=$(grep -o "server_public_key_hex): [0-9a-f]*" "$W/server.log" | awk '{print $2}')
[ "${#HEX}" = 3904 ] || fail "no public key"
write_client_conf "$HEX"
start_client() {
  : > "$W/client.log"
  ip netns exec $NS "$BIN/quantum-vpn-client" --config "$W/client.conf" > "$W/client.log" 2>&1 &
  CP=$!
  for _ in $(seq 1 80); do grep -q "TUN interface qvcli0 is up" "$W/client.log" 2>/dev/null && return 0; sleep 0.1; done
  fail "client did not come up"
}
stop_client() { kill -TERM "$CP" 2>/dev/null; wait "$CP" 2>/dev/null; CP=""; }
start_client
grep -q "ML-DSA server authentication successful" "$W/client.log" || fail "no successful authentication"
grep -q "handshake confirmed by both sides" "$W/client.log" || fail "no key confirmation"
grep -q "hybrid (X25519 + ML-KEM-768)" "$W/server.log" || fail "server did not negotiate hybrid"
OUT=$(ip netns exec $NS ping -c 5 -W 2 -i 0.2 10.8.0.1 2>&1)
echo "$OUT" | grep -q " 0% packet loss" || fail "ping through the tunnel lost packets: $OUT"
OUT=$(ip netns exec $NS ping -c 3 -W 2 -s 1200 -M do 10.8.0.1 2>&1)
echo "$OUT" | grep -q " 0% packet loss" || fail "large ping lost packets: $OUT"
echo "PASS case 3: authenticated hybrid tunnel carried real traffic"

# ---------- Case 4: RECONNECT - client closes cleanly (authenticated CLOSE), same server accepts a new session ----------
stop_client
for _ in $(seq 1 50); do grep -q "listening for a new client" "$W/server.log" && break; sleep 0.1; done
grep -q "peer closed the session" "$W/server.log" || fail "server did not see the authenticated CLOSE"
grep -q "listening for a new client" "$W/server.log" || fail "server did not go back to listening"
start_client
OUT=$(ip netns exec $NS ping -c 3 -W 2 -i 0.2 10.8.0.1 2>&1)
echo "$OUT" | grep -q " 0% packet loss" || fail "ping after reconnect failed: $OUT"
[ "$(grep -c "Session established" "$W/server.log")" = 2 ] || fail "expected two sessions on the same server process"
SIDS=$(grep -o "session id [0-9a-f]*" "$W/server.log" | sort -u | wc -l)
[ "$SIDS" -ge 2 ] || fail "session ids were reused across sessions"
stop_client
stop_server
grep -Eq "bridge stopped: sent=([1-9][0-9]*) received=([1-9][0-9]*)" "$W/server.log" || fail "server bridge counters show no traffic"
[ "$(stat -c %a "$W/server_identity.key")" = 600 ] || fail "identity key is not mode 600"
echo "PASS case 4: clean CLOSE + reconnect, fresh session id and keys"

# ---------- Case 5: algorithm negotiation: server only allows PQC, client only offers hybrid -> NO tunnel ----------
echo "allowed_modes = pqc" >> "$W/server.conf"
start_server
write_client_conf "$HEX" hybrid
timeout 20 ip netns exec $NS "$BIN/quantum-vpn-client" --config "$W/client.conf" > "$W/client.log" 2>&1
[ $? -ne 0 ] || fail "client connected although no common mode exists"
grep -q "Session established" "$W/client.log" && fail "a session was established without a common mode"
grep -q "no mutually supported algorithm suite" "$W/server.log" || fail "server did not report the missing common suite"
echo "PASS case 5: no common key-exchange mode -> refused, nothing silently downgraded"

# ---------- Case 6: PQC-only mode works when both sides agree ----------
write_client_conf "$HEX" "pqc"
start_client
grep -q "pqc (ML-KEM-768)" "$W/server.log" || fail "server did not negotiate pqc"
grep -q "Session established.*pqc" "$W/client.log" || fail "client did not report pqc"
OUT=$(ip netns exec $NS ping -c 3 -W 2 -i 0.2 10.8.0.1 2>&1)
echo "$OUT" | grep -q " 0% packet loss" || fail "ping over PQC-only tunnel failed: $OUT"
stop_client
echo "PASS case 6: PQC-only tunnel carried real traffic"

# ---------- Case 7: AUTOMATIC re-keying under load: interval 2 s on both sides, 10 s of continuous ping ----------
stop_server
printf 'allowed_modes = hybrid\nrekey_interval = 2\n' >> "$W/server.conf"
start_server
write_client_conf "$HEX" hybrid
echo "rekey_interval = 2" >> "$W/client.conf"
start_client
OUT=$(ip netns exec $NS ping -c 100 -W 2 -i 0.1 10.8.0.1 2>&1)
echo "$OUT" | grep -q " 0% packet loss" || fail "traffic was lost while re-keying: $OUT"
NC=$(grep -c "re-key complete" "$W/client.log"); NSV=$(grep -c "re-key complete" "$W/server.log")
[ "$NC" -ge 3 ] && [ "$NSV" -ge 3 ] || fail "expected >=3 completed re-keys on each side, got client=$NC server=$NSV"
[ "$(grep -c "Session established" "$W/server.log")" = 1 ] || fail "re-keying must not create a new session"
grep -q "peer closed the session" "$W/server.log" && fail "the session was torn down during re-keying"
stop_client
echo "PASS case 7: $NC/$NSV automatic re-keys (client/server) under continuous traffic, 0% loss, one session"
stop_server

# ---------- Case 8: MANUAL re-key with SIGUSR1 (client side, then server side) ----------
printf 'rekey_interval = 3600\n' >> "$W/server.conf"
start_server
write_client_conf "$HEX" hybrid
start_client
[ "$(grep -c "re-key complete" "$W/client.log")" = 0 ] || fail "unexpected re-key before the trigger"
ip netns exec $NS ping -c 40 -W 2 -i 0.1 10.8.0.1 > "$W/ping8.log" 2>&1 &
PP=$!
sleep 1; kill -USR1 "$CP"
for _ in $(seq 1 30); do [ "$(grep -c "re-key complete" "$W/client.log")" -ge 1 ] && break; sleep 0.1; done
grep -q "manual re-key requested" "$W/client.log" || fail "client did not log the manual request"
[ "$(grep -c "re-key complete" "$W/client.log")" -ge 1 ] || fail "manual re-key (client) did not complete"
sleep 0.5; kill -USR1 "$SP"
for _ in $(seq 1 30); do [ "$(grep -c "re-key complete" "$W/client.log")" -ge 2 ] && break; sleep 0.1; done
[ "$(grep -c "re-key complete" "$W/client.log")" -ge 2 ] || fail "manual re-key (server) did not complete"
wait "$PP"
grep -q " 0% packet loss" "$W/ping8.log" || fail "traffic was lost during manual re-keys: $(cat "$W/ping8.log")"
stop_client
echo "PASS case 8: manual re-key via SIGUSR1 from both sides, 0% loss"
stop_server

# ---------- Case 9: SESSION EXPIRY + automatic reconnect (TUN stays up, new session id) ----------
start_server
write_client_conf "$HEX" hybrid
printf 'session_lifetime = 4\nreconnect = yes\n' >> "$W/client.conf"
start_client
OUT=$(ip netns exec $NS ping -c 3 -W 2 -i 0.2 10.8.0.1 2>&1)
echo "$OUT" | grep -q " 0% packet loss" || fail "ping before expiry failed: $OUT"
for _ in $(seq 1 100); do [ "$(grep -c "Session established" "$W/client.log")" -ge 2 ] && break; sleep 0.1; done
grep -q "session lifetime reached" "$W/client.log" || fail "client did not report the session expiry"
[ "$(grep -c "Session established" "$W/client.log")" -ge 2 ] || fail "client did not reconnect after expiry"
[ "$(grep -c "TUN interface qvcli0 is up" "$W/client.log")" = 1 ] || fail "the TUN device should be created once and survive reconnects"
SIDS=$(grep -o "Session established (session id [0-9a-f]*" "$W/client.log" | sort -u | wc -l)
[ "$SIDS" -ge 2 ] || fail "reconnect reused a session id"
grep -q "peer closed the session" "$W/server.log" || fail "server did not see the CLOSE sent at expiry"
OUT=$(ip netns exec $NS ping -c 3 -W 2 -i 0.2 10.8.0.1 2>&1)
echo "$OUT" | grep -q " 0% packet loss" || fail "ping after expiry+reconnect failed: $OUT"
stop_client
echo "PASS case 9: session expired at its lifetime, client reconnected with a fresh session"
echo "PASS: e2e_netns"
exit 0
