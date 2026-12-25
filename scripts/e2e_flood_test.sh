#!/bin/bash
# Flood test with the real binaries: while garbage / ClientHello-shaped floods hit the server's UDP port from the
# client namespace, (a) the server never answers a stranger with more bytes than it received, (b) its log stays small,
# (c) a legitimate client can still connect and pass traffic DURING the flood, (d) after the flood nothing is wedged.
# Usage: e2e_flood_test.sh <bin dir>      Exits 77 (skip) without root/netns/tun.
set -u
BIN="${1:?usage: $0 <bin dir>}"; HELP="$(cd "$(dirname "$0")" && pwd)/e2e_helpers"
[ "$(id -u)" = 0 ] || { echo "SKIP: needs root"; exit 77; }
command -v ip >/dev/null && [ -c /dev/net/tun ] || { echo "SKIP: no ip/tun"; exit 77; }
ip netns add qvpn_probe 2>/dev/null && ip netns del qvpn_probe || { echo "SKIP: cannot create netns"; exit 77; }
W=$(mktemp -d /tmp/qvpn_flood_XXXXXX); NS=qvpn_fl_c; SP=""; CP=""; FP=""
cleanup() { for p in $FP $CP $SP; do kill -TERM $p 2>/dev/null; done; sleep 0.5; ip netns del $NS 2>/dev/null; ip link del qvf0 2>/dev/null; rm -rf "$W"; }
trap cleanup EXIT
fail() { echo "FAIL: $*"; echo "--- server.log (tail)"; tail -n 15 "$W/server.log" | cut -c1-200; echo "--- client.log (tail)"; tail -n 15 "$W/client.log" 2>/dev/null | cut -c1-200; exit 1; }
ip netns add $NS && ip link add qvf0 type veth peer name qvf1 && ip link set qvf1 netns $NS || fail "netns"
ip addr add 192.168.79.1/24 dev qvf0 && ip link set qvf0 up
ip netns exec $NS ip addr add 192.168.79.2/24 dev qvf1; ip netns exec $NS ip link set qvf1 up; ip netns exec $NS ip link set lo up
cat > "$W/server.conf" <<CFG
listen_port = 51822
log_level = info
tun_name = qvfs0
tun_address = 10.10.0.1
tun_prefix = 24
identity_key_path = $W/id.key
CFG
chmod 600 "$W/server.conf"
"$BIN/quantum-vpn-server" --config "$W/server.conf" > "$W/server.log" 2>&1 & SP=$!
for _ in $(seq 1 100); do grep -q "Handshake front door" "$W/server.log" 2>/dev/null && break; sleep 0.1; done
HEX=$(grep -o "server_public_key_hex): [0-9a-f]*" "$W/server.log" | awk '{print $2}'); [ "${#HEX}" = 3904 ] || fail "no key"
cat > "$W/client.conf" <<CFG
server = 192.168.79.1
port = 51822
log_level = info
tun_name = qvfc0
tun_address = 10.10.0.2
tun_prefix = 24
server_public_key_hex = $HEX
CFG
chmod 600 "$W/client.conf"

# ---- flood from the client namespace (a different source port than the real client) ----
ip netns exec $NS python3 -I "$HELP/flood.py" --host 192.168.79.1 --port 51822 --seconds 6 --pps 1000 > "$W/flood.out" 2>&1 & FP=$!
sleep 1
# a legitimate client connects while the flood is running
ip netns exec $NS "$BIN/quantum-vpn-client" --config "$W/client.conf" > "$W/client.log" 2>&1 & CP=$!
OK=0; for _ in $(seq 1 150); do grep -q "TUN interface qvfc0 is up" "$W/client.log" 2>/dev/null && { OK=1; break; }; sleep 0.1; done
[ $OK = 1 ] || fail "legitimate client could not connect during the flood"
ip netns exec $NS ping -c 3 -W 2 -i 0.3 10.10.0.1 2>&1 | tee "$W/ping1.out" | grep -q " 0% packet loss" || fail "tunnel traffic failed during the flood: $(tail -n 3 "$W/ping1.out")"
echo "PASS 1: legitimate client connected and passed traffic during the flood"
wait $FP; FP=""
read -r _ PK SENT RCVD < <(sed 's/FLOOD //; s/=/ /g' "$W/flood.out" | awk '{print "x", $2, $4, $6}')
[ -n "${SENT:-}" ] || fail "flood helper produced no result: $(cat "$W/flood.out")"
echo "     flood sent $SENT bytes in $PK packets, received $RCVD bytes back"
[ "$RCVD" -le "$SENT" ] || fail "server sent more bytes than it received from a stranger (amplification)"
echo "PASS 2: no amplification (received <= sent: $RCVD <= $SENT)"
LINES=$(wc -l < "$W/server.log"); [ "$LINES" -lt 120 ] || fail "server log grew to $LINES lines under flood (log flooding)"
echo "PASS 3: server log stayed small under flood ($LINES lines)"
ip netns exec $NS ping -c 3 -W 2 -i 0.3 10.10.0.1 2>&1 | grep -q " 0% packet loss" || fail "tunnel dead after the flood"
kill -0 $SP 2>/dev/null || fail "server died"
echo "PASS 4: tunnel and server healthy after the flood"
