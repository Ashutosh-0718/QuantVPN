#!/bin/bash
# End-to-end test of Phase 11 (routing / NAT / firewall scripts) with the REAL binaries and scripts.
#
#   [client ns] 192.168.77.2 --- 192.168.77.1 [server ns] 203.0.113.2 --- 203.0.113.1 [internet ns]
#   client default route = direct via the server box (so a "leak" past the tunnel is visible in the internet ns)
#   the VPN server is reached at 198.51.100.10, which is NOT on the client's LAN: it needs the host route that the script adds
#
# Everything happens in private network namespaces; the host's routes, sysctls and firewall are not touched.
# Needs root, ip, nft, python3, /dev/net/tun. Exits 77 (skip) otherwise.
# Usage: e2e_routing_test.sh <directory containing quantum-vpn-server and quantum-vpn-client>
set -u
BIN="${1:?usage: $0 <bin dir>}"
ROOT=$(cd "$(dirname "$0")/.." && pwd)
NAT="$ROOT/scripts/qvpn-server-nat.sh"; ROUTE="$ROOT/scripts/qvpn-client-route.sh"
PROBE="python3 -I $ROOT/scripts/e2e_helpers/netprobe.py"
[ "$(id -u)" = 0 ] || { echo "SKIP: needs root"; exit 77; }
for c in ip nft python3; do command -v $c >/dev/null || { echo "SKIP: no $c"; exit 77; }; done
[ -c /dev/net/tun ] || { echo "SKIP: no /dev/net/tun"; exit 77; }
ip netns add qvpn_probe 2>/dev/null && ip netns del qvpn_probe || { echo "SKIP: cannot create netns"; exit 77; }
ip netns exec qvpn_probe true 2>/dev/null; ip netns add qvpn_probe2 && ip netns exec qvpn_probe2 nft add table ip t 2>/dev/null; RC=$?; ip netns del qvpn_probe2 2>/dev/null
[ $RC = 0 ] || { echo "SKIP: nftables not usable in a namespace here"; exit 77; }

W=$(mktemp -d /tmp/qvpn_rt_XXXXXX)
CLI=qvpn_r_cli; SRV=qvpn_r_srv; INT=qvpn_r_int
PIDS=()
cleanup() {
  { for p in "${PIDS[@]:-}"; do [ -n "$p" ] && kill -TERM "$p"; done
    sleep 0.5; for p in "${PIDS[@]:-}"; do [ -n "$p" ] && kill -KILL "$p"; done; wait; } 2>/dev/null
  for n in $CLI $SRV $INT; do ip netns del $n 2>/dev/null; done
  rm -rf "$W"
}
trap cleanup EXIT
fail() {
  echo "FAIL: $*"
  for f in server.log client.log; do echo "--- $f"; tail -15 "$W/$f" 2>/dev/null | cut -c1-220; done
  echo "--- client routes"; ip netns exec $CLI ip route show 2>/dev/null
  echo "--- link stats"; for ns in $SRV $CLI $INT; do ip netns exec $ns ip -s -o link 2>/dev/null | awk -v n=$ns '{print n": "$2" "$0}' | cut -c1-30 >/dev/null; ip netns exec $ns ip -s link 2>/dev/null | grep -E "^[0-9]+:|RX:|TX:" -A1 | grep -vE "^--|bytes" | tr '\n' ' ' | sed "s/^/$ns: /"; echo; done
  echo "--- int_udp.log"; cat "$W/int_udp.log" 2>/dev/null
  echo "--- server nft"; ip netns exec $SRV nft list table ip qvpn_vpn 2>/dev/null
  exit 1
}
inns() { local ns=$1; shift; ip netns exec "$ns" "$@"; }
bg() { "$@" > /dev/null 2>&1 & PIDS+=($!); }

# ---------- topology ----------
for n in $CLI $SRV $INT; do ip netns add $n || fail "netns $n"; inns $n ip link set lo up; done
ip link add c0 netns $CLI type veth peer name s0 netns $SRV || fail "veth 1"
ip link add w0 netns $SRV type veth peer name i0 netns $INT || fail "veth 2"
inns $CLI ip addr add 192.168.77.2/24 dev c0; inns $CLI ip link set c0 up
inns $SRV ip addr add 192.168.77.1/24 dev s0; inns $SRV ip link set s0 up
inns $SRV ip addr add 203.0.113.2/24 dev w0; inns $SRV ip link set w0 up
inns $INT ip addr add 203.0.113.1/24 dev i0; inns $INT ip addr add 203.0.113.53/32 dev i0; inns $INT ip link set i0 up
inns $CLI ip route add default via 192.168.77.1
VPN_SERVER=198.51.100.10
inns $SRV ip addr add $VPN_SERVER/32 dev lo
inns $SRV ip route replace 192.168.77.0/24 dev s0 src $VPN_SERVER      # the server answers from the address the client talks to
fwd() { inns $SRV sysctl -n net.ipv4.ip_forward; }

# ---------- "the Internet": echo servers that log WHO they see ----------
: > "$W/int_udp.log"; : > "$W/int_tcp.log"; : > "$W/dns.log"; : > "$W/lan_dns.log"; : > "$W/host.log"
bg ip netns exec $INT $PROBE udp-echo 203.0.113.1 9000 "$W/int_udp.log"
bg ip netns exec $INT $PROBE tcp-echo 203.0.113.1 9001 "$W/int_tcp.log"
bg ip netns exec $INT $PROBE udp-echo 203.0.113.53 53 "$W/dns.log"
bg ip netns exec $SRV $PROBE udp-echo 192.168.77.1 53 "$W/lan_dns.log"      # a "LAN resolver" on the client's local network
sleep 0.5
cprobe() { inns $CLI $PROBE udp-probe "$@" 2>&1; }

# ---------- VPN server (in its own namespace) and client ----------
cat > "$W/server.conf" <<CFG
listen_port = 51820
log_level = info
tun_name = qvsrv0
tun_address = 10.8.0.1
tun_prefix = 24
identity_key_path = $W/server_identity.key
CFG
ip netns exec $SRV "$BIN/quantum-vpn-server" --config "$W/server.conf" > "$W/server.log" 2>&1 & PIDS+=($!)
for _ in $(seq 1 50); do grep -q "Listening on UDP" "$W/server.log" 2>/dev/null && break; sleep 0.1; done
HEX=$(grep -o "server_public_key_hex): [0-9a-f]*" "$W/server.log" | awk '{print $2}')
[ "${#HEX}" = 3904 ] || fail "no server key"
cat > "$W/client.conf" <<CFG
server = $VPN_SERVER
port = 51820
log_level = info
tun_name = qvcli0
tun_address = 10.8.0.2
tun_prefix = 24
server_public_key_hex = $HEX
CFG
ip netns exec $CLI "$BIN/quantum-vpn-client" --config "$W/client.conf" > "$W/client.log" 2>&1 & PIDS+=($!)
for _ in $(seq 1 100); do grep -q "TUN interface qvcli0 is up" "$W/client.log" 2>/dev/null && break; sleep 0.1; done
grep -q "TUN interface qvcli0 is up" "$W/client.log" || fail "client did not come up"
inns $CLI ping -c 3 -W 2 -i 0.2 10.8.0.1 | grep -q " 0% packet loss" || fail "tunnel ping to 10.8.0.1 failed"
echo "PASS case 1: tunnel between client and server works (10.8.0.1 reachable)"

# ---------- Case 2: nothing is forwarded until the operator opts in ----------
[ "$(fwd)" = 0 ] || fail "ip_forward should start at 0 in a new namespace (got $(fwd))"
OUT=$(cprobe 203.0.113.1 9000); [ "$OUT" = TIMEOUT ] || fail "traffic reached the Internet before any NAT/forwarding was configured: $OUT"
inns $SRV "$NAT" plan --wan w0 --tun qvsrv0 > "$W/plan.out" 2>&1 || fail "plan failed: $(cat "$W/plan.out")"
grep -q "ip_forward=1" "$W/plan.out" && grep -q "masquerade" "$W/plan.out" && grep -q "plan only: nothing was changed" "$W/plan.out" || fail "plan output incomplete: $(cat "$W/plan.out")"
inns $SRV nft list table ip qvpn_vpn >/dev/null 2>&1 && fail "plan created the nft table"
[ "$(fwd)" = 0 ] || fail "plan changed ip_forward"
inns $SRV "$NAT" apply --wan w0 --tun qvsrv0 --subnet 10.9.9.0/24 </dev/null >/dev/null 2>&1 && fail "apply ran without confirmation"
inns $SRV nft list table ip qvpn_vpn >/dev/null 2>&1 && fail "unconfirmed apply created the table"
echo "PASS case 2: no forwarding by default; 'plan' shows the changes and changes nothing; 'apply' needs confirmation"

# ---------- Case 3: server script apply ----------
inns $SRV "$NAT" apply --wan w0 --tun qvsrv0 --yes --state-dir "$W/st" > "$W/apply.out" 2>&1 || fail "apply failed: $(cat "$W/apply.out")"
[ "$(fwd)" = 1 ] || fail "ip_forward not enabled"
inns $SRV nft list table ip qvpn_vpn | grep -q masquerade || fail "NAT rule missing"
inns $SRV "$NAT" apply --wan w0 --tun qvsrv0 --yes --state-dir "$W/st" >/dev/null 2>&1 && fail "second apply should refuse"
inns $SRV "$NAT" status --tun qvsrv0 --state-dir "$W/st" | grep -q "PRESENT" || fail "status does not show the table"
inns $SRV nft list tables | grep -c "table" | grep -qx 1 || echo "(note: other nft tables exist in the server namespace)"
echo "PASS case 3: apply enabled forwarding + one nft table; a second apply is refused"

# ---------- Case 4: baseline - WITHOUT the client route script the traffic leaks past the tunnel ----------
: > "$W/int_udp.log"
OUT=$(cprobe 203.0.113.1 9000); sleep 0.3
grep -q "^192.168.77.2 " "$W/int_udp.log" || fail "baseline: direct (non-tunnel) traffic should reach the Internet host with the client's LAN address; the leak detector is broken. log: $(cat "$W/int_udp.log")"
echo "PASS case 4: baseline leak is observable (without full-tunnel routes the Internet host sees the client's real LAN address)"

# ---------- Case 5: client full-tunnel routes ----------
printf 'nameserver 203.0.113.53\n' > "$W/resolv_ok.conf"
printf 'nameserver 192.168.77.1\n' > "$W/resolv_leak.conf"
inns $CLI "$ROUTE" plan --server-ip $VPN_SERVER --tun qvcli0 > "$W/cplan.out" 2>&1 || fail "client plan failed: $(cat "$W/cplan.out")"
grep -q "0.0.0.0/1" "$W/cplan.out" && grep -q "128.0.0.0/1" "$W/cplan.out" && grep -q "$VPN_SERVER/32 via 192.168.77.1" "$W/cplan.out" || fail "client plan incomplete: $(cat "$W/cplan.out")"
inns $CLI ip route show | grep -q "0.0.0.0/1" && fail "client plan changed routes"
inns $CLI "$ROUTE" apply --server-ip $VPN_SERVER --tun qvcli0 --resolv "$W/resolv_ok.conf" --state-dir "$W/stc" --yes > "$W/capply.out" 2>&1 || fail "client apply failed: $(cat "$W/capply.out")"
grep -q "(ok)" "$W/capply.out" && ! grep -q "WARNING" "$W/capply.out" || fail "DNS check should be clean for a resolver behind the tunnel: $(cat "$W/capply.out")"
inns $CLI ip route show | grep -q "^0.0.0.0/1 dev qvcli0" || fail "split default route missing"
inns $CLI ip route show | grep -q "^default via 192.168.77.1" || fail "the original default route must stay untouched"
inns $CLI ip route show | grep -q "^$VPN_SERVER via 192.168.77.1 dev c0" || fail "host route to the VPN server missing"
inns $CLI "$ROUTE" apply --server-ip $VPN_SERVER --tun qvcli0 --state-dir "$W/stc" --yes >/dev/null 2>&1 && fail "second client apply should refuse"
echo "PASS case 5: client routes applied (split default via the tunnel, server host route, original default untouched)"

# ---------- Case 6: traffic now exits through the tunnel and is NATed ----------
inns $CLI ping -c 3 -W 2 -i 0.2 10.8.0.1 | grep -q " 0% packet loss" || fail "tunnel ping broke after routing"
: > "$W/int_udp.log"; : > "$W/int_tcp.log"
OUT=$(cprobe 203.0.113.1 9000); [ "$OUT" = "echo from 203.0.113.2" ] || fail "UDP via tunnel: expected a reply from the NAT address, got: $OUT"
grep -q "^192.168.77.2 " "$W/int_udp.log" && fail "LEAK: a packet reached the Internet host with the real LAN address"
grep -q "^203.0.113.2 " "$W/int_udp.log" || fail "Internet host did not see the server's NAT address"
inns $CLI ping -c 3 -W 2 -i 0.2 203.0.113.1 | grep -q " 0% packet loss" || fail "ping to the Internet host through NAT failed"
OUT=$(inns $CLI $PROBE tcp-probe 203.0.113.1 9001 1500000 2>&1); [ "${OUT%% *}" = OK ] || fail "TCP transfer through NAT failed: $OUT"
grep -q "^203.0.113.2 tcp" "$W/int_tcp.log" && ! grep -q "^192.168.77.2" "$W/int_tcp.log" || fail "TCP source seen by the Internet host was wrong: $(cat "$W/int_tcp.log")"
inns $SRV nft list table ip qvpn_vpn | grep -A1 masquerade | grep -q "packets [1-9]" || fail "NAT counter did not move"
echo "PASS case 6: UDP, ICMP and a 1.5 MB TCP transfer cross the tunnel and are NATed (Internet host saw 203.0.113.2, never the client's LAN address)"

# ---------- Case 7: DNS ----------
: > "$W/dns.log"
OUT=$(cprobe 203.0.113.53 53); [ "$OUT" = "echo from 203.0.113.2" ] || fail "DNS-port query via tunnel: $OUT"
grep -q "^192.168.77.2 " "$W/dns.log" && fail "DNS LEAK: query reached the resolver with the client's real address"
OUT=$(inns $CLI "$ROUTE" status --tun qvcli0 --resolv "$W/resolv_ok.conf" --state-dir "$W/stc" 2>&1); echo "$OUT" | grep -q "203.0.113.53 is reached through qvcli0 (ok)" || fail "dns check (ok case): $OUT"
OUT=$(inns $CLI "$ROUTE" status --tun qvcli0 --resolv "$W/resolv_leak.conf" --state-dir "$W/stc" 2>&1); echo "$OUT" | grep -q "WARNING (DNS LEAK): nameserver 192.168.77.1" || fail "dns check (leak case): $OUT"
printf 'nameserver 127.0.0.53\n' > "$W/resolv_stub.conf"
inns $CLI "$ROUTE" status --tun qvcli0 --resolv "$W/resolv_stub.conf" --state-dir "$W/stc" 2>&1 | grep -q "local stub resolver" || fail "stub resolver warning missing"
: > "$W/lan_dns.log"
OUT=$(cprobe 192.168.77.1 53); sleep 0.3
grep -q "^192.168.77.2 " "$W/lan_dns.log" || fail "expected the LAN resolver to be reached outside the tunnel (that is the leak the script warns about)"
echo "PASS case 7: DNS queries to a resolver behind the tunnel are NATed; the script WARNS about a LAN resolver (verified: it really is reached outside the tunnel)"

# ---------- Case 8: spoofed source addresses cannot enter or leave through the server ----------
: > "$W/int_udp.log"
inns $CLI $PROBE spoof 10.99.0.5 203.0.113.1 9000 >/dev/null; inns $CLI $PROBE spoof 192.168.77.2 203.0.113.1 9000 >/dev/null; sleep 1
[ ! -s "$W/int_udp.log" ] || fail "spoofed packet got through: $(cat "$W/int_udp.log")"
grep -q "source address outside the VPN subnet" "$W/server.log" || fail "server did not log the spoof drop"
inns $CLI $PROBE spoof 10.8.0.2 203.0.113.1 9000 >/dev/null; sleep 1
grep -q "^203.0.113.2 " "$W/int_udp.log" || fail "control: a packet with the legitimate source should pass (technique check)"
echo "PASS case 8: packets with a spoofed source address are dropped by the server; the control packet passes"

# ---------- Case 9: client down restores everything ----------
inns $CLI "$ROUTE" down --tun qvcli0 --state-dir "$W/stc" > "$W/cdown.out" 2>&1 || fail "client down failed"
inns $CLI ip route show | grep -qE "^(0.0.0.0/1|128.0.0.0/1)" && fail "split routes still present"
inns $CLI ip route show | grep -q "^default via 192.168.77.1" || fail "original default route missing after down"
inns $CLI ip route show | grep -q "^$VPN_SERVER " && fail "server host route not removed"
inns $CLI "$ROUTE" down --tun qvcli0 --state-dir "$W/stc" 2>&1 | grep -q "nothing to undo" || fail "second down should be a no-op"
: > "$W/int_udp.log"; cprobe 203.0.113.1 9000 >/dev/null; sleep 0.3
grep -q "^192.168.77.2 " "$W/int_udp.log" || fail "after down, traffic should be back on the direct path"
echo "PASS case 9: client 'down' removed exactly the added routes"

# ---------- Case 10: IPv6 blackhole (route table only) ----------
if [ "$(inns $CLI sysctl -n net.ipv6.conf.all.disable_ipv6 2>/dev/null)" = 0 ]; then
  inns $CLI ip addr add fd00:77::2/64 dev c0 nodad 2>/dev/null; inns $CLI ip -6 route add default via fd00:77::1 dev c0 2>/dev/null
  inns $CLI ip -6 route get 2001:db8::1 2>&1 | grep -q "via fd00:77::1" || fail "IPv6 test setup: no IPv6 default route"
  inns $CLI "$ROUTE" apply --server-ip $VPN_SERVER --tun qvcli0 --block-ipv6 --resolv "$W/resolv_ok.conf" --state-dir "$W/stc" --yes >/dev/null 2>&1 || fail "apply --block-ipv6 failed"
  inns $CLI ip -6 route get 2001:db8::1 2>&1 | grep -qi "blackhole\|unreachable\|prohibit" || fail "IPv6 is not blackholed: $(inns $CLI ip -6 route get 2001:db8::1 2>&1)"
  inns $CLI "$ROUTE" down --tun qvcli0 --state-dir "$W/stc" >/dev/null 2>&1
  inns $CLI ip -6 route get 2001:db8::1 2>&1 | grep -q "via fd00:77::1" || fail "IPv6 default route not restored"
  echo "PASS case 10: --block-ipv6 blackholes IPv6 (route lookup) and 'down' restores it"
else
  echo "SKIP case 10: IPv6 disabled in this environment"
fi

# ---------- Case 11: host-access blocking and client-ip restriction, then full teardown ----------
inns $SRV "$NAT" down --tun qvsrv0 --state-dir "$W/st" >/dev/null 2>&1 || fail "server down failed"
bg ip netns exec $SRV $PROBE udp-echo 10.8.0.1 9500 "$W/host.log"; sleep 0.5
OUT=$(cprobe 10.8.0.1 9500); [ "$OUT" = "echo from 10.8.0.2" ] || fail "baseline: client should reach a service on the server's tunnel address: $OUT"
inns $SRV "$NAT" apply --wan w0 --tun qvsrv0 --client-ip 10.8.0.2 --block-host-access --yes --state-dir "$W/st" >/dev/null 2>&1 || fail "apply with --block-host-access failed"
OUT=$(cprobe 10.8.0.1 9500); [ "$OUT" = TIMEOUT ] || fail "services on the server should be unreachable from the tunnel: $OUT"
inns $CLI ping -c 2 -W 2 10.8.0.1 | grep -q " 0% packet loss" || fail "ICMP echo to the server should still work with --block-host-access"
inns $SRV nft list table ip qvpn_vpn | grep -q "ip saddr != 10.8.0.2" || fail "--client-ip not applied"
inns $SRV "$NAT" down --tun qvsrv0 --state-dir "$W/st" > "$W/sdown.out" 2>&1 || fail "server down failed"
inns $SRV nft list table ip qvpn_vpn >/dev/null 2>&1 && fail "table still present after down"
[ "$(fwd)" = 0 ] || fail "ip_forward not restored (is $(fwd))"
inns $SRV "$NAT" down --tun qvsrv0 --state-dir "$W/st" >/dev/null 2>&1 || fail "second down must not fail"
OUT=$(cprobe 10.8.0.1 9500); [ "$OUT" = "echo from 10.8.0.2" ] || fail "after down, host access should be back: $OUT"
echo "PASS case 11: --block-host-access / --client-ip work; 'down' removes the table and restores ip_forward; down is idempotent"
echo "PASS: e2e_routing"
