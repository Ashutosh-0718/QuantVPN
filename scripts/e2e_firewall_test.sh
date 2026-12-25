#!/bin/bash
# Tests the nftables rules of scripts/qvpn-server-nat.sh IN ISOLATION (no VPN binaries, no crypto): packets are
# injected from a "tunnel side" namespace so the kernel firewall alone decides. (The VPN server additionally validates
# source addresses itself, which would mask the firewall rule in the full end-to-end test.)
#
#   [peer ns] 10.8.0.2 -- qvt0 10.8.0.1 [router ns] w0 203.0.113.2 -- 203.0.113.1 [internet ns]
#                                        l0 192.168.50.1 -- 192.168.50.2 [lan ns]
# Needs root, ip, nft, python3. Exits 77 (skip) otherwise.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
NAT="$ROOT/scripts/qvpn-server-nat.sh"
PROBE="python3 -I $ROOT/scripts/e2e_helpers/netprobe.py"
[ "$(id -u)" = 0 ] || { echo "SKIP: needs root"; exit 77; }
for c in ip nft python3; do command -v $c >/dev/null || { echo "SKIP: no $c"; exit 77; }; done
ip netns add qvpn_probe 2>/dev/null && ip netns del qvpn_probe || { echo "SKIP: cannot create netns"; exit 77; }
ip netns add qvpn_probe2 && ip netns exec qvpn_probe2 nft add table ip t 2>/dev/null; RC=$?; ip netns del qvpn_probe2 2>/dev/null
[ $RC = 0 ] || { echo "SKIP: nftables not usable in a namespace here"; exit 77; }

W=$(mktemp -d /tmp/qvpn_fw_XXXXXX)
P=qvpn_f_peer; R=qvpn_f_rtr; I=qvpn_f_int; L=qvpn_f_lan
PIDS=()
cleanup() { { for p in "${PIDS[@]:-}"; do [ -n "$p" ] && kill -KILL "$p"; done; wait; } 2>/dev/null; for n in $P $R $I $L; do ip netns del $n 2>/dev/null; done; rm -rf "$W"; }
trap cleanup EXIT
fail() { echo "FAIL: $*"; echo "--- nft"; ip netns exec $R nft list table ip qvpn_vpn 2>&1 | head -30; exit 1; }
inns() { local ns=$1; shift; ip netns exec "$ns" "$@"; }

for n in $P $R $I $L; do ip netns add $n || fail "netns"; inns $n ip link set lo up; done
ip link add qvt0 netns $R type veth peer name p0 netns $P || fail veth
ip link add w0 netns $R type veth peer name i0 netns $I || fail veth
ip link add l0 netns $R type veth peer name lan0 netns $L || fail veth
inns $P ip addr add 10.8.0.2/24 dev p0; inns $P ip link set p0 up; inns $P ip route add default via 10.8.0.1
inns $R ip addr add 10.8.0.1/24 dev qvt0; inns $R ip link set qvt0 up; inns $R ip link set qvt0 mtu 1300
inns $R ip addr add 203.0.113.2/24 dev w0; inns $R ip link set w0 up
inns $R ip addr add 192.168.50.1/24 dev l0; inns $R ip link set l0 up
inns $I ip addr add 203.0.113.1/24 dev i0; inns $I ip link set i0 up
inns $L ip addr add 192.168.50.2/24 dev lan0; inns $L ip link set lan0 up; inns $L ip route add 10.8.0.0/24 via 192.168.50.1
: > "$W/int.log"; : > "$W/lan.log"; : > "$W/rtr.log"; : > "$W/peer.log"; : > "$W/tcp.log"
ip netns exec $I $PROBE udp-echo 203.0.113.1 9000 "$W/int.log" >/dev/null 2>&1 & PIDS+=($!)
ip netns exec $I $PROBE tcp-echo 203.0.113.1 9001 "$W/tcp.log" >/dev/null 2>&1 & PIDS+=($!)
ip netns exec $L $PROBE udp-echo 192.168.50.2 9000 "$W/lan.log" >/dev/null 2>&1 & PIDS+=($!)
ip netns exec $R $PROBE udp-echo 10.8.0.1 9500 "$W/rtr.log" >/dev/null 2>&1 & PIDS+=($!)
ip netns exec $P $PROBE udp-echo 10.8.0.2 9000 "$W/peer.log" >/dev/null 2>&1 & PIDS+=($!)
sleep 0.5
pprobe() { inns $P $PROBE udp-probe "$@" 2>&1; }
lprobe() { inns $L $PROBE udp-probe "$@" 2>&1; }

# ---------- baseline: forwarding on, NO rules (what a bare `ip_forward=1` would give) ----------
inns $R sysctl -qw net.ipv4.ip_forward=1
# a masquerade-less baseline: peer -> LAN works, LAN -> peer works, spoofed sources are forwarded
OUT=$(pprobe 192.168.50.2 9000); [ "$OUT" = "echo from 10.8.0.2" ] || fail "baseline: peer should reach the LAN when forwarding is simply enabled: $OUT"
OUT=$(lprobe 10.8.0.2 9000); [ "$OUT" = "echo from 192.168.50.2" ] || fail "baseline: LAN should reach the peer: $OUT"
: > "$W/int.log"; inns $P $PROBE spoof 10.99.0.5 203.0.113.1 9000 >/dev/null; sleep 0.5
grep -q "^10.99.0.5 " "$W/int.log" || fail "baseline: spoofed source should be forwarded when no rule stops it"
echo "PASS baseline: with only ip_forward=1 the tunnel side can reach the LAN, the LAN can reach it, and spoofed sources are forwarded (this is what the rules prevent)"
inns $R sysctl -qw net.ipv4.ip_forward=0

# ---------- apply ----------
inns $R "$NAT" apply --wan w0 --tun qvt0 --subnet 10.8.0.0/24 --yes --state-dir "$W/st" >/dev/null 2>&1 || fail "apply failed"

OUT=$(pprobe 203.0.113.1 9000); [ "$OUT" = "echo from 203.0.113.2" ] || fail "legitimate traffic to the WAN must be NATed and answered: $OUT"
echo "PASS legitimate client traffic reaches the WAN and is masqueraded"

: > "$W/int.log"; : > "$W/lan.log"
inns $P $PROBE spoof 10.99.0.5 203.0.113.1 9000 >/dev/null; inns $P $PROBE spoof 192.168.50.2 203.0.113.1 9000 >/dev/null
inns $P $PROBE spoof 203.0.113.1 203.0.113.1 9000 >/dev/null; sleep 0.7
[ ! -s "$W/int.log" ] || fail "spoofed-source packets were forwarded: $(cat "$W/int.log")"
inns $R nft list table ip qvpn_vpn | grep "anti-spoof" | grep -q "packets [1-9]" || fail "anti-spoof counter did not move"
echo "PASS spoofed source addresses (outside the VPN subnet) are dropped by the firewall; counter incremented"

OUT=$(pprobe 192.168.50.2 9000); [ "$OUT" = TIMEOUT ] || fail "tunnel client reached the LAN: $OUT"
[ ! -s "$W/lan.log" ] || fail "LAN host saw tunnel traffic: $(cat "$W/lan.log")"
inns $R nft list table ip qvpn_vpn | grep "only reach the WAN" | grep -q "packets [1-9]" || fail "wan-only counter did not move"
echo "PASS tunnel clients cannot reach other local networks (only the WAN)"

: > "$W/peer.log"
OUT=$(lprobe 10.8.0.2 9000); [ "$OUT" = TIMEOUT ] || fail "a LAN host reached the tunnel client: $OUT"
[ ! -s "$W/peer.log" ] || fail "peer saw LAN traffic"
echo "PASS only WAN-originated (reply) traffic can enter the tunnel; the LAN cannot"

# ---------- TCP MSS clamp (qvt0 MTU is 1300 -> MSS 1260 expected on SYN-ACKs sent into the tunnel) ----------
inns $P $PROBE synack-mss p0 6 > "$W/mss.txt" 2>&1 & PIDS+=($!)
sleep 0.5
OUT=$(inns $P $PROBE tcp-probe 203.0.113.1 9001 200000 2>&1); [ "${OUT%% *}" = OK ] || fail "TCP through NAT failed: $OUT"
sleep 1; MSS=$(cat "$W/mss.txt")
[ "$MSS" = 1260 ] || fail "SYN-ACK MSS into the tunnel should be clamped to 1260 (tunnel MTU 1300 - 40), saw: $MSS"
echo "PASS TCP MSS is clamped to the tunnel MTU (SYN-ACK carried MSS $MSS)"

# ---------- block-host-access ----------
inns $R "$NAT" down --tun qvt0 --state-dir "$W/st" >/dev/null 2>&1 || fail "down failed"
inns $R sysctl -n net.ipv4.ip_forward | grep -qx 0 || fail "ip_forward not restored"
OUT=$(pprobe 10.8.0.1 9500); [ "$OUT" = "echo from 10.8.0.2" ] || fail "baseline host access: $OUT"
inns $R "$NAT" apply --wan w0 --tun qvt0 --block-host-access --yes --state-dir "$W/st" >/dev/null 2>&1 || fail "apply --block-host-access failed"
OUT=$(pprobe 10.8.0.1 9500); [ "$OUT" = TIMEOUT ] || fail "host service still reachable from the tunnel: $OUT"
inns $P ping -c 2 -W 2 10.8.0.1 | grep -q " 0% packet loss" || fail "ICMP echo to the server must still work"
OUT=$(pprobe 203.0.113.1 9000); [ "$OUT" = "echo from 203.0.113.2" ] || fail "forwarding broken by --block-host-access: $OUT"
echo "PASS --block-host-access: services on the server are unreachable from the tunnel, ping and forwarding still work"

# ---------- down restores the baseline ----------
inns $R "$NAT" down --tun qvt0 --state-dir "$W/st" >/dev/null 2>&1 || fail "down failed"
inns $R nft list table ip qvpn_vpn >/dev/null 2>&1 && fail "table still present"
inns $R nft list tables | grep -q . && fail "unexpected leftover tables: $(inns $R nft list tables)"
inns $R sysctl -n net.ipv4.ip_forward | grep -qx 0 || fail "ip_forward not restored"
echo "PASS down leaves no nft tables behind and restores ip_forward"
echo "PASS: e2e_firewall"
