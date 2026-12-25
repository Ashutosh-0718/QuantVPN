#!/usr/bin/env bash
# qvpn-server-nat.sh - OPT-IN routing / NAT / firewall setup for the quantum-safe-vpn SERVER (Linux, IPv4, nftables).
#
# Nothing here runs automatically. The VPN server binary never touches your routing table, sysctls or firewall.
#
#   plan    print EXACTLY what `apply` would change (changes nothing, needs no root except to read state)
#   apply   make the changes (needs root; asks for confirmation unless --yes)
#   down    undo exactly what `apply` did
#   status  show current state (forwarding flag, our nftables table with counters)
#
# What `apply` changes (and nothing else):
#   1. sysctl net.ipv4.ip_forward=1                         (runtime only; the previous value is saved and restored by `down`)
#   2. ONE new nftables table  "ip qvpn_vpn"  with
#        - a forward chain  (priority 0, policy ACCEPT -> it never drops anything that is not VPN traffic):
#            * packets arriving from the tunnel with a source address outside the VPN subnet are dropped (anti-spoofing)
#            * tunnel traffic may only be forwarded to/from the WAN interface (not to other local networks)
#            * TCP MSS of SYNs sent into the tunnel is clamped to the tunnel MTU
#        - a postrouting chain that masquerades VPN-subnet traffic leaving through the WAN interface
#        - optional (--block-host-access): an input chain that stops tunnel clients from reaching services ON the server
#   `down` deletes that one table and restores ip_forward. Existing tables/rules are never read-modified or flushed.
# NOT changed: /etc files, persistent sysctl, other nft tables, iptables, ufw/firewalld, IPv6, DNS. Nothing survives a reboot.
set -euo pipefail

TABLE=qvpn_vpn
ACTION="" WAN="" TUN="qvpn0" SUBNET="10.8.0.0/24" CLIENT_IP="" BLOCK_HOST=0 YES=0 STATE_DIR="/run/qvpn"

usage() {
  sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'
  cat <<USAGE

usage: $0 <plan|apply|down|status> --wan <interface> [options]
  --wan IFACE          interface that reaches the Internet (required for plan/apply)
  --tun IFACE          the server's TUN device          (default: qvpn0; must match tun_name in server.conf)
  --subnet CIDR        the VPN subnet                   (default: 10.8.0.0/24; must match tun_address/tun_prefix)
  --client-ip IP       only this client address may send through the tunnel (default: whole subnet)
  --block-host-access  tunnel clients cannot reach services on the server itself (ICMP echo is still answered)
  --state-dir DIR      where the previous ip_forward value is remembered (default: /run/qvpn)
  --yes                do not ask for confirmation in \`apply\`
USAGE
}
die() { echo "error: $*" >&2; exit 1; }

[ $# -ge 1 ] || { usage; exit 2; }
ACTION=$1; shift
while [ $# -gt 0 ]; do
  case $1 in
    --wan) WAN=${2:?}; shift 2;;
    --tun) TUN=${2:?}; shift 2;;
    --subnet) SUBNET=${2:?}; shift 2;;
    --client-ip) CLIENT_IP=${2:?}; shift 2;;
    --block-host-access) BLOCK_HOST=1; shift;;
    --state-dir) STATE_DIR=${2:?}; shift 2;;
    --yes) YES=1; shift;;
    -h|--help) usage; exit 0;;
    *) die "unknown argument: $1";;
  esac
done
case $ACTION in plan|apply|down|status) ;; *) usage; exit 2;; esac

# ---- validation (these values end up inside nft rules, so be strict) ----
ifname_ok() { [[ $1 =~ ^[A-Za-z0-9_.-]{1,15}$ ]]; }
ipv4_ok() { local o IFS=.; read -ra o <<<"$1"; [ ${#o[@]} -eq 4 ] || return 1; for x in "${o[@]}"; do [[ $x =~ ^[0-9]{1,3}$ ]] && [ "$x" -le 255 ] || return 1; done; }
ifname_ok "$TUN" || die "invalid --tun"
if [ "$ACTION" = plan ] || [ "$ACTION" = apply ]; then
  [ -n "$WAN" ] || die "--wan is required (find yours with: ip route show default)"
  ifname_ok "$WAN" || die "invalid --wan"
  [ "$WAN" != "$TUN" ] || die "--wan and --tun must differ"
  [[ $SUBNET =~ ^([0-9.]+)/([0-9]{1,2})$ ]] || die "--subnet must look like 10.8.0.0/24"
  NET=${BASH_REMATCH[1]} PFX=${BASH_REMATCH[2]}
  ipv4_ok "$NET" || die "invalid subnet address"
  [ "$PFX" -ge 8 ] && [ "$PFX" -le 30 ] || die "subnet prefix must be between 8 and 30"
  if [ -n "$CLIENT_IP" ]; then ipv4_ok "$CLIENT_IP" || die "invalid --client-ip"; fi
fi
[ "$ACTION" = plan ] || [ "$(id -u)" = 0 ] || die "$ACTION needs root"
[ "$ACTION" = plan ] || command -v nft >/dev/null || die "nft (nftables) not found"
[ "$ACTION" != apply ] || ip link show "$WAN" >/dev/null 2>&1 || die "interface $WAN does not exist"

SRC=${CLIENT_IP:-$SUBNET}
STATE_FILE="$STATE_DIR/ip_forward.prev"
current_fwd() { sysctl -n net.ipv4.ip_forward 2>/dev/null || cat /proc/sys/net/ipv4/ip_forward; }
table_exists() { nft list table ip "$TABLE" >/dev/null 2>&1; }

ruleset() {
  cat <<NFT
add table ip $TABLE
add chain ip $TABLE forward { type filter hook forward priority 0; policy accept; }
add rule ip $TABLE forward iifname "$TUN" ip saddr != $SRC counter drop comment "anti-spoof: source must be the VPN client"
add rule ip $TABLE forward iifname "$TUN" oifname != "$WAN" counter drop comment "tunnel clients may only reach the WAN"
add rule ip $TABLE forward oifname "$TUN" iifname != "$WAN" counter drop comment "only WAN traffic may enter the tunnel"
add rule ip $TABLE forward oifname "$TUN" tcp flags syn tcp option maxseg size set rt mtu comment "clamp TCP MSS to the tunnel MTU"
add chain ip $TABLE postrouting { type nat hook postrouting priority srcnat; policy accept; }
add rule ip $TABLE postrouting ip saddr $SRC oifname "$WAN" counter masquerade comment "NAT VPN clients behind the server's WAN address"
NFT
  if [ "$BLOCK_HOST" = 1 ]; then cat <<NFT
add chain ip $TABLE input { type filter hook input priority 0; policy accept; }
add rule ip $TABLE input iifname "$TUN" ct state established,related accept
add rule ip $TABLE input iifname "$TUN" icmp type echo-request accept
add rule ip $TABLE input iifname "$TUN" counter drop comment "tunnel clients cannot reach services on the server"
NFT
  fi
}

advice() {
  echo "Notes:"
  echo "  * Rules and the sysctl are runtime-only and disappear on reboot; to make them permanent put the 'nft' rules above"
  echo "    and net.ipv4.ip_forward=1 into your distribution's own persistent configuration. This script never does that."
  echo "  * The VPN server must be started by you separately; the TUN device '$TUN' must exist for traffic to flow."
  echo "  * A packet is only forwarded if EVERY firewall hook accepts it. Docker/ufw/firewalld often set a DROP policy on"
  echo "    the forward hook; if VPN traffic is dropped, add an explicit allow in THAT firewall. This script will not touch it."
  if command -v iptables >/dev/null 2>&1; then
    pol=$(iptables -S FORWARD 2>/dev/null | head -1 || true)
    case $pol in *"-P FORWARD DROP"*) echo "  * WARNING: iptables FORWARD policy is DROP on this host ($pol). VPN forwarding will likely be blocked until you allow it there.";; esac
  fi
}

case $ACTION in
  plan|apply)
    echo "== qvpn-server-nat: $ACTION   (wan=$WAN tun=$TUN subnet=$SUBNET${CLIENT_IP:+ client=$CLIENT_IP})"
    echo "1. sysctl -w net.ipv4.ip_forward=1        (currently: $(current_fwd 2>/dev/null || echo unknown))"
    echo "2. nft -f - <<'RULES'     # creates ONE new table; no existing table is touched"
    ruleset | sed 's/^/     /'
    echo "   RULES"
    echo "Undo: $0 down --tun $TUN"
    advice
    [ "$ACTION" = plan ] && { echo "(plan only: nothing was changed)"; exit 0; }
    table_exists && die "table 'ip $TABLE' already exists (already applied?). Run '$0 down' first."
    if [ "$YES" != 1 ]; then
      read -r -p "Apply these changes now? [type 'yes'] " ans; [ "$ans" = yes ] || die "aborted, nothing changed"
    fi
    mkdir -p "$STATE_DIR"; chmod 700 "$STATE_DIR"
    [ -e "$STATE_FILE" ] || current_fwd > "$STATE_FILE"
    if ! ruleset | nft -f -; then rm -f "$STATE_FILE"; die "nft refused the ruleset; nothing was changed"; fi
    if ! sysctl -qw net.ipv4.ip_forward=1; then nft delete table ip "$TABLE" || true; rm -f "$STATE_FILE"; die "could not enable forwarding; rolled back"; fi
    echo "applied. Verify with: $0 status --tun $TUN"
    ;;
  down)
    if table_exists; then nft delete table ip "$TABLE" && echo "removed nftables table 'ip $TABLE'"; else echo "nftables table 'ip $TABLE' not present"; fi
    if [ -e "$STATE_FILE" ]; then
      prev=$(cat "$STATE_FILE"); [[ $prev =~ ^[01]$ ]] || die "corrupt state file $STATE_FILE (remove it and set net.ipv4.ip_forward yourself)"
      sysctl -qw net.ipv4.ip_forward="$prev" && rm -f "$STATE_FILE" && echo "restored net.ipv4.ip_forward=$prev"
    else
      echo "no saved ip_forward value in $STATE_DIR: leaving net.ipv4.ip_forward=$(current_fwd) unchanged"
    fi
    ;;
  status)
    echo "net.ipv4.ip_forward = $(current_fwd)   (value before apply: $(cat "$STATE_FILE" 2>/dev/null || echo 'not recorded'))"
    if table_exists; then echo "nftables table 'ip $TABLE' is PRESENT:"; nft list table ip "$TABLE"; else echo "nftables table 'ip $TABLE' is absent"; fi
    ;;
esac
