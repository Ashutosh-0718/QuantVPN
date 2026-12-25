#!/usr/bin/env bash
# qvpn-client-route.sh - OPT-IN full-tunnel routing for the quantum-safe-vpn CLIENT (Linux, IPv4).
#
# Nothing here runs automatically. The VPN client binary never touches your routing table.
# Start quantum-vpn-client first (it creates the TUN device), then run `apply`.
#
#   plan    print EXACTLY what `apply` would change (changes nothing)
#   apply   make the changes (needs root; asks for confirmation unless --yes)
#   down    remove exactly the routes `apply` added
#   status  show the routes and run the DNS check
#
# What `apply` changes (and nothing else):
#   1. ip route add <server-ip>/32 via <your current gateway> dev <your current interface>
#        so the encrypted UDP packets to the VPN server do not loop into the tunnel
#   2. ip route add 0.0.0.0/1 dev <tun>   and   ip route add 128.0.0.0/1 dev <tun>
#        these two halves are more specific than your default route, so ALL IPv4 traffic uses the tunnel,
#        while your real default route stays untouched (so `down` is a clean removal)
#   3. with --block-ipv6:  ip -6 route add blackhole ::/1  and  8000::/1   (see "IPv6" below)
# NOT changed: /etc/resolv.conf, DNS settings, firewall, sysctls, existing routes. Nothing survives a reboot.
#
# DNS: this script does NOT change your resolver. In full-tunnel mode every IPv4 packet, including DNS queries to any
# public resolver, is routed into the tunnel. A resolver on your LOCAL network (or a local stub such as 127.0.0.53) is
# reached outside the tunnel: `apply` and `status` WARN about each such nameserver. Fix it yourself by pointing your
# resolver at a server reachable through the tunnel.
# IPv6: the tunnel carries IPv4 only. Without --block-ipv6 your IPv6 traffic (if any) bypasses the VPN.
set -euo pipefail

ACTION="" SERVER="" TUN="qvpn0" BLOCK6=0 YES=0 STATE_DIR="/run/qvpn" RESOLV="/etc/resolv.conf"
usage() {
  sed -n '2,27p' "$0" | sed 's/^# \{0,1\}//'
  cat <<USAGE

usage: $0 <plan|apply|down|status> --server-ip <VPN server IPv4> [options]
  --server-ip IP    the VPN server's address as used in client.conf (an IPv4 address, not a hostname)
  --tun IFACE       the client's TUN device (default: qvpn0; must match tun_name in client.conf)
  --block-ipv6      add IPv6 blackhole routes so IPv6 cannot bypass the tunnel
  --resolv FILE     resolver file to check (default: /etc/resolv.conf)
  --state-dir DIR   where added routes are remembered for \`down\` (default: /run/qvpn)
  --yes             do not ask for confirmation in \`apply\`
USAGE
}
die() { echo "error: $*" >&2; exit 1; }
[ $# -ge 1 ] || { usage; exit 2; }
ACTION=$1; shift
while [ $# -gt 0 ]; do
  case $1 in
    --server-ip) SERVER=${2:?}; shift 2;;
    --tun) TUN=${2:?}; shift 2;;
    --block-ipv6) BLOCK6=1; shift;;
    --resolv) RESOLV=${2:?}; shift 2;;
    --state-dir) STATE_DIR=${2:?}; shift 2;;
    --yes) YES=1; shift;;
    -h|--help) usage; exit 0;;
    *) die "unknown argument: $1";;
  esac
done
case $ACTION in plan|apply|down|status) ;; *) usage; exit 2;; esac
ipv4_ok() { local o IFS=.; read -ra o <<<"$1"; [ ${#o[@]} -eq 4 ] || return 1; for x in "${o[@]}"; do [[ $x =~ ^[0-9]{1,3}$ ]] && [ "$x" -le 255 ] || return 1; done; }
[[ $TUN =~ ^[A-Za-z0-9_.-]{1,15}$ ]] || die "invalid --tun"
if [ "$ACTION" = plan ] || [ "$ACTION" = apply ]; then
  [ -n "$SERVER" ] || die "--server-ip is required"
  ipv4_ok "$SERVER" || die "--server-ip must be an IPv4 address like 203.0.113.5"
  case $SERVER in 127.*|0.*) die "the server address must not be a loopback/unspecified address";; esac
fi
[ "$ACTION" = plan ] || [ "$(id -u)" = 0 ] || die "$ACTION needs root"
STATE_FILE="$STATE_DIR/client_routes"

dns_check() {   # warns about nameservers that are reached OUTSIDE the tunnel
  local warned=0 ns dev
  [ -r "$RESOLV" ] || { echo "DNS check: cannot read $RESOLV"; return 0; }
  while read -r key val _; do
    [ "$key" = nameserver ] || continue
    case $val in
      127.*|::1) echo "WARNING (DNS): nameserver $val is a local stub resolver; where ITS upstream queries go cannot be checked here and may bypass the tunnel."; warned=1; continue;;
      *:*) echo "WARNING (DNS): IPv6 nameserver $val is not covered by this IPv4 tunnel (use --block-ipv6 or an IPv4 resolver)."; warned=1; continue;;
    esac
    ipv4_ok "$val" || continue
    dev=$(ip route get "$val" 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -1)
    if [ "$dev" = "$TUN" ]; then echo "DNS check: nameserver $val is reached through $TUN (ok)"
    else echo "WARNING (DNS LEAK): nameserver $val is reached via '${dev:-unknown}', OUTSIDE the tunnel; its queries expose your lookups."; warned=1; fi
  done < "$RESOLV"
  [ "$warned" = 0 ] || echo "DNS check: see warnings above. This script does not change your resolver."
}

plan_lines() {
  local line gw dev
  line=$(ip -4 route get "$SERVER" 2>/dev/null | head -1 || true)
  gw=$(sed -n 's/.* via \([0-9.]*\).*/\1/p' <<<"$line"); dev=$(sed -n 's/.* dev \([^ ]*\).*/\1/p' <<<"$line")
  [ -n "$dev" ] || die "no route to $SERVER at the moment; fix your normal connectivity first"
  [ "$dev" != "$TUN" ] || die "the route to $SERVER already goes through $TUN (tunnel already up in full-tunnel mode?)"
  SRV_ROUTE="$SERVER/32${gw:+ via $gw} dev $dev"
  echo "1. ip route add $SRV_ROUTE"
  echo "2. ip route add 0.0.0.0/1 dev $TUN"
  echo "   ip route add 128.0.0.0/1 dev $TUN"
  [ "$BLOCK6" = 1 ] && { echo "3. ip -6 route add blackhole ::/1"; echo "   ip -6 route add blackhole 8000::/1"; }
  echo "Undo: $0 down --tun $TUN"
  return 0
}

added=()
rollback() { for r in "${added[@]:-}"; do [ -n "$r" ] && ip $r 2>/dev/null || true; done; }
add_route() {   # $1 = "route add ..." (stored as the matching "route del ...")
  if ip $1 2>/dev/null; then added+=("${1/route add/route del}"); printf '%s\n' "${1/route add/route del}" >> "$STATE_FILE"; echo "  added: ip $1"
  else echo "error: 'ip $1' failed" >&2; rollback; rm -f "$STATE_FILE"; exit 1; fi
}

case $ACTION in
  plan|apply)
    echo "== qvpn-client-route: $ACTION   (server=$SERVER tun=$TUN)"
    plan_lines
    [ "$ACTION" = plan ] && { echo "DNS check: runs after apply and in 'status' (it needs the routes in place to be meaningful)"; echo "(plan only: nothing was changed)"; exit 0; }
    ip link show "$TUN" >/dev/null 2>&1 || die "TUN device $TUN not found: start quantum-vpn-client first"
    ip link show "$TUN" | grep -q "UP" || die "TUN device $TUN is not up"
    [ ! -e "$STATE_FILE" ] || die "already applied (state in $STATE_FILE). Run '$0 down' first."
    if [ "$YES" != 1 ]; then read -r -p "Apply these changes now? [type 'yes'] " ans; [ "$ans" = yes ] || die "aborted, nothing changed"; fi
    mkdir -p "$STATE_DIR"; chmod 700 "$STATE_DIR"; : > "$STATE_FILE"
    add_route "route add $SRV_ROUTE"
    add_route "route add 0.0.0.0/1 dev $TUN"
    add_route "route add 128.0.0.0/1 dev $TUN"
    if [ "$BLOCK6" = 1 ]; then
      if ip -6 route show >/dev/null 2>&1 && [ -d /proc/sys/net/ipv6 ]; then add_route "-6 route add blackhole ::/1"; add_route "-6 route add blackhole 8000::/1"
      else echo "note: IPv6 is not available on this host; --block-ipv6 not needed"; fi
    fi
    dns_check
    echo "applied. Verify with: $0 status --tun $TUN"
    ;;
  down)
    if [ ! -e "$STATE_FILE" ]; then echo "nothing to undo (no state file $STATE_FILE)"; exit 0; fi
    tac "$STATE_FILE" | while IFS= read -r cmd; do
      case $cmd in "route del "*|"-6 route del "*) if ip $cmd 2>/dev/null; then echo "  removed: ip $cmd"; else echo "  (already gone) ip $cmd"; fi;; *) echo "  ignoring unexpected state line";; esac
    done
    rm -f "$STATE_FILE"; echo "removed the routes added by apply"
    ;;
  status)
    [ -e "$STATE_FILE" ] && { echo "routes added by apply:"; sed 's/^/  /' "$STATE_FILE"; } || echo "no routes recorded as added by this script"
    echo "default-route halves:"; ip -4 route show | grep -E '^(0\.0\.0\.0/1|128\.0\.0\.0/1|default)' | sed 's/^/  /' || true
    dns_check
    ;;
esac
