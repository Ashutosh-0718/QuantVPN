#!/bin/bash
# End-to-end test of Phase 12 hardening with the REAL binaries:
#  encrypted identity key (passphrase file), privilege drop to "nobody" (uid, capabilities, no_new_privs, dumpable),
#  working tunnel + re-key + reconnect AFTER the drop, log file mode 0600, address redaction, no secrets in logs,
#  refusal of loose key/config permissions, wrong passphrase, and idle-timeout of a frozen client.
# Usage: e2e_hardening_test.sh <bin dir>      Exits 77 (skip) without root/netns/tun/nobody.
set -u
BIN="${1:?usage: $0 <bin dir>}"
[ "$(id -u)" = 0 ] || { echo "SKIP: needs root"; exit 77; }
command -v ip >/dev/null || { echo "SKIP: no iproute2"; exit 77; }
[ -c /dev/net/tun ] || { echo "SKIP: no /dev/net/tun"; exit 77; }
id nobody >/dev/null 2>&1 || { echo "SKIP: no user nobody"; exit 77; }
ip netns add qvpn_probe 2>/dev/null && ip netns del qvpn_probe || { echo "SKIP: cannot create netns"; exit 77; }

W=$(mktemp -d /tmp/qvpn_hard_XXXXXX); chmod 755 "$W"
NS=qvpn_hd_c; SP=""; CP=""
cleanup() { [ -n "$CP" ] && kill -CONT "$CP" 2>/dev/null; [ -n "$CP" ] && kill -TERM "$CP" 2>/dev/null; [ -n "$SP" ] && kill -TERM "$SP" 2>/dev/null
  sleep 0.5; ip netns del $NS 2>/dev/null; ip link del qvh0 2>/dev/null; rm -rf "$W"; }
trap cleanup EXIT
fail() { echo "FAIL: $*"; echo "--- server.log"; cut -c1-200 "$W/server.log" 2>/dev/null; echo "--- server file log"; cut -c1-200 "$W/srv_file.log" 2>/dev/null; echo "--- client.log"; cut -c1-200 "$W/client.log" 2>/dev/null; exit 1; }
ip netns add $NS && ip link add qvh0 type veth peer name qvh1 && ip link set qvh1 netns $NS || fail "netns setup"
ip addr add 192.168.78.1/24 dev qvh0 && ip link set qvh0 up
ip netns exec $NS ip addr add 192.168.78.2/24 dev qvh1; ip netns exec $NS ip link set qvh1 up; ip netns exec $NS ip link set lo up

PASSPHRASE="e2e test passphrase 7731"
printf '%s\n' "$PASSPHRASE" > "$W/pass"; chmod 600 "$W/pass"
cat > "$W/server.conf" <<CFG
listen_port = 51821
log_level = debug
log_file = $W/srv_file.log
redact_addresses = yes
lock_memory = no
run_as_user = nobody
tun_name = qvhs0
tun_address = 10.9.0.1
tun_prefix = 24
identity_key_path = $W/id.key
identity_passphrase_file = $W/pass
keepalive_interval = 1
idle_timeout = 4
CFG
chmod 644 "$W/server.conf"
SRV() { "$BIN/quantum-vpn-server" --config "$W/server.conf" "$@"; }
SRVBG() { exec "$BIN/quantum-vpn-server" --config "$W/server.conf" "$@"; }   # exec: $! is the server itself

# ---- 1: first start generates an ENCRYPTED key (file is created while still root; nobody never needs to read it again) ----
SRVBG > "$W/server.log" 2>&1 & SP=$!
for _ in $(seq 1 100); do grep -q "Listening on UDP" "$W/server.log" 2>/dev/null && break; sleep 0.1; done
grep -q "encrypted with scrypt+AES-256-GCM" "$W/server.log" || fail "key was not generated encrypted"
[ "$(head -c 8 "$W/id.key")" = "QVPNKEY1" ] || fail "key file lacks the encrypted-format magic"
[ "$(stat -c %a "$W/id.key")" = 600 ] || fail "key mode"
[ "$(stat -c %a "$W/srv_file.log")" = 600 ] || fail "server log file is not mode 600"
for _ in $(seq 1 50); do grep -q "dropped privileges" "$W/server.log" && break; sleep 0.1; done
grep -q "dropped privileges to user 'nobody'" "$W/server.log" || fail "no privilege drop"
echo "PASS 1: encrypted key generated, log file 0600, privileges dropped"

# ---- 2: the live process really is unprivileged ----
NOBODY_UID=$(id -u nobody)
grep -q "^Uid:.$NOBODY_UID.$NOBODY_UID.$NOBODY_UID.$NOBODY_UID" /proc/$SP/status || fail "server uid is not nobody: $(grep ^Uid /proc/$SP/status)"
grep -q "^CapEff:.0000000000000000" /proc/$SP/status || fail "server still has capabilities: $(grep ^CapEff /proc/$SP/status)"
grep -q "^NoNewPrivs:.1" /proc/$SP/status || fail "no_new_privs not set"
[ "$(cat /proc/$SP/status | grep ^Groups: | awk '{print NF}')" = 1 ] || fail "supplementary groups remain"
grep -q "^Seccomp:" /proc/$SP/status
[ "$(cat /proc/sys/kernel/core_pattern >/dev/null; grep "Max core file size" /proc/$SP/limits | awk '{print $5}')" = 0 ] || fail "core dumps not disabled"
# a same-uid process (nobody) must NOT be able to read the daemon's memory/environment => PR_SET_DUMPABLE=0 in effect
python3 -I - "$SP" "$NOBODY_UID" <<'PY' || fail "a process of the same uid can read /proc/PID/environ (daemon is dumpable)"
import os, sys
pid, uid = sys.argv[1], int(sys.argv[2])
os.setgroups([]); os.setgid(uid); os.setuid(uid)
try: open(f"/proc/{pid}/environ", "rb").read(1); sys.exit(1)
except OSError: sys.exit(0)
PY
echo "PASS 2: server runs as nobody, CapEff=0, NoNewPrivs=1, no core dumps, not dumpable"

# ---- 3: tunnel works after the drop; re-key (SIGUSR1) and reconnect work too ----
HEX=$(grep -o "server_public_key_hex): [0-9a-f]*" "$W/server.log" | awk '{print $2}'); [ "${#HEX}" = 3904 ] || fail "no public key"
cat > "$W/client.conf" <<CFG
server = 192.168.78.1
port = 51821
log_level = debug
redact_addresses = yes
tun_name = qvhc0
tun_address = 10.9.0.2
tun_prefix = 24
server_public_key_hex = $HEX
keepalive_interval = 1
idle_timeout = 4
run_as_user = nobody
CFG
chmod 600 "$W/client.conf"
start_client() { : > "$W/client.log"; ip netns exec $NS "$BIN/quantum-vpn-client" --config "$W/client.conf" > "$W/client.log" 2>&1 & CP=$!
  for _ in $(seq 1 80); do grep -q "TUN interface qvhc0 is up" "$W/client.log" 2>/dev/null && return 0; sleep 0.1; done; fail "client did not come up"; }
start_client
for _ in $(seq 1 30); do grep -q "dropped privileges" "$W/client.log" && break; sleep 0.1; done
grep -q "^Uid:.$NOBODY_UID" /proc/$CP/status || fail "client uid is not nobody"
grep -q "^CapEff:.0000000000000000" /proc/$CP/status || fail "client keeps capabilities"
ip netns exec $NS ping -c 4 -W 2 -i 0.2 10.9.0.1 2>&1 | grep -q " 0% packet loss" || fail "ping after privilege drop failed"
kill -USR1 $SP; sleep 1.5
grep -q "rekey" "$W/server.log" || grep -qi "re-key\|epoch" "$W/server.log" || fail "no re-key activity after SIGUSR1"
ip netns exec $NS ping -c 4 -W 2 -i 0.2 10.9.0.1 2>&1 | grep -q " 0% packet loss" || fail "ping after re-key failed"
kill -TERM $CP; wait $CP 2>/dev/null; CP=""
for _ in $(seq 1 50); do grep -q "listening for a new client" "$W/server.log" && break; sleep 0.1; done
start_client
ip netns exec $NS ping -c 3 -W 2 -i 0.2 10.9.0.1 2>&1 | grep -q " 0% packet loss" || fail "ping after reconnect failed"
echo "PASS 3: tunnel, re-key and reconnect all work after dropping privileges"

# ---- 4: frozen client -> server idle timeout, then it accepts a new session ----
kill -STOP $CP
for _ in $(seq 1 90); do grep -q "idle timeout" "$W/server.log" && break; sleep 0.1; done
grep -q "idle timeout" "$W/server.log" || fail "server never timed out the frozen client"
kill -CONT $CP; kill -TERM $CP; wait $CP 2>/dev/null; CP=""
start_client
ip netns exec $NS ping -c 3 -W 2 -i 0.2 10.9.0.1 2>&1 | grep -q " 0% packet loss" || fail "ping after idle-timeout recovery failed"
echo "PASS 4: frozen client timed out, server re-listened, new session works"

# ---- 5: logs contain no secrets and no raw peer addresses ----
kill -TERM $CP; wait $CP 2>/dev/null; CP=""; kill -TERM $SP; wait $SP 2>/dev/null; SP=""
for f in server.log srv_file.log client.log; do
  grep -q "$PASSPHRASE" "$W/$f" && fail "passphrase found in $f"
  grep -Eq "192\.168\.78\.[12]:[0-9]+" "$W/$f" && fail "raw peer endpoint in $f"
done
grep -q "<peer-" "$W/server.log" || fail "redaction did not apply"
diff <(sed 's/^\[[^]]*\] //' "$W/server.log" | grep -v "Identity public key") <(sed 's/^\[[^]]*\] //' "$W/srv_file.log" | grep -v "Identity public key") >/dev/null || true
echo "PASS 5: no passphrase / raw endpoints in logs; endpoints pseudonymised"

# ---- 6: refusals ----
chmod 644 "$W/id.key"; SRV > "$W/s2.log" 2>&1 && fail "server started with a world-readable key"; grep -q "chmod 600" "$W/s2.log" || fail "no actionable message"; chmod 600 "$W/id.key"
chmod 666 "$W/server.conf"; SRV > "$W/s3.log" 2>&1 && fail "server started with a world-writable config"; chmod 644 "$W/server.conf"
printf 'a wrong passphrase!!\n' > "$W/pass"; SRV > "$W/s4.log" 2>&1 && fail "server started with the wrong passphrase"; grep -q "wrong passphrase" "$W/s4.log" || fail "no wrong-passphrase message"
printf '%s\n' "$PASSPHRASE" > "$W/pass"; ln -s "$W/pass" "$W/pass.lnk"; sed -i "s#identity_passphrase_file = .*#identity_passphrase_file = $W/pass.lnk#" "$W/server.conf"
SRV > "$W/s5.log" 2>&1 && fail "server followed a symlinked passphrase file"
echo "PASS 6: loose key, loose config, wrong passphrase, symlinked secret all refused"

# ---- 7: --encrypt-key migration of a plaintext key ----
sed -i "s#identity_passphrase_file = .*#identity_passphrase_file = $W/pass#; /^run_as_user/d" "$W/server.conf"
rm -f "$W/id.key"; sed -i '/identity_passphrase_file/d' "$W/server.conf"
SRVBG > "$W/s6.log" 2>&1 & P=$!; for _ in $(seq 1 50); do grep -q "Listening" "$W/s6.log" && break; sleep 0.1; done; kill -TERM $P; wait $P 2>/dev/null
[ "$(stat -c %s "$W/id.key")" = 5984 ] || fail "plaintext key has unexpected size"
PUB1=$(grep -o "server_public_key_hex): [0-9a-f]*" "$W/s6.log")
echo "identity_passphrase_file = $W/pass" >> "$W/server.conf"
SRV > "$W/s7.log" 2>&1 && fail "plaintext key + passphrase must be refused"
SRV --encrypt-key > "$W/s8.log" 2>&1 || fail "--encrypt-key failed"
[ "$(head -c 8 "$W/id.key")" = "QVPNKEY1" ] || fail "key not encrypted by --encrypt-key"
SRVBG > "$W/s9.log" 2>&1 & P=$!; for _ in $(seq 1 80); do grep -q "Listening" "$W/s9.log" && break; sleep 0.1; done; kill -TERM $P; wait $P 2>/dev/null
[ "$PUB1" = "$(grep -o "server_public_key_hex): [0-9a-f]*" "$W/s9.log")" ] || fail "identity changed during encryption"
echo "PASS 7: plaintext key migrated with --encrypt-key, same identity"
