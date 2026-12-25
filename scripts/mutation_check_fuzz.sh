#!/bin/bash
# Phase 14: does the fuzzer actually detect bugs?  Injects known defects into the source, rebuilds qvpn-fuzz and checks
# that the named target reports a finding (exit 1).  The source is restored afterwards (also on Ctrl-C).
# Usage: scripts/mutation_check_fuzz.sh <build dir>      (run from the project root)
set -u
BUILD="${1:?usage: $0 <build dir>}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 2
declare -a FILES=() OLD=() NEW=() TARGET=() NAME=()
add() { FILES+=("$1"); OLD+=("$2"); NEW+=("$3"); TARGET+=("$4"); NAME+=("$5"); }
add protocol/handshake/messages.cpp 'while (!r.AtEnd()) if (r.U8() != 0) return std::nullopt;' 'while (!r.AtEnd()) r.U8();' messages "ClientHello accepts non-zero padding (non-canonical encoding)"
add session/secure_channel.cpp 'if (!window_.Check(seq)) return fail(OpenStatus::kReplay, &ChannelStats::replayed);   // cheap reject before any crypto' 'if (!window_.Check(seq)) return fail(OpenStatus::kReplay, &ChannelStats::replayed); window_.Update(seq);' channel "replay window advanced before authentication (forged packets poison it)"
add protocol/handshake/handshake.cpp 'if (!crypto::ConstantTimeEquals(sc->finished, expected_server_finished_)) return HsError::kConfirmationFailed;' '' handshake_flow "client skips the ServerConfirm MAC check"
add protocol/handshake/server_frontend.cpp 'if (cfg_.require_cookie && !CookieValid(source, ch->random, ch->cookie)) {' 'if (false && cfg_.require_cookie && !CookieValid(source, ch->random, ch->cookie)) {' frontend "front door does no address validation"
add network/ip_packet.cpp 'h->src == self ||' '' ip "server filter accepts the servers own address as a source"
rc=0
restore() { for i in "${!FILES[@]}"; do [ -f "/tmp/qvpn_mut_$i.bak" ] && cp "/tmp/qvpn_mut_$i.bak" "${FILES[$i]}" && rm -f "/tmp/qvpn_mut_$i.bak"; done; }
trap restore EXIT
killed=0
for i in "${!FILES[@]}"; do
  f="${FILES[$i]}"; cp "$f" "/tmp/qvpn_mut_$i.bak"
  python3 - "$f" "${OLD[$i]}" "${NEW[$i]}" << 'PY' || { echo "SETUP ERROR: pattern not found in $f"; rc=2; continue; }
import sys
p,a,b=sys.argv[1:]; s=open(p).read()
if a not in s: sys.exit(1)
open(p,'w').write(s.replace(a,b,1))
PY
  (cd "$BUILD" && make -j3 qvpn-fuzz 2>&1 | grep -E " error" | head -3)
  out=$("$BUILD/qvpn-fuzz" --target "${TARGET[$i]}" --iters 60000 --seed 1 --out /tmp/qvpn_mut_findings 2>&1); st=$?
  if [ $st -eq 1 ]; then echo "KILLED   [${TARGET[$i]}] ${NAME[$i]}"; killed=$((killed+1))
  else echo "SURVIVED [${TARGET[$i]}] ${NAME[$i]}   <-- fuzzer did not notice"; rc=1; fi
  cp "/tmp/qvpn_mut_$i.bak" "$f"; rm -f "/tmp/qvpn_mut_$i.bak"
done
(cd "$BUILD" && make -j3 qvpn-fuzz 2>&1 | grep -E " error")
echo "$killed / ${#FILES[@]} mutants killed"
exit $rc
