#!/bin/bash
# Mutation check for the handshake front door (protocol/handshake/server_frontend.cpp).
# Each mutation deliberately breaks ONE defence; test_server_frontend must then FAIL. If a mutant survives,
# the test suite has a blind spot. The source file is restored afterwards (even on Ctrl-C).
# Usage: mutation_check_frontend.sh <build dir>      (takes a few minutes: one rebuild per mutant)
set -u
B="${1:?usage: $0 <build dir>}"; SRC="$(cd "$(dirname "$0")/.." && pwd)/protocol/handshake/server_frontend.cpp"
cp "$SRC" "$SRC.orig"; trap 'cp "$SRC.orig" "$SRC"; rm -f "$SRC.orig"' EXIT
declare -a NAMES=(
 "cookie check removed"
 "cookie not bound to source address"
 "cookie not bound to client random"
 "cookie secret never rotates (no expiry)"
 "stale secret survives a long idle gap"
 "per-source rate limit removed"
 "global rate limit removed"
 "half-open table not capped"
 "half-open entries never time out"
 "Retry amplified (sent twice)"
 "any 32-byte cookie accepted"
)
declare -a FROM=(
 'cfg_.require_cookie \&\& !CookieValid('
 'data.insert(data.end(), src.begin(), src.end());'
 'data.insert(data.end(), rnd.begin(), rnd.end());'
 'if (now - rotated_ms_ >= cfg_.cookie_rotation_ms) {'
 'if (now - rotated_ms_ >= 2 \* cfg_.cookie_rotation_ms)'
 'if (!TakeToken(sb->second'
 'if (!TakeToken(global_'
 'half_.size() >= cfg_.max_half_open'
 'now - it->second.created_ms >= cfg_.handshake_timeout_ms'
 'r.replies.push_back(SerializeRetry({ch->random, MakeCookie(secret_cur_, source, ch->random)}));'
 'return a || b;'
)
declare -a TO=(
 'false \&\& !CookieValid('
 '/*mutant*/;'
 '/*mutant*/;'
 'if (false) {'
 'if (false)'
 'if (false \&\& !TakeToken(sb->second'
 'if (false \&\& !TakeToken(global_'
 'false'
 'false'
 'r.replies.push_back(SerializeRetry({ch->random, MakeCookie(secret_cur_, source, ch->random)})); r.replies.push_back(r.replies[0]);'
 'return true;'
)
killed=0; total=${#NAMES[@]}
for i in "${!NAMES[@]}"; do
  cp "$SRC.orig" "$SRC"
  sed -i "s#${FROM[$i]}#${TO[$i]}#" "$SRC"
  if cmp -s "$SRC" "$SRC.orig"; then echo "BAD MUTANT (pattern not found): ${NAMES[$i]}"; exit 2; fi
  if ! (cd "$B" && make test_server_frontend >/dev/null 2>&1); then echo "BAD MUTANT (does not compile): ${NAMES[$i]}"; exit 2; fi
  if (cd "$B" && ./tests/test_server_frontend >/dev/null 2>&1); then echo "SURVIVED: ${NAMES[$i]}"; else echo "killed:   ${NAMES[$i]}"; killed=$((killed+1)); fi
done
cp "$SRC.orig" "$SRC"; (cd "$B" && make test_server_frontend >/dev/null 2>&1)
echo "$killed/$total mutants killed"
[ "$killed" = "$total" ]
