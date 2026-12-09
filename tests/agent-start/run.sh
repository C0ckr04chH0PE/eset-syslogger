#!/usr/bin/env bash
# tests/agent-start/run.sh - the read positions that esetlog-agent-prestart gives a new Wazuh reader
# Runs the hook of the repository unchanged against prepared files, in a throwaway container as root (it writes the
# appliance's paths: /var/log/eset, /var/ossec, /var/lib/esetlog, /run/esetlog). GitHub Actions runs it; by hand:
#   docker run --rm -v "$PWD:/src:ro" debian:trixie bash -c \
#     'apt-get update -qq && apt-get install -y -qq jq procps >/dev/null && bash /src/tests/agent-start/run.sh'
# PRESTART=<file> tests another version of the hook (to see a test fail on the code it was written for).
# Every case checks the invariant: a file's new position is never past what the manager confirmed for it (nor past
# its end), and its SHA-1 is the one of the bytes up to that position, which the reader checks.
set -uo pipefail
SRC="$(cd "$(dirname "$0")/../.." && pwd)"
PRESTART="${PRESTART:-$SRC/rootfs/usr/local/sbin/esetlog-agent-prestart}"
[ "$(id -u)" = 0 ] || { echo "run as root, in a throwaway container"; exit 2; }
[ -f /.dockerenv ] || [ "${CI:-}" = true ] || { echo "refused: this test writes the appliance's paths; run it in a throwaway container"; exit 2; }
[ ! -e /var/ossec/bin/wazuh-agentd ] || { echo "refused: a Wazuh agent is installed here"; exit 2; }
for c in jq perl sha1sum flock pgrep; do command -v "$c" >/dev/null || { echo "missing: $c"; exit 2; }; done

LOGD=/var/log/eset; PLAIN=/var/log/esetlog/heartbeat.log; FS=/var/ossec/queue/logcollector/file_status.json
D=/var/lib/esetlog/delivered.json; RUND=/run/esetlog; MSG=/tmp/agent-start.messages
EMPTY=da39a3ee5e6b4b0d3255bfef95601890afd80709
fails=0; cases=0
pass(){ echo "  ok   $*"; }
bad(){ echo "  FAIL $*"; fails=$((fails + 1)); }

# the hook's messages go to syslog: a stand-in logger keeps them in a file
mkdir -p /tmp/agent-start-bin
cat > /tmp/agent-start-bin/logger <<'EOF'
#!/bin/sh
while [ $# -gt 0 ]; do case "$1" in -t) shift 2 ;; *) break ;; esac; done
printf '%s\n' "$*" >> /tmp/agent-start.messages
EOF
chmod 0755 /tmp/agent-start-bin/logger

reset(){ # a clean appliance: the hook, its libraries, an agent configuration with one plain log
  rm -rf "$LOGD" /var/log/esetlog /var/ossec /var/lib/esetlog "$RUND" /etc/esetlog "$MSG"
  mkdir -p "$LOGD" /var/log/esetlog /var/ossec/queue/logcollector /var/ossec/etc /var/ossec/logs /var/lib/esetlog \
           "$RUND" /etc/esetlog /usr/local/lib/esetlog /usr/local/sbin
  install -m 0755 "$PRESTART" /usr/local/sbin/esetlog-agent-prestart
  for l in nodes.sh outage.sh delivery.sh; do install -m 0644 "$SRC/rootfs/usr/local/lib/esetlog/$l" /usr/local/lib/esetlog/; done
  echo 'WAZUH_MANAGER=""' > /etc/esetlog/config
  printf '<ossec_config>\n  <localfile>\n    <location>%s</location>\n    <log_format>syslog</log_format>\n  </localfile>\n</ossec_config>\n' "$PLAIN" > /var/ossec/etc/ossec.conf
  : > /var/ossec/logs/ossec.log
}
lines(){ # lines <file> <count> <tag>: <count> lines of about 100 bytes
  local i; for i in $(seq 1 "$2"); do printf '{"event_type":"Test","n":%d,"tag":"%s","pad":"%s"}\n' "$i" "$3" "$(printf '%050d' "$i")"; done > "$1"
}
upto(){ head -n "$2" "$1" | wc -c; }                    # upto <file> <n>: the byte position after line n
size(){ stat -c %s "$1"; }
ino(){ stat -c %i "$1"; }
sha_bytes(){ if [ "$1" -eq 0 ]; then echo "$EMPTY"; else head -c "$1" "$2" | sha1sum | cut -d' ' -f1; fi; }
sha_lines(){ head -c "$1" "$2" | perl -pe 's/\0.*//s' | sha1sum | cut -d' ' -f1; }   # what the reader stores
delivered(){ # delivered '<path> <offset> <inode>'...: the positions the manager confirmed
  printf '%s\n' "$@" | jq -R -s '{time: "2026-12-09T10:00:00Z", files: [split("\n")[] | select(length > 0) | split(" ") | {path: .[0], offset: (.[1] | tonumber), ino: (.[2] | tonumber)}]}' > "$D"
}
previous(){ # previous '<path> <offset> <sha1>'...: the positions the previous reader stored
  printf '%s\n' "$@" | jq -R -s '{files: [split("\n")[] | select(length > 0) | split(" ") | {path: .[0], offset: .[1], hash: .[2]}]}' > "$FS"
}
run(){ PATH="/tmp/agent-start-bin:$PATH" /usr/local/sbin/esetlog-agent-prestart > /tmp/agent-start.out 2>&1; RC=$?; }
got(){ jq -r --arg p "$1" '.files[] | select(.path == $p) | .offset' "$FS" 2>/dev/null; }
expect(){ # expect <file> <position> <what>
  local o; o=$(got "$1")
  if [ "$o" = "$2" ]; then pass "$3: position $o"; else bad "$3: position ${o:-none}, expected $2"; fi
}
invariant(){ # every position: at most the confirmed one (0 without one) and the file's size, with the SHA-1 of its bytes
  local path off hash c
  while IFS=$'\t' read -r path off hash; do
    c=$(jq -r --arg p "$path" --argjson i "$(ino "$path")" '[.files[]? | select(.path == $p and (.ino == $i or .ino == 0)) | .offset] | first // 0' "$D" 2>/dev/null)
    [ -n "$c" ] || c=0
    if [ "$off" -gt "$c" ]; then bad "invariant: $path at $off, past the confirmed $c"; continue; fi
    if [ "$off" -gt "$(size "$path")" ]; then bad "invariant: $path at $off, past its end"; continue; fi
    if [ "$hash" != "$(sha_bytes "$off" "$path")" ]; then bad "invariant: $path at $off with a SHA-1 that is not the one of its bytes"; continue; fi
  done < <(jq -r '.files[] | [.path, .offset, .hash] | @tsv' "$FS")
  pass "invariant: no position past the confirmed one, every SHA-1 the one of the bytes"
}
started_ok(){
  [ "$RC" = 0 ] && pass "the hook succeeded" || bad "the hook exited with $RC: $(tail -n 3 /tmp/agent-start.out)"
  [ -s "$RUND/started-on-confirmed" ] && pass "token: the reader starts on the confirmed positions" || bad "no token after a successful start"
}

echo "== 1. confirmed positions: what was read after them is sent again"
cases=$((cases + 1)); reset
E1=$LOGD/eset-20261209-10.json; E2=$LOGD/eset-20261209-11.json
lines "$E1" 10 a; lines "$E2" 3 b; lines "$PLAIN" 5 h
delivered "$E1 $(upto "$E1" 4) $(ino "$E1")" "$PLAIN $(upto "$PLAIN" 2) $(ino "$PLAIN")"
previous "$E1 $(upto "$E1" 8) $(sha_bytes "$(upto "$E1" 8)" "$E1")" "$E2 $(size "$E2") $(sha_bytes "$(size "$E2")" "$E2")" \
         "$PLAIN $(size "$PLAIN") $(sha_bytes "$(size "$PLAIN")" "$PLAIN")"
date -u > "$RUND/delivery-uncertain"
run; started_ok
expect "$E1" "$(upto "$E1" 4)" "event file: back to its confirmed position (lines 5 to 8 again)"
expect "$E2" 0 "event file without a confirmation: from its beginning"
expect "$PLAIN" "$(upto "$PLAIN" 2)" "plain log: back to its confirmed position"
[ ! -e "$RUND/delivery-uncertain" ] && pass "the note of an uncertain delivery is void after the start" || bad "the uncertain-delivery note is still there"
grep -q 'are sent again' "$MSG" && pass "message: read later and not confirmed, sent again" || bad "no message about the repeated part"
invariant

echo "== 2. power loss: NUL bytes where the last lines of a plain log were"
cases=$((cases + 1)); reset
lines "$PLAIN" 6 h; full=$(size "$PLAIN"); keep=$(upto "$PLAIN" 4); conf=$(upto "$PLAIN" 3)
# the blocks of lines 5 and 6 never reached the disk: same size, zeros instead of their bytes
head -c "$keep" "$PLAIN" > /tmp/p; head -c $((full - keep)) /dev/zero >> /tmp/p; cat /tmp/p > "$PLAIN"
delivered "$PLAIN $conf $(ino "$PLAIN")"
previous "$PLAIN $full $(sha_lines "$full" "$PLAIN")"
[ "$(sha_lines "$full" "$PLAIN")" != "$(sha_bytes "$full" "$PLAIN")" ] && pass "fixture: the stored SHA-1 (lines up to NUL) is not the one of the bytes" || bad "fixture: no NUL bytes in the file"
run; started_ok
expect "$PLAIN" "$conf" "plain log with NUL bytes: same file, back to its confirmed position, not to its beginning"
[ ! -s "$RUND/positions.cut" ] && ! grep -q 'no longer as the previous reader left them' "$MSG" && pass "recognized as the file the reader left (its stored SHA-1 over lines up to NUL)" || bad "taken for a changed file"
invariant

echo "== 3. power loss: a plain log shorter than its confirmed position"
cases=$((cases + 1)); reset
lines "$PLAIN" 6 h; conf=$(upto "$PLAIN" 5); prev=$(size "$PLAIN")
previous "$PLAIN $prev $(sha_bytes "$prev" "$PLAIN")"
truncate -s "$(upto "$PLAIN" 3)" "$PLAIN"
delivered "$PLAIN $conf $(ino "$PLAIN")"
run; started_ok
expect "$PLAIN" "$(size "$PLAIN")" "shorter plain log: read on from its end, not from its beginning"
grep -q 'no longer as the previous reader left them' "$MSG" && pass "message: the file is no longer as the reader left it" || bad "no message about the changed file"
invariant

echo "== 4. an event file shorter than its confirmed position"
cases=$((cases + 1)); reset
E1=$LOGD/eset-20261209-10.json; lines "$E1" 6 a
delivered "$E1 $(upto "$E1" 6) $(ino "$E1")"
truncate -s "$(upto "$E1" 2)" "$E1"
previous "$E1 $(size "$E1") $(sha_bytes "$(size "$E1")" "$E1")"
run; started_ok
expect "$E1" 0 "shorter event file: from its beginning (an event may come twice, none is skipped)"
invariant

echo "== 5. a rotated plain log: another inode is another file"
cases=$((cases + 1)); reset
lines "$PLAIN" 5 old; old_ino=$(ino "$PLAIN"); old_pos=$(upto "$PLAIN" 4)
mv "$PLAIN" "$PLAIN.1"; lines "$PLAIN" 2 new
delivered "$PLAIN $old_pos $old_ino"
previous "$PLAIN $old_pos $(sha_bytes "$old_pos" "$PLAIN.1")"
run; started_ok
expect "$PLAIN" 0 "rotated plain log: the new file from its beginning"
invariant

echo "== 6. nothing confirmed yet: every file from its beginning"
cases=$((cases + 1)); reset
E1=$LOGD/eset-20261209-10.json; lines "$E1" 3 a; lines "$PLAIN" 3 h
previous "$E1 $(size "$E1") $(sha_bytes "$(size "$E1")" "$E1")"
run; started_ok
expect "$E1" 0 "event file: from its beginning"
expect "$PLAIN" 0 "plain log: from its beginning"
grep -q 'nothing is confirmed by the manager yet' "$MSG" && pass "message: nothing confirmed yet" || bad "no message about a first start"
invariant

echo "== 7. the confirmed positions cannot be written: the agent does not start"
cases=$((cases + 1)); reset
E1=$LOGD/eset-20261209-10.json; lines "$E1" 10 a
delivered "$E1 $(upto "$E1" 4) $(ino "$E1")"
previous "$E1 $(upto "$E1" 8) $(sha_bytes "$(upto "$E1" 8)" "$E1")"
cp -p "$FS" /tmp/fs.before
date -u > "$RUND/delivery-uncertain"
date -u > "$RUND/started-on-confirmed"    # a token an earlier start left
mkdir "$FS.new"            # the file the hook writes first cannot be created: a write error, even for root
run
[ "$RC" != 0 ] && pass "the hook fails (exit $RC), so systemd does not start the reader" || bad "the hook exited 0 although it could not write the positions"
[ ! -e "$RUND/started-on-confirmed" ] && pass "no token: neither a new one nor the one an earlier start left" || bad "a token is there although the positions were not set"
[ -e "$RUND/delivery-uncertain" ] && pass "the note of an uncertain delivery stays" || bad "the uncertain-delivery note was removed"
cmp -s "$FS" /tmp/fs.before && pass "the reader's own positions are left as they were (not used: no start)" || bad "the reader's status file was changed"
grep -q 'ERROR: the confirmed read positions could not be written' "$MSG" && pass "message: the error is reported" || bad "no error message"
rmdir "$FS.new"

echo
if [ "$fails" = 0 ]; then echo "agent start: $cases cases, all checks passed"; else echo "agent start: $cases cases, $fails check(s) FAILED"; fi
[ "$fails" = 0 ]
