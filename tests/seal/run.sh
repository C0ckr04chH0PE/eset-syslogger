#!/bin/sh
# tests/seal/run.sh - the hourly seals of the event store (rootfs/usr/local/lib/esetlog/seal.sh): hourly files made up
# in a directory of their own (closed and not closed, packed, empty, one still being written), the seals and their
# chain, what is sent to the receiver (a stand-in records it) and sent again after a refusal, the seals log synced
# after each seal, and what esetlog verify-store finds: files as sealed, a changed file, a broken chain, files the
# retention removed or that went earlier; then seals that could not be made (a file that cannot be read, a seal that
# cannot be written): exit 1, and what was sealed is sent. Needs no root, only what the appliance has (jq, gzip,
# sha256sum, GNU date and stat):   sh tests/seal/run.sh
set -u
SRC="$(cd "$(dirname "$0")/../.." && pwd)"
. "$SRC/rootfs/usr/local/lib/esetlog/seal.sh"
W=$(mktemp -d) || exit 2
# readable for the receiver's account: run as root where the account esetlog exists (as after the tests that
# install the appliance's files), the library reads the store with its rights
chmod 755 "$W"
trap 'rm -rf -- "${W:?}"' EXIT
ESETLOG_SEALS=$W/seals.log; ESETLOG_SEAL_CHAIN=$W/seal-chain; ESETLOG_SEAL_SENT=$W/seal-sent; ESETLOG_SEAL_STORE=$W/eset; ESETLOG_SEAL_LOCK=$W/seal.lock
mkdir -p "$ESETLOG_SEAL_STORE"
SENT=$W/sent.txt; REFUSE=0; JQFAIL=0
_seal_send(){ [ "$REFUSE" = 0 ] || return 1; printf '%s\n' "$1" >> "$SENT"; }   # the receiver, as a stand-in
sync(){ printf '%s\n' "$*" >> "$W/synced"; }                  # what is synced to disk (coreutils sync), noted
# jq, failing as a missing one would where a seal is written (jq -cn) while JQFAIL is 1
jq(){ if [ "$JQFAIL" = 1 ] && [ "${1:-}" = -cn ]; then return 127; fi; command jq "$@"; }
synced(){ if [ -s "$W/synced" ]; then grep -cxF "$ESETLOG_SEALS" "$W/synced"; else echo 0; fi; }   # seals.log synced
cases=0; fails=0
check(){ # check <what> <expected> <got>
  cases=$((cases + 1))
  if [ "$2" = "$3" ]; then echo "  ok   $1: $3"; else echo "  FAIL $1: $3 (expected $2)"; fails=$((fails + 1)); fi
}
name(){ date -u -d "@$1" +eset-%Y%m%d-%H.json; }                                 # name <epoch>: the file of that hour
ev(){ printf '{"event_type":"Threat_Event","n":%s,"collector_id":"%s"}\n' "$1" "$2"; }   # ev <n> <collector_id>
field(){ awk -v f="\"file\":\"$1\"" 'index($0, f)' "$ESETLOG_SEALS" | jq -r ".$2"; }      # field <file> <key>

# the middle of the current hour: a file is closed 5 minutes after its hour ends, so the cases must not depend on
# when in the hour the test runs (the library takes the time from the arguments only)
NOW=$(( $(date +%s) / 3600 * 3600 + 1800 )); H=$(( NOW / 3600 * 3600 ))
F1=$(name $(( H - 5 * 3600 ))); F2=$(name $(( H - 4 * 3600 ))); F3=$(name $(( H - 3 * 3600 )))
F4=$(name $(( H - 2 * 3600 ))); F5=$(name "$H")
# F1: three ESET events with an object of the appliance's own and a heartbeat among them; F2: two events, packed;
# F3: empty; F4: an hour that ended, but written a minute ago; F5: the current hour
{ ev 1 -101; printf '{"collector_event":"task_run","collector_id":"555"}\n'; ev 2 202; printf '{"collector_event":"heartbeat","message":"HEARTBEAT"}\n'; ev 3 303; } > "$ESETLOG_SEAL_STORE/$F1"
{ ev 4 404; ev 5 505; } > "$W/f2"; gzip -c "$W/f2" > "$ESETLOG_SEAL_STORE/$F2.gz"
: > "$ESETLOG_SEAL_STORE/$F3"; ev 6 606 > "$ESETLOG_SEAL_STORE/$F4"; ev 7 707 > "$ESETLOG_SEAL_STORE/$F5"
touch -d "@$(( H - 4 * 3600 + 60 ))" "$ESETLOG_SEAL_STORE/$F1"; touch -d "@$(( H - 3 * 3600 ))" "$ESETLOG_SEAL_STORE/$F2.gz" "$ESETLOG_SEAL_STORE/$F3"
touch -d "@$(( NOW - 60 ))" "$ESETLOG_SEAL_STORE/$F4"

echo "== sealing"
out=$(seal_run "$NOW")
check "the closed files are sealed, oldest first: the packed and the empty one too" "$F1 $F2 $F3" "$(jq -r .file "$ESETLOG_SEALS" | tr '\n' ' ' | sed 's/ $//')"
check "a file written in the last 2 minutes and the current hour are not" "" "$(jq -r .file "$ESETLOG_SEALS" | grep -e "$F4" -e "$F5")"
check "the file's lines and bytes" "5 $(wc -c < "$ESETLOG_SEAL_STORE/$F1" | tr -d ' ')" "$(field "$F1" lines) $(field "$F1" bytes)"
check "the SHA-256 of its content" "$(sha256sum < "$ESETLOG_SEAL_STORE/$F1" | cut -d' ' -f1)" "$(field "$F1" sha256)"
check "samples: the first, the middle and the last collector_id of the ESET events (not of the appliance's objects)" "-101,202,303" "$(field "$F1" samples)"
check "a packed file: the SHA-256 of the content unpacked, two samples" "$(sha256sum < "$W/f2" | cut -d' ' -f1) 404,505" "$(field "$F2" sha256) $(field "$F2" samples)"
check "an empty file: 0 lines, no samples" "0 0 -" "$(field "$F3" lines) $(field "$F3" bytes) $(field "$F3" samples)"
check "the chain: the first seal follows none, each the one before" "none $(field "$F1" seal) $(field "$F2" seal)" "$(field "$F1" prev) $(field "$F2" prev) $(field "$F3" prev)"
c=$(cat "$ESETLOG_SEAL_CHAIN")
check "a seal's hash is the SHA-256 of its fields" "$(printf 'eset-syslogger seal 1|%s|%s|5|%s|%s|-101,202,303|none' "$c" "$F1" "$(field "$F1" bytes)" "$(field "$F1" sha256)" | sha256sum | cut -d' ' -f1)" "$(field "$F1" seal)"
check "the seals are sent to the receiver as they are kept" "$(cat "$ESETLOG_SEALS")" "$(cat "$SENT")"
check "  and what was sent last is noted" "$(field "$F3" seal)" "$(cat "$ESETLOG_SEAL_SENT")"
check "what was printed" "$F1: sealed|$F2: sealed|$F3: sealed|seals sent to the receiver: 3" "$(printf '%s\n' "$out" | sed 's/ (.*//' | tr '\n' '|' | sed 's/|$//')"
check "seals.log is synced to disk after each seal (a power cut leaves no seal without its line)" "3 3" \
  "$(synced) $(grep -c . "$W/synced")"
: > "$SENT"; : > "$W/synced"; seal_run "$NOW" > /dev/null
check "a second run: nothing new, nothing sent again, nothing synced" "3 0 0" \
  "$(grep -c . "$ESETLOG_SEALS") $(grep -c . "$SENT") $(synced)"
touch -d "@$(( NOW - 300 ))" "$ESETLOG_SEAL_STORE/$F4"; REFUSE=1; out=$(seal_run "$NOW"); rc=$?
check "the receiver refuses: the seal is kept, the run stops early with nothing lost (2)" "4 2 0" "$(grep -c . "$ESETLOG_SEALS") $rc $(grep -c . "$SENT")"
REFUSE=0; seal_run "$NOW" > /dev/null
check "  and the next run sends it" "$F4 $(field "$F4" seal)" "$(jq -r .file "$SENT") $(cat "$ESETLOG_SEAL_SENT")"

echo "== esetlog verify-store"
RETENTION_DAYS=7
out=$(seal_verify "$NOW"); rc=$?
check "everything as sealed" "0|4 seals, chain intact: 4 files as sealed, 0 changed, 0 removed by the retention, 0 removed earlier, 0 closed files not sealed yet" "$rc|$out"
ev 8 808 > "$ESETLOG_SEAL_STORE/$(name $(( H - 1 * 3600 )))"; touch -d "@$(( NOW - 600 ))" "$ESETLOG_SEAL_STORE/$(name $(( H - 1 * 3600 )))"
out=$(seal_verify "$NOW")
check "a closed file without a seal is counted" "1 closed files not sealed yet" "$(printf '%s\n' "$out" | tail -n 1 | sed 's/.*, //')"
cp "$ESETLOG_SEAL_STORE/$F1" "$W/f1"; ev 9 909 >> "$ESETLOG_SEAL_STORE/$F1"
out=$(seal_verify "$NOW"); rc=$?
check "a line added to a sealed file: CHANGED, exit 1" "1 CHANGED: $F1 does not match its seal" "$rc $(printf '%s\n' "$out" | grep '^CHANGED' | sed 's/ (.*//')"
cp "$W/f1" "$ESETLOG_SEAL_STORE/$F1"
cp "$ESETLOG_SEALS" "$W/seals"; sed -i "s/\"lines\":2,/\"lines\":3,/" "$ESETLOG_SEALS"
out=$(seal_verify "$NOW"); rc=$?
check "a seal changed in the appliance's copy: the chain breaks there, exit 1" "1 BROKEN: the chain breaks at the seal of $F2" "$rc $(printf '%s\n' "$out" | grep '^BROKEN')"
cp "$W/seals" "$ESETLOG_SEALS"
rm -f "$ESETLOG_SEAL_STORE/$F2.gz"; out=$(seal_verify "$NOW"); rc=$?
check "a file gone well within the retention: said, not an error" "0 removed before the retention would have: $F2 (sealed, the file is gone)" "$rc $(printf '%s\n' "$out" | grep '^removed')"
out=$(RETENTION_DAYS=0; seal_verify "$NOW")
check "the same file past the retention: counted as removed by it" "1 removed by the retention, 0 removed earlier" "$(printf '%s\n' "$out" | tail -n 1 | grep -o '[0-9]* removed by the retention, [0-9]* removed earlier')"

echo "== a seal that could not be made: exit 1 (esetlog-seal fails), the seals that were made are sent all the same"
# a packed file cut short (it cannot be read: gzip's message is left out below) and a file after it; the closed file
# of the hour before is not sealed yet
FA=$(name $(( H - 7 * 3600 ))); FB=$(name $(( H - 6 * 3600 ))); FL=$(name $(( H - 1 * 3600 )))
{ ev 10 1010; ev 11 1111; } > "$W/fa"; gzip -c "$W/fa" | head -c 30 > "$ESETLOG_SEAL_STORE/$FA.gz"
ev 12 1212 > "$ESETLOG_SEAL_STORE/$FB"
touch -d "@$(( H - 5 * 3600 ))" "$ESETLOG_SEAL_STORE/$FA.gz" "$ESETLOG_SEAL_STORE/$FB"
said(){ printf '%s\n' "$out" | grep -v '^the receiver did not' | sed 's/ (.*//' | tr '\n' '|' | sed 's/|$//'; }
n0=$(grep -c . "$ESETLOG_SEALS"); : > "$SENT"; : > "$W/synced"; REFUSE=1; out=$(seal_run "$NOW" 2>/dev/null); rc=$?
check "a file that cannot be read: not sealed, the others are; the receiver refuses them: exit 1 all the same, not 2" \
  "1 $FA: could not be read, not sealed|$FB: sealed|$FL: sealed $((n0 + 2)) 2" \
  "$rc $(said) $(grep -c . "$ESETLOG_SEALS") $(synced)"
REFUSE=0; out=$(seal_run "$NOW" 2>/dev/null); rc=$?
check "  the next run sends them, and fails while that file cannot be read" "1 $FB $FL" \
  "$rc $(jq -r .file "$SENT" | tr '\n' ' ' | sed 's/ $//')"
gzip -c "$W/fa" > "$ESETLOG_SEAL_STORE/$FA.gz"; touch -d "@$(( H - 5 * 3600 ))" "$ESETLOG_SEAL_STORE/$FA.gz"
: > "$SENT"; : > "$W/synced"; JQFAIL=1; out=$(seal_run "$NOW"); rc=$?
check "a seal that cannot be written (jq missing): exit 1, also with nothing left to send" \
  "1 $FA: its seal could not be written to $ESETLOG_SEALS $((n0 + 2)) 0 0" \
  "$rc $(said) $(grep -c . "$ESETLOG_SEALS") $(grep -c . "$SENT") $(synced)"
JQFAIL=0; out=$(seal_run "$NOW"); rc=$?
check "  once it can be written: sealed, synced and sent, exit 0" "0 $FA 1" "$rc $(jq -r .file "$SENT") $(synced)"
out=$(seal_verify "$NOW"); rc=$?
check "  the chain holds every seal" "0 $((n0 + 3)) seals, chain intact" \
  "$rc $(printf '%s\n' "$out" | tail -n 1 | sed 's/: .*//')"

echo
if [ "$fails" = 0 ]; then echo "seal: $cases cases, all passed"; else echo "seal: $cases cases, $fails FAILED"; fi
[ "$fails" = 0 ]
