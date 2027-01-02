#!/usr/bin/env bash
# shellcheck disable=SC2154,SC2034  # the S_, R_, L_, D_, FR_, V_ and FO_ names come from (and go to) delivery.sh and guard.sh
# tests/agent-start/run.sh - the start hook (esetlog-agent-prestart) and the feed of the delivery guard (delivery.sh,
# guard.sh), without a Wazuh agent: what a start gives the agent, how doses are cut from the event files (lines that
# are not JSON objects passed over, a line cut by a writer that stopped ended by esetlog-precreate), what is fed
# again, how a checkpoint is confirmed by either view of the agent, the agent configuration for older versions, that
# nothing the receiver can place in the event store is followed or fed, and single looks of the guard
# (esetlog-watchdog): when one is quiet, and the repair of a running agent that does not open the feed.
# Runs the repository's scripts unchanged against prepared files, in a throwaway container as root (it writes the
# appliance's paths: /var/log/eset, /var/ossec, /var/lib/esetlog, /run/esetlog). GitHub Actions runs it; by hand:
#   docker run --rm -v "$PWD:/src:ro" debian:trixie bash -c \
#     'apt-get update -qq && apt-get install -y -qq jq procps iproute2 perl >/dev/null && bash /src/tests/agent-start/run.sh'
# tests/agent-contract/run.sh runs the same against real agents of every tested version.
set -uo pipefail
SRC="$(cd "$(dirname "$0")/../.." && pwd)"
[ "$(id -u)" = 0 ] || { echo "run as root, in a throwaway container"; exit 2; }
[ -f /.dockerenv ] || [ "${CI:-}" = true ] || { echo "refused: this test writes the appliance's paths; run it in a throwaway container"; exit 2; }
[ ! -e /var/ossec/bin/wazuh-agentd ] || { echo "refused: a Wazuh agent is installed here"; exit 2; }
for c in jq perl sha1sum flock ss; do command -v "$c" >/dev/null || { echo "missing: $c"; exit 2; }; done
LOGD=/var/log/eset; FEED=/var/log/eset/feed; D=/var/lib/esetlog/delivered.json; RUND=/run/esetlog; MSG=/tmp/agent-start.messages
fails=0; cases=0
pass(){ echo "  ok   $*"; }
bad(){ echo "  FAIL $*"; fails=$((fails + 1)); }
check(){ cases=$((cases + 1)); if eval "$2"; then pass "$1"; else bad "$1 ($3)"; fi; }
mkdir -p /tmp/agent-start-bin
cat > /tmp/agent-start-bin/logger <<'EOF'
#!/bin/sh
while [ $# -gt 0 ]; do case "$1" in -t) shift 2 ;; *) break ;; esac; done
printf '%s\n' "$*" >> /tmp/agent-start.messages
EOF
chmod 0755 /tmp/agent-start-bin/logger; export PATH="/tmp/agent-start-bin:$PATH"

reset(){ # a clean appliance without an agent: the hook, its libraries, the configuration
  rm -rf "$LOGD" /var/ossec /var/lib/esetlog "$RUND" /etc/esetlog "$MSG"
  mkdir -p "$LOGD" /var/ossec/etc /var/ossec/logs /var/ossec/var/run /var/lib/esetlog "$RUND" /etc/esetlog /usr/local/lib/esetlog /usr/local/sbin
  install -m 0755 "$SRC/rootfs/usr/local/sbin/esetlog-agent-prestart" /usr/local/sbin/
  for l in nodes.sh outage.sh delivery.sh guard.sh agentconf.sh; do install -m 0644 "$SRC/rootfs/usr/local/lib/esetlog/$l" /usr/local/lib/esetlog/; done
  for d in "$SRC"/rootfs/usr/local/lib/esetlog/*/; do cp -r "$d" /usr/local/lib/esetlog/; done   # delivery/, ...
  echo 'WAZUH_MANAGER=""' > /etc/esetlog/config
  printf '<ossec_config>\n</ossec_config>\n' > /var/ossec/etc/ossec.conf; : > /var/ossec/logs/ossec.log
}
libs(){ . /usr/local/lib/esetlog/outage.sh; . /usr/local/lib/esetlog/delivery.sh; . /usr/local/lib/esetlog/guard.sh; }
lines(){ # lines <file> <from> <to> <tag>: lines of about 100 bytes
  local i; for i in $(seq "$2" "$3"); do printf '{"event_type":"Test","n":%d,"tag":"%s","pad":"%s"}\n' "$i" "$4" "$(printf '%050d' "$i")"; done >> "$1"
}
upto(){ head -n "$2" "$1" | wc -c; }                 # upto <file> <n>: the byte position after line n
ino(){ stat -c %i "$1"; }
delivered(){ # delivered '<path> <offset> <inode>'...: the positions the manager confirmed
  local a; for a in "$@"; do echo "$a"; done | jq -R -n -c '{time: "2026-12-11T00:00:00Z", confirmed: "2026-12-11T00:00:10Z",
    files: [inputs | capture("^(?<path>[^ ]+) (?<offset>[0-9]+) (?<ino>[0-9]+)$") | {path, offset: (.offset | tonumber), ino: (.ino | tonumber)}]}' > "$D"
}
fed_of(){ awk -v p="$1" '$3 == p {print $1}' "$RUND/fed"; }
prestart(){ /usr/local/sbin/esetlog-agent-prestart; }
E1=$LOGD/eset-20990101-00.json; E2=$LOGD/eset-20990101-01.json; E3=$LOGD/eset-20990101-02.json
C=10.0.0.5:40000-10.0.0.9:1514

echo "== 1. a first start: a new empty feed file, every event file fed from its beginning"
reset; lines "$E1" 1 40 a; lines "$E2" 1 10 b
prestart; rc=$?; libs
f1=$(feed_current)
check "the start hook never fails" '[ "$rc" = 0 ]' "exit $rc"
check "a feed file, empty, named eset-<time>-<number>.json" '[ -f "$f1" ] && [ ! -s "$f1" ] && [[ "${f1##*/}" =~ ^eset-[0-9]{8}T[0-9]{6}-[0-9]{6}\.json$ ]]' "$f1"
check "nothing confirmed: both event files from their beginning" '[ "$(fed_of "$E1")" = 0 ] && [ "$(fed_of "$E2")" = 0 ]' "$(cat "$RUND/fed")"
check "said so" 'grep -q "nothing is confirmed by the manager yet" "$MSG"' "$(cat "$MSG")"

echo "== 2. a later start: fed again from the confirmed positions, a feed file of another name"
delivered "$E1 $(upto "$E1" 25) $(ino "$E1")" "$E2 0 $(ino "$E2")"
prestart; libs; f2=$(feed_current)
check "a new feed file, the old one removed" '[ "$f2" != "$f1" ] && [ -f "$f2" ] && [ ! -e "$f1" ] && [ "$(find "$FEED" -type f | wc -l)" = 1 ]' "$f1 then $f2"
check "the first event file from its confirmed position (line 25)" '[ "$(fed_of "$E1")" = "$(upto "$E1" 25)" ]' "$(fed_of "$E1")"
check "said: the unconfirmed events are fed again" 'grep -q "are fed again" "$MSG"' "$(tail -n 2 "$MSG")"

echo "== 3. confirmed positions that no longer fit: another inode, past the end, a file not named"
delivered "$E1 $(upto "$E1" 25) 999999" "$E2 999999 $(ino "$E2")"
lines "$E3" 1 5 c
prestart; libs
check "a file made anew (another inode): from its beginning" '[ "$(fed_of "$E1")" = 0 ]' "$(fed_of "$E1")"
check "a position past the end: the file's end" '[ "$(fed_of "$E2")" = "$(stat -c %s "$E2")" ]' "$(fed_of "$E2")"
check "a file the confirmation does not name: from its beginning" '[ "$(fed_of "$E3")" = 0 ]' "$(fed_of "$E3")"

echo "== 4. a damaged confirmation: the one before stands in"
delivered "$E1 $(upto "$E1" 30) $(ino "$E1")"; cp "$D" "$D.prev"; echo '{"files": [' > "$D"
prestart; libs
check "delivered.json.prev used" '[ "$(fed_of "$E1")" = "$(upto "$E1" 30)" ]' "$(fed_of "$E1")"

echo "== 5. the start hook does not fail when the feed cannot be made, nor when the configuration does not parse"
rm -rf "$LOGD"; : > "$LOGD"; : > "$MSG"
prestart; rc=$?
check "exit 0 and an error said" '[ "$rc" = 0 ] && grep -q "ERROR: no feed file could be made" "$MSG"' "exit $rc: $(cat "$MSG")"
rm -f "$LOGD"
# a quote left open by hand would end the hook's shell, and so the agent's start: the agent starts with the nodes of
# its own configuration, and the feed is made as at any start
reset; lines "$E1" 1 5 p; echo "EVENTS_MAX_MB='8192" >> /etc/esetlog/config
prestart; rc=$?; libs
check "a configuration that does not parse: exit 0, a new feed file, the event file fed from its beginning, said" \
  '[ "$rc" = 0 ] && [ -f "$(feed_current)" ] && [ "$(fed_of "$E1")" = 0 ] &&
   grep -q "^agent start: nothing is confirmed" "$MSG"' "exit $rc: $(cat "$MSG" 2>/dev/null)"

echo "== 6. doses: complete lines, at most 500 (a quarter of a batch of 2000), the oldest event file first"
reset; lines "$E1" 1 2000 d; printf '{"event_type":"Test","n":2001,"tag":"d","partial":"' >> "$E1"; lines "$E2" 1 3 e
prestart; libs; F=$(feed_current)
feed_once; r1=$?; feed_dose
check "the first dose: 500 lines of the oldest file" '[ "$r1" = 0 ] && [ "$D_lines" = 500 ] && [ "$D_bytes" = "$(upto "$E1" 500)" ] && [ "$(stat -c %s "$F")" = "$D_bytes" ]' "rc $r1, $D_lines lines, $D_bytes bytes"
check "the feed is a copy of those lines" 'cmp -s "$F" <(head -n 500 "$E1")' "differs"
check "the dose is noted in the journal" '[ "$(cat "$RUND/feed-journal")" = "$D_bytes 500 $(upto "$E1" 500) $(ino "$E1") $E1" ]' "$(cat "$RUND/feed-journal")"
check "500 lines read through: the bytes of the first dose" '[ "$(through_bytes 510)" = "$D_bytes" ] && [ "$(through_bytes 499)" = 0 ]' "$(through_bytes 510) $(through_bytes 499)"
feed_once; feed_once; feed_once; feed_dose
check "three more: the line still being written is left" '[ "$D_lines" = 2000 ] && [ "$(fed_of "$E1")" = "$(upto "$E1" 2000)" ]' "$D_lines lines, fed $(fed_of "$E1")"
check "what was fed up to the second dose" '[ "$(fed_at "$(upto "$E1" 1000)" | awk -v p="$E1" "\$3 == p {print \$1}")" = "$(upto "$E1" 1000)" ] && [ "$(fed_at "$(upto "$E1" 1000)" | awk -v p="$E2" "\$3 == p {print \$1}")" = 0 ]' "$(fed_at "$(upto "$E1" 1000)")"
feed_once; feed_dose
check "then the next file" '[ "$D_lines" = 2003 ] && [ "$(fed_of "$E2")" = "$(stat -c %s "$E2")" ]' "$D_lines lines"
feed_once; r2=$?
check "nothing more to feed" '[ "$r2" = 1 ]' "rc $r2"
printf '"}\n' >> "$E1"; feed_once; feed_dose
check "the line, once complete, follows" '[ "$D_lines" = 2004 ] && [ "$(fed_of "$E1")" = "$(stat -c %s "$E1")" ] && tail -n 1 "$F" | jq -e ".n == 2001" >/dev/null' "$D_lines lines"
check "the feed holds every line once" '[ "$(wc -l < "$F")" = 2004 ] && [ "$(sort "$F" | uniq -d | wc -l)" = 0 ]' "$(wc -l < "$F") lines"
printf 'x' >> "$F"; feed_once; r3=$?
check "a feed file not as the guard left it: no dose, a rewind is due" '[ "$r3" = 2 ] && [ -n "$FO_WHY" ]' "rc $r3"
# lines that are not JSON objects (the receiver writes nothing else): the agent would neither forward nor count them,
# and the guard would take that for lines its reader passed over (a rewind, again and again); they are passed over
whole(){ [ "$(fed_of "$1")" = "$(stat -c %s "$1")" ]; }     # whole <event file>: fed to its end
reset; lines "$E1" 1 3 x; printf '{"event_type":"Test","n":4,"tag":"x","detail":"cut by a po' >> "$E1"
lines "$E2" 1 2 y; touch -d '-3 minutes' "$E1"       # its writer stopped there: not the newest file, idle for 2 minutes
prestart; libs; F=$(feed_current)
for _ in 1 2 3 4; do feed_once; done; feed_dose
check "a file whose writer stopped in the middle of a line: its lines fed, the cut rest passed over, then the next" \
  '[ "$D_lines" = 5 ] && whole "$E1" && whole "$E2"' "$D_lines lines, fed: $(cat "$RUND/fed")"
check "  the feed holds only JSON objects, the lines counted as fed" \
  '[ "$(wc -l < "$F")" = 5 ] && [ "$(jq -c . "$F" | wc -l)" = 5 ] && [ "$(stat -c %s "$F")" = "$D_bytes" ]' \
  "$(cat "$F")"
check "  said once" \
  '[ "$(grep -c "$E1 ends in a line without its end (its writer stopped there): passed over" "$MSG")" = 1 ]' \
  "$(cat "$MSG")"
reset; lines "$E1" 1 2 z; printf '\0\0\0\0' >> "$E1"; lines "$E1" 3 4 z  # a power cut left zero bytes, a line follows
prestart; libs; F=$(feed_current); feed_once; feed_dose
check "a line that follows zero bytes is passed over, the lines around it are fed" \
  '[ "$D_lines" = 3 ] && whole "$E1" && [ "$(jq -r .n "$F" | tr "\n" " ")" = "1 2 4 " ]' \
  "$D_lines lines: $(jq -r .n "$F" | tr '\n' ' ')"
check "  said" 'grep -q "1 line(s) of $E1 are not JSON objects" "$MSG"' "$(tail -n 2 "$MSG")"
# esetlog-precreate, which runs before the receiver starts (its ExecStartPre=+, and at boot): the current hour's file
# that ends in the middle of a line is ended, so that the receiver's next event starts a line of its own; not while a
# receiver runs (the hourly run at :45). With the receiver's account, whose rights it writes with
getent group esetlog >/dev/null || groupadd -r esetlog
getent passwd esetlog >/dev/null || useradd -r -g esetlog -M -d /nonexistent -s /usr/sbin/nologin esetlog
install -m 0755 "$SRC/rootfs/usr/local/sbin/esetlog-precreate" /usr/local/sbin/
reset; while [ "$(date -u +%M%S)" -ge 5955 ]; do sleep 1; done     # the cases below within one hour
CUR=$LOGD/eset-$(date -u +%Y%m%d-%H).json
# written as the receiver writes, with its rights (fs.protected_regular: root may not open its files in the store)
rcv(){ setpriv --reuid=esetlog --regid=esetlog --clear-groups tee -a "$CUR" > /dev/null; }
printf '{"event_type":"Test","n":1}\n{"event_type":"Test","n":2,"detail":"cut by a po' > "$CUR"
chown esetlog:esetlog "$CUR"; chmod 0640 "$CUR"
/usr/local/sbin/esetlog-precreate
check "esetlog-precreate without a receiver: the current hour's file that ends in the middle of a line is ended" \
  '[ "$(tail -c 1 "$CUR" | od -An -tx1 | tr -d " ")" = 0a ] && [ "$(wc -l < "$CUR")" = 2 ] &&
   grep -q "$CUR ended in the middle of a line" "$MSG"' "$(tail -c 16 "$CUR" | od -c | head -n 2 | tr '\n' ' ')"
printf '{"event_type":"Test","n":3}\n' | rcv
prestart; libs; F=$(feed_current); feed_once; feed_dose
check "  the next event is a line of its own: fed, the ended line passed over" \
  '[ "$D_lines" = 2 ] && [ "$(jq -r .n "$F" | tr "\n" " ")" = "1 3 " ]' "$(cat "$F")"
cp /bin/sleep /tmp/agent-start-bin/rsyslogd; /tmp/agent-start-bin/rsyslogd 30 & RSD=$!
printf '{"event_type":"Test","n":4,"detail":"being writ' | rcv; : > "$MSG"
/usr/local/sbin/esetlog-precreate
check "  while a receiver runs: the file is left as it is" \
  '[ "$(tail -c 1 "$CUR")" = t ] && ! grep -q "middle of a line" "$MSG"' "$(tail -c 16 "$CUR"; cat "$MSG")"
kill "$RSD" 2>/dev/null; wait "$RSD" 2>/dev/null; rm -f /tmp/agent-start-bin/rsyslogd

echo "== 7. a line longer than a dose is fed whole"
reset; perl -e 'print "{\"long\":\"" . ("x" x 2000000) . "\"}\n"' > "$E1"; lines "$E1" 2 3 f
prestart; libs; feed_once; feed_dose
check "one dose of one line of 2 MB" '[ "$D_lines" = 1 ] && [ "$D_bytes" = "$(upto "$E1" 1)" ]' "$D_lines lines, $D_bytes bytes"

echo "== 8. the checkpoint, with the agent's state file"
reset; lines "$E1" 1 20 g; prestart; libs; feed_once; feed_dose
now=$(date +%s); echo $((now - 10)) > "$ESETLOG_FLOW"
V_state=1; S_status=connected; S_sent=100; S_buffer=0; S_mtime=$now; S_ka=$now; S_ack=$now; L_rcv=500
checkpoint_step "$C" "$D_bytes"; r=$?
check "a candidate: what was fed" '[ "$r" = 1 ] && [ -s "$ESETLOG_CAND" ] && cmp -s "$ESETLOG_CAND" "$RUND/fed"' "rc $r"
echo $((now - 40)) > "$ESETLOG_FLOW"      # the way open since before the candidate, which is put 20 s back
read -r c _ ts s0 b0 rd k1 how < "$ESETLOG_CAND_ST"; echo "$c $((now - 20)) $ts $s0 $b0 $rd $k1 $how" > "$ESETLOG_CAND_ST"
checkpoint_step "$C" "$D_bytes"
read -r _ _ ts _ _ ready _ how < "$ESETLOG_CAND_ST"
check "settled and ready (the buffer is empty)" '[ "$ts" = "$now" ] && [ "$ready" -ge "$now" ] && [ "$how" = doc ]' "$(cat "$ESETLOG_CAND_ST")"
read -r c tp ts s0 b0 _ _ how < "$ESETLOG_CAND_ST"; echo "$c $tp $ts $s0 $b0 $((now - 30)) 0 $how" > "$ESETLOG_CAND_ST"
S_ka=$((now - 20)); checkpoint_step "$C" "$D_bytes"
check "the first keepalive after ready is noted" '[ "$(cut -d" " -f7 "$ESETLOG_CAND_ST")" = "$((now - 20))" ]' "$(cat "$ESETLOG_CAND_ST")"
cp "$ESETLOG_CAND_ST" /tmp/cand.st; cp "$ESETLOG_CAND" /tmp/cand
checkpoint_step "10.0.0.6:40000-10.0.0.9:1514" "$D_bytes"; r=$?
check "another connection drops the candidate" '[ "$r" = 1 ] && [ ! -s "$ESETLOG_CAND" ]' "rc $r"
cp /tmp/cand.st "$ESETLOG_CAND_ST"; cp /tmp/cand "$ESETLOG_CAND"
S_ka=$((now - 2)); S_ack=$((now - 1)); checkpoint_step "$C" "$D_bytes"; r=$?
check "a later keepalive answered: confirmed, the positions fed" '[ "$r" = 0 ] && [ "$(delivered_offset "$E1")" = "$(stat -c %s "$E1")" ] && all_confirmed' "rc $r, $(cat "$D" 2>/dev/null)"
lines "$E1" 21 800 h; feed_once; feed_dose; d1=$D_bytes; feed_once; feed_dose; now=$(date +%s); echo $((now - 10)) > "$ESETLOG_FLOW"
checkpoint_step "$C" "$d1"
check "a candidate of what the reader has read through: the first of two doses" '[ "$(awk -v p="$E1" "\$3 == p {print \$1}" "$ESETLOG_CAND")" = "$(upto "$E1" 520)" ]' "$(cat "$ESETLOG_CAND")"
checkpoint_drop

echo "== 9. the checkpoint by the system's view alone (the agent's state file left aside)"
lines "$E1" 801 810 g; feed_once; feed_dose; now=$(date +%s); echo $((now - 10)) > "$ESETLOG_FLOW"
V_state=0; L_sendq=0; L_rcv=400
checkpoint_step "$C" "$D_bytes"
read -r c tp ts s0 b0 ready ka1 how < "$ESETLOG_CAND_ST"
check "a candidate taken by the system's view" '[ "$how" = sys ]' "$how"
echo $((now - 40)) > "$ESETLOG_FLOW"; echo "$c $((now - 10)) 0 0 0 0 0 $how" > "$ESETLOG_CAND_ST"
checkpoint_step "$C" "$D_bytes"; read -r c tp ts _ _ ready _ how < "$ESETLOG_CAND_ST"
check "settled, not ready before a full buffer could have left" '[ "$ts" -ge "$now" ] && [ "$ready" = 0 ]' "$(cat "$ESETLOG_CAND_ST")"
echo "$c $tp $((now - 30)) 0 0 0 0 sys" > "$ESETLOG_CAND_ST"; checkpoint_step "$C" "$D_bytes"
read -r c tp ts _ _ ready _ how < "$ESETLOG_CAND_ST"
check "ready once nothing waits in the connection" '[ "$ready" -ge "$now" ]' "$(cat "$ESETLOG_CAND_ST")"
echo "$c $tp $ts 0 0 $((now - 20)) 0 sys" > "$ESETLOG_CAND_ST"; checkpoint_step "$C" "$D_bytes"; r1=$?
echo "$c $tp $ts 0 0 $((now - 20)) $((now - 10)) sys" > "$ESETLOG_CAND_ST"; checkpoint_step "$C" "$D_bytes"; r2=$?
check "two answers in a row after ready: confirmed" '[ "$r1" = 1 ] && [ "$r2" = 0 ] && all_confirmed' "rc $r1 $r2"

echo "== 10. the agent's state file: local times, another form, and either view"
reset; libs; now=$(date +%s); L_pid=4242
printf "status='connected'\nlast_keepalive='%s'\nlast_ack='%s'\nmsg_count='5'\nmsg_sent='5'\nmsg_buffer='0'\n" \
  "$(date -u -d "@$((now + 3600 - 1))" '+%F %T')" "$(date -u -d "@$((now + 3600 - 1))" '+%F %T')" > /var/ossec/var/run/wazuh-agentd.state
agent_state_read
check "times written in a zone an hour east of UTC are read on the guard's clock" '[ "$S_form" = 1 ] && [ $((S_ka - now)) -ge -3 ] && [ $((S_ka - now)) -le 1 ]' "S_ka $S_ka, now $now, form $S_form"
sed -i '/^msg_buffer=/d' /var/ossec/var/run/wazuh-agentd.state; agent_state_read
check "without msg_buffer the file is not in the documented form" '[ "$S_form" = 0 ]' "form $S_form"
L_conn=$C; L_rcv=1500; FR_pid=""; R_form=0
for _ in $(seq 1 "$ESETLOG_VIEW_BAD"); do agent_state_read; guard_views; done
check "left aside after half a minute of looks, and said" '[ "$V_state" = 0 ] && [ -n "$VIEW_LEFT" ]' "V_state $V_state"
agent_state_read; guard_views; check "said only once" '[ -z "$VIEW_LEFT" ] && [ "$V_state" = 0 ]' "$VIEW_LEFT"
L_pid=4343; agent_state_read; guard_views
check "a new process of the agent is checked anew" '[ "$(cut -d" " -f1-3 "$ESETLOG_VIEWS")" = "4343 1 0" ]' "$(cat "$ESETLOG_VIEWS")"
S_status=disconnected; S_ka=$((now - 60)); S_ack=$((now - 60)); V_state=1; L_conn=$C; L_rcv=1500
check "the state file says disconnected, the system sees answers: answering (no view holds the events back alone)" 'answering' "not answering"
L_rcv=40000; check "neither view sees answers: not answering" '! answering' "answering"

echo "== 11. the agent's configuration for older versions"
reset; libs; . /usr/local/lib/esetlog/agentconf.sh
printf '<ossec_config>\n  <client>\n    <enrollment>\n      <enabled>yes</enabled>\n    </enrollment>\n  </client>\n  <agent-upgrade><enabled>no</enabled></agent-upgrade>\n</ossec_config>\n' > /tmp/c.xml
cp /tmp/c.xml /tmp/c41.xml; agent_conf_fit 4.1.5 /tmp/c41.xml
check "4.1 knows the enrollment block and the agent-upgrade module" 'cmp -s /tmp/c.xml /tmp/c41.xml' "changed"
cp /tmp/c.xml /tmp/c40.xml; agent_conf_fit 4.0.4 /tmp/c40.xml
check "4.0 gets neither" '! grep -q "enrollment\|agent-upgrade" /tmp/c40.xml && grep -q "<client>" /tmp/c40.xml' "$(cat /tmp/c40.xml)"

echo "== 12. what the receiver can place in the event store is neither followed nor taken for an event file"
# the receiver may create entries in the event store (root's, with its group and the sticky bit): links, directories
# and files of any name
NL=$'\n'; J1="$LOGD/eset-20990101-06.json${NL}x"; J2="$LOGD/eset-1 2-3.json"; J3="$LOGD/eset-1${NL}x-victim${NL}.json"
reset; lines "$E1" 1 5 g
mkdir -p /tmp/elsewhere; ln -s /tmp/elsewhere "$FEED"
prestart; libs; F=$(feed_current)
check "a link in place of the feed directory: removed, not followed, root's own directory made" \
  '[ -d "$FEED" ] && [ ! -L "$FEED" ] && [ "$(stat -c "%u %a" "$FEED")" = "0 750" ] && [ -z "$(ls -A /tmp/elsewhere)" ] && [ "${F%/*}" = "$FEED" ]' \
  "$(ls -ld "$FEED"; ls -A /tmp/elsewhere)"
rm -rf "$FEED"; mkdir -m 0777 "$FEED"; chown 65534:65534 "$FEED"
prestart; libs; F=$(feed_current)
check "a directory of another owner in its place: made anew as root's" '[ "$(stat -c "%u %a" "$FEED")" = "0 750" ] && [ -f "$F" ]' "$(ls -ld "$FEED")"
printf 'not an event\n' > /tmp/secret; ln -s /tmp/secret "$LOGD/eset-20990101-05.json"
printf 'junk-newline\n' > "$J1"; printf 'junk-space\n' > "$J2"
check "event files: only regular files named eset-YYYYMMDD-HH.json" '[ "$(event_files | wc -l)" = 1 ] && [ "$(event_files | cut -d" " -f3)" = "$E1" ]' "$(event_files)"
for _ in 1 2 3; do feed_once; done; feed_dose
check "only their lines are fed" '[ "$D_lines" = 5 ] && ! grep -q "not an event\|junk" "$F"' "$D_lines lines"
dose_append "$E1" 0 999999 "$F" >/dev/null; rc=$?
check "an event file is not read when it is not the file of the inode listed" '[ "$rc" = 2 ]' "exit $rc"
: > /tmp/target; mv "$F" "$F.kept"; ln -s /tmp/target "$F"
dose_append "$E1" 0 "$(ino "$E1")" "$F" >/dev/null; rc=$?
check "a feed file that is a link is not written" '[ "$rc" = 4 ] && [ ! -s /tmp/target ]' "exit $rc"
rm -f "$F"; mv "$F.kept" "$F"
install -m 0755 "$SRC/rootfs/usr/local/sbin/esetlog-cleanup" /usr/local/sbin/
E0=$LOGD/eset-20000101-00.json; head -c 2200000 /dev/zero | tr '\0' x > "$E0"; echo >> "$E0"
: > /x-victim; printf 'junk\n' > "$J3"
( cd / && EVENTS_MAX_MB=1 DISK_HIGHWATER=100 /usr/local/sbin/esetlog-cleanup )
check "the retention deletes the oldest event file above the cap and nothing else" \
  '[ ! -e "$E0" ] && [ -e "$E1" ] && [ -e /x-victim ] && [ -e "$J1" ] && [ -e "$J2" ] && [ -e "$J3" ] && [ -L "$LOGD/eset-20990101-05.json" ] && [ -s /tmp/secret ]' \
  "$(ls -la "$LOGD" /x-victim 2>&1)"
rm -f /x-victim

echo "== 13. a look of the guard is quiet (the next comes later) only once everything fed is read and confirmed"
# stand-ins for the agent: a node on 127.0.0.1:1514 that sends a byte every second, a process connected to it, and a
# reader that keeps to the end of the feed file; the agent's state file as the agent writes it
reset; lines "$E1" 1 30 q
install -m 0755 "$SRC/rootfs/usr/local/sbin/esetlog-watchdog" /usr/local/sbin/
prestart; libs
/usr/local/sbin/esetlog-watchdog; r=$?
check "without an agent: not quiet" '[ "$r" = 0 ]' "exit $r"
perl -MIO::Socket::INET -e '$s = IO::Socket::INET->new(LocalAddr => "127.0.0.1", LocalPort => 1514, Listen => 1, ReuseAddr => 1) or exit 1;
  $c = $s->accept; $c->autoflush(1); while (print $c "x") { sleep 1 }' & SRV=$!
sleep 1
perl -MIO::Socket::INET -e '$c = IO::Socket::INET->new(PeerAddr => "127.0.0.1", PeerPort => 1514) or exit 1; while (sysread($c, $b, 1)) {}' & CLI=$!
perl -e 'open(F, "<", $ARGV[0]) or exit 1; while (1) { seek(F, 0, 2); sleep 1 }' "$(feed_current)" & RDR=$!
state(){ now=$(date +%s); printf "status='connected'\nlast_keepalive='%s'\nlast_ack='%s'\nmsg_count='5'\nmsg_sent='5'\nmsg_buffer='0'\n" \
  "$(date -u -d "@$now" '+%F %T')" "$(date -u -d "@$now" '+%F %T')" > /var/ossec/var/run/wazuh-agentd.state; }
look(){ state; sleep 2; /usr/local/sbin/esetlog-watchdog; r=$?; libs; feed_dose; }
look
check "the agent connected and reading: the first look feeds the events, not quiet" '[ "$r" = 0 ] && [ "$D_lines" = 30 ]' "exit $r, $D_lines lines"
look
check "read but not confirmed yet: not quiet" '[ "$r" = 0 ]' "exit $r"
delivered "$E1 $(fed_of "$E1") $(ino "$E1")"; look
check "read and confirmed, the manager answering, nothing more to feed: quiet" '[ "$r" = 3 ]' "exit $r"
lines "$E1" 31 40 q; look
check "new events: fed at the next look, which is not quiet" '[ "$r" = 0 ] && [ "$D_lines" = 40 ]' "exit $r, $D_lines lines"
delivered "$E1 $(fed_of "$E1") $(ino "$E1")"; look
check "confirmed again: quiet" '[ "$r" = 3 ]' "exit $r"
kill "$SRV" "$CLI" 2>/dev/null; sleep 1; look
check "the manager does not answer: not quiet" '[ "$r" = 0 ]' "exit $r"
kill "$RDR" 2>/dev/null

echo "== 14. a running agent that has not opened the feed file for a minute is repaired, in any local time zone"
# systemctl, a stand-in: the agent's service active for five minutes, the time written as systemd writes it, in the
# time zone of its own environment with the zone's abbreviation, which date does not read back in Guam's (ChST); the
# guard asks for it in UTC. The feed file was made two minutes ago, and no reader holds it
reset; lines "$E1" 1 5 r
install -m 0755 "$SRC/rootfs/usr/local/sbin/esetlog-watchdog" /usr/local/sbin/
prestart; libs
read -r f1 _ < "$ESETLOG_FEED_CUR"; echo "$f1 $(( $(date +%s) - 120 ))" > "$ESETLOG_FEED_CUR"
cat > /tmp/agent-start-bin/systemctl <<EOF
#!/bin/sh
case "\$*" in *ActiveEnterTimestamp*) date -d "@$(( $(date +%s) - 300 ))" '+%a %F %T %Z' ;; esac
exit 0
EOF
chmod 0755 /tmp/agent-start-bin/systemctl; : > "$MSG"
TZ=ChST-10 /usr/local/sbin/esetlog-watchdog > /dev/null 2>&1
check "the agent active for five minutes (TZ=ChST-10), its feed file unopened for two: repaired, said" \
  'grep -q "ERROR: the feed file $f1 has not been opened by the agent.s reader in" "$MSG"' "$(cat "$MSG")"
rm -f /tmp/agent-start-bin/systemctl

echo
if [ "$fails" = 0 ]; then echo "agent-start: $cases cases, all passed"; else echo "agent-start: $cases cases, $fails FAILED"; fi
[ "$fails" = 0 ]
