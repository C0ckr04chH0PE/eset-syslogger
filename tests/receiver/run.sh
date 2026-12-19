#!/usr/bin/env bash
# tests/receiver/run.sh - the receiver (rootfs/etc/rsyslog.conf) with real rsyslogd: what ESET sends over TLS and
# what lands in the event files
# Runs rsyslogd of Debian 13 with the appliance's configuration, its paths moved to a temporary directory, sends
# messages as ESET PROTECT and ESET Cloud Office Security send them and checks every line written: one JSON object
# per line, events as received without their BOM and with collector_id, an event ESET cut at 8000 characters with
# its complete members, heartbeats, CEF and LEEF wrapped with what their headers say, the tenant filter. Needs
# rsyslog, rsyslog-openssl, openssl and jq; GitHub Actions runs it, by hand:
#   docker run --rm -v "$PWD:/src:ro" debian:trixie bash -c 'apt-get update -qq && apt-get install -y -qq \
#     rsyslog rsyslog-openssl openssl jq >/dev/null && bash /src/tests/receiver/run.sh'
set -uo pipefail
export LC_ALL=C                                  # byte lengths for the octet-counted frames
SRC="$(cd "$(dirname "$0")/../.." && pwd)"
for c in rsyslogd openssl jq; do command -v "$c" >/dev/null || { echo "missing: $c"; exit 2; }; done
T=$(mktemp -d); PORT=16514; S=$SRC/tests/samples
trap 'kill "$(cat "$T/rsyslogd.pid" 2>/dev/null)" 2>/dev/null; rm -rf "$T"' EXIT
fails=0; cases=0
pass(){ echo "  ok   $*"; }
bad(){ echo "  FAIL $*"; fails=$((fails + 1)); }
BOM=$'\xEF\xBB\xBF'
TEN=00000000-0000-4000-8000-000000000005           # the tenant of the samples

mkdir -p "$T/tls" "$T/spool" "$T/eset" "$T/esetlog"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$T/tls/server.key" -out "$T/tls/server.crt" -subj "/CN=receiver-test" -days 1 >/dev/null 2>&1
cp "$T/tls/server.crt" "$T/tls/ca.pem"
# the appliance's configuration with its paths in $T: root writes the files, the system's log socket off and the
# appliance's own socket (esetlog-tasks, esetlog replay) in $T, the helper of the client tasks replaced by tee (its
# input is kept), another port
sed -e "s|/etc/esetlog/tls/|$T/tls/|g" -e "s|/var/log/eset/|$T/eset/|g" -e "s|/var/log/esetlog/|$T/esetlog/|g" -e "s|/var/spool/rsyslog|$T/spool|" \
    -e 's|fileGroup="esetlog"|fileGroup="root"|g; s|dirGroup="esetlog"|dirGroup="root"|g; s|fileOwner="esetlog"|fileOwner="root"|g; s|dirOwner="esetlog"|dirOwner="root"|g' \
    -e "s|/etc/esetlog/rsyslog-tenant.conf|$T/tenant.conf|" -e '/imklog/d' \
    -e 's|module(load="imuxsock")|module(load="imuxsock" SysSock.Use="off")|' -e "s|/run/esetlog-inject/inject.sock|$T/inject.sock|" \
    -e "s|binary=\"/usr/local/sbin/esetlog-tasks\"|binary=\"/usr/bin/tee -a $T/tasks-in.txt\"|" -e "s|port=\"6514\"|port=\"$PORT\"|" \
    "$SRC/rootfs/etc/rsyslog.conf" > "$T/rsyslog.conf"
grep -q "tee -a" "$T/rsyslog.conf" && grep -q "port=\"$PORT\"" "$T/rsyslog.conf" && grep -q "$T/inject.sock" "$T/rsyslog.conf" ||
  { echo "the configuration could not be prepared"; exit 2; }

start(){ # start the receiver; true once it listens
  rsyslogd -f "$T/rsyslog.conf" -i "$T/rsyslogd.pid" > "$T/rsyslogd.out" 2>&1 || { cat "$T/rsyslogd.out"; return 1; }
  for _ in $(seq 1 50); do openssl s_client -connect "127.0.0.1:$PORT" -CAfile "$T/tls/ca.pem" </dev/null >/dev/null 2>&1 && return 0; sleep 0.2; done
  cat "$T/rsyslogd.out"; return 1
}
stop(){ kill "$(cat "$T/rsyslogd.pid" 2>/dev/null)" 2>/dev/null; for _ in $(seq 1 50); do [ -e "$T/rsyslogd.pid" ] || break; sleep 0.1; done; rm -f "$T/rsyslogd.pid"; }
frame(){ printf '%d %s' "${#1}" "$1"; }          # an octet-counted frame (RFC 5425), as ESET sends them
send(){ # send <frames>: one TLS session, the chain verified
  printf '%s' "$1" | openssl s_client -connect "127.0.0.1:$PORT" -CAfile "$T/tls/ca.pem" -verify_return_error -quiet -no_ign_eof >/dev/null 2>&1
}
events(){ cat "$T"/eset/eset-*.json 2>/dev/null; }
settle(){ # settle <lines>: wait until the event files hold that many lines
  for _ in $(seq 1 100); do [ "$(events | wc -l)" -ge "$1" ] && return 0; sleep 0.1; done; return 1
}
line(){ events | sed -n "${1}p"; }               # line <n> of the event files
audit_lines(){ if [ -f "$T/esetlog/eset-audit.log" ]; then wc -l < "$T/esetlog/eset-audit.log"; else echo 0; fi; }   # lines of the audit log
settle_audit(){ # settle_audit <lines>: wait until the audit log holds that many lines (the receiver writes it after
  # the event files, so a check of the audit log right after settle can come too early)
  for _ in $(seq 1 100); do [ "$(audit_lines)" -ge "$1" ] && return 0; sleep 0.1; done; return 1
}
val(){ printf '%s\n' "$1" | jq -r "$2" 2>/dev/null; }
check(){ # check <what> <line> <jq condition>
  cases=$((cases + 1))
  if printf '%s\n' "$2" | jq -e "$3" >/dev/null 2>&1; then pass "$1"; else bad "$1: $(printf '%s' "$2" | cut -c1-200)"; fi
}

TS=$(date -u +%Y-%m-%dT%H:%M:%S.000Z)
H5="<15>1 $TS $TEN ERAServer 74 - - "             # the RFC 5424 envelope of ESET PROTECT
test_json=$(tr -d '\r\n' < "$S/test.json"); threat=$(tr -d '\r\n' < "$S/threat.json")
# an event longer than ESET's 8000 characters, cut there as ESET cuts it
long=$(printf '%s' "$threat" | sed 's/}$//')",\"x_padding\":\"$(head -c 9000 /dev/zero | tr '\0' 'x')\"}"; cut8=${long:0:8000}
# Windows paths: backslashes escaped in the JSON text
win='{"event_type":"FirewallAggregated_Event","hostname":"PC-WIN","tenant_uuid":"'$TEN'","occured":"01-Jan-2026 12:00:00","severity":"Warning","process_name":"C:\\Windows\\System32\\svchost.exe","action":"Blocked"}'
bsd="<14>Jan  1 12:00:00 eset-host ERAServer[74]: $test_json"
bad_utf8='{"event_type":"Audit_Event","hostname":"PC-UTF","tenant_uuid":"'$TEN'","occured":"01-Jan-2026 12:00:00","severity":"Information","detail":"caf'$'\xe9'' ok","user":"u","result":"Success"}'

echo "== ESET PROTECT: JSON events, heartbeats, CEF and LEEF"
start || { echo "the receiver did not start"; exit 1; }
send "$(frame "$H5$BOM$test_json")$(frame "$H5$BOM$test_json")$(frame "<190>1 $TS - ERAServer 74 - - ${BOM}HEARTBEAT")$(frame "$H5$threat")$(frame "$H5$BOM$cut8")$(frame "$H5$win")$(frame "<14>1 $TS $TEN ERAServer 74 - - $(tr -d '\r\n' < "$S/threat.cef")")$(frame "<14>1 $TS $TEN ERAServer 74 - - $(tr -d '\r\n' < "$S/threat.leef")")$(frame "$bsd")$(frame "${H5}prefix $test_json")$(frame "$H5$test_json$test_json")$(frame "$H5$bad_utf8")$(frame "$H5$(tr -d '\r\n' < "$S/task-create.json")")$(frame "$H5$(tr -d '\r\n' < "$S/task-assign.json")")"
settle 14 || bad "the event files hold $(events | wc -l) lines, expected 14"
cases=$((cases + 1)); n=$(events | wc -l); ok=$(events | jq -c . 2>/dev/null | wc -l)
[ "$n" = "$ok" ] && pass "every line of the event files is one JSON object ($n lines)" || bad "$((n - ok)) of $n lines are not JSON"
# a heartbeat, CEF and LEEF keep the message as received (BOM included) inside their "message" member
cases=$((cases + 1)); events | grep -v '"collector_event":' | grep -q "$BOM" && bad "a BOM is left before an event" || pass "the events are written without their BOM"
l1=$(line 1); l2=$(line 2)
check "an event as received, with collector_id" "$l1" '.event_type == "Test" and .x_request_id == "00000000-0000-4000-8000-000000000009" and (.collector_id | test("^-?[0-9]+$"))'
cases=$((cases + 1)); [ "$(val "$l1" .collector_id)" = "$(val "$l2" .collector_id)" ] && pass "a copy gets the same collector_id" || bad "a copy got another collector_id"
check "heartbeat: wrapped as received" "$(line 3)" '.collector_event == "heartbeat" and (.message | test("HEARTBEAT"))'
check "an event without a BOM" "$(line 4)" '.event_type == "Threat_Event" and .threat_name == "Eicar" and (.collector_id | length) > 0'
cases=$((cases + 1)); [ "$(val "$(line 4)" .collector_id)" != "$(val "$l1" .collector_id)" ] && pass "another event, another collector_id" || bad "two events with one collector_id"
check "an event ESET cut at 8000 characters: its complete members, collector_truncated, the rest" "$(line 5)" '.event_type == "Threat_Event" and .threat_name == "Eicar" and .collector_truncated == "yes" and (.collector_rest | length) > 0 and (.collector_id | length) > 0'
check "Windows paths keep their backslashes" "$(line 6)" '.process_name == "C:\\Windows\\System32\\svchost.exe"'
check "CEF: wrapped, with class, name, severity and category from its header" "$(line 7)" '.collector_event == "unparsed" and .format == "cef" and .class_id == "147" and .name == "File scanner cleaned a test file" and .severity_number == "5" and .category == "ESET Threat Event" and .tenant == "'$TEN'"'
check "LEEF: wrapped, with name and category" "$(line 8)" '.collector_event == "unparsed" and .format == "leef" and .name == "Threat Event" and .category == "ESET Threat Event"'
check "a BSD envelope (RFC 3164) with an event" "$(line 9)" '.event_type == "Test" and (.collector_id | length) > 0'
check "text before the object: sent on as received" "$(line 10)" '.collector_event == "unparsed" and (.message | test("prefix"))'
check "two objects in one message: sent on as received" "$(line 11)" '.collector_event == "unparsed"'
check "bytes that are not UTF-8 become ?" "$(line 12)" '.detail == "caf? ok"'
check "a client task created" "$(line 13)" '.event_type == "Audit_Event" and .domain == "Client task"'
cases=$((cases + 1)); sleep 1
grep -q '^create"' "$T/tasks-in.txt" 2>/dev/null && grep -q '^assign"' "$T/tasks-in.txt" 2>/dev/null && pass "client tasks: the creation and the run go to the task helper" || bad "the task helper got: $(cut -c1-120 "$T/tasks-in.txt" 2>/dev/null)"
cases=$((cases + 1)); [ "$(wc -l < "$T/esetlog/heartbeat.log" 2>/dev/null)" = 1 ] && pass "heartbeat.log: one line" || bad "heartbeat.log: $(wc -l < "$T/esetlog/heartbeat.log" 2>/dev/null) lines"
settle_audit 13
cases=$((cases + 1)); st=$(grep -o 'status=[a-z]*' "$T/esetlog/eset-audit.log" | sort | uniq -c | tr -s ' ' | tr '\n' ',')
case "$st" in *"8 status=ok,"*"1 status=truncated,"*"4 status=unparsed,"*) pass "audit log: $st" ;; *) bad "audit log statuses: $st" ;; esac
cases=$((cases + 1)); ty=$(grep -o ' type=[^ ]*' "$T/esetlog/eset-audit.log" | sort | uniq -c | tr -s ' ' | tr '\n' ',')
[ "$ty" = " 2 type=, 3 type=Audit_Event, 2 type=ESET_Threat_Event, 1 type=FirewallAggregated_Event, 3 type=Test, 2 type=Threat_Event," ] &&
  pass "audit log types: the event type, of CEF and LEEF the category" || bad "audit log types: $ty"
cases=$((cases + 1)); [ "$(grep -c . "$T/esetlog/eset-nonjson.log" 2>/dev/null)" = 5 ] && pass "eset-nonjson.log: the cut event, CEF, LEEF and the two messages sent on as received" || bad "eset-nonjson.log: $(grep -c . "$T/esetlog/eset-nonjson.log" 2>/dev/null) lines"

echo "== the hourly event files (UTC): every event in the file of the hour it was received"
cases=$((cases + 1)); n=$(cat "$T"/eset/eset-*.json | wc -l); fl=""; nf=0; other=0
for f in "$T"/eset/*; do
  nf=$((nf + 1)); fl="$fl${f##*/} "
  case "${f##*/}" in eset-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]-[0-9][0-9].json) ;; *) other=1 ;; esac
done
# a test run across the full hour may have its events in two files
if [ "$other" = 0 ] && [ "$nf" -le 2 ]; then pass "the events are in the files of their hour ($fl$n lines)"; else bad "event files: $fl"; fi
stop

echo "== the tenant filter (esetlog set-tenant): another tenant is rejected"
rm -f "$T"/eset/* "$T"/esetlog/*
# as esetlog-render writes it for one pinned tenant
printf 'if $.envten != "%s" and $.ten != "%s" then {\n  action(type="omfile" file="%s/esetlog/eset-rejected.log" template="eset_rejected" fileOwner="root" fileGroup="root" fileCreateMode="0640")\n  stop\n}\n' "$TEN" "$TEN" "$T" > "$T/tenant.conf"
start || { echo "the receiver did not start with the tenant filter"; exit 1; }
other=$(printf '%s' "$threat" | sed "s/$TEN/00000000-0000-4000-8000-0000000000ff/")
send "$(frame "<15>1 $TS 00000000-0000-4000-8000-0000000000ff ERAServer 74 - - $BOM$other")$(frame "$H5$BOM$threat")$(frame "<190>1 $TS - ERAServer 74 - - ${BOM}HEARTBEAT")$(frame "<15>1 $TS - ERAServer 74 - - $BOM$test_json")"
settle 3
cases=$((cases + 1)); [ "$(events | wc -l)" = 3 ] && pass "the pinned tenant, a heartbeat and the console's test message pass" || bad "the event files hold $(events | wc -l) lines, expected 3"
cases=$((cases + 1)); events | grep -q '0000000000ff' && bad "the other tenant's event was written" || pass "the other tenant's event is not written"
cases=$((cases + 1)); grep -q 'REJECTED (tenant not pinned here)' "$T/esetlog/eset-rejected.log" 2>/dev/null && pass "eset-rejected.log names the rejected message" || bad "nothing in eset-rejected.log"
stop

echo "== a replayed event (esetlog replay): through the local socket, the same collector_id, the replay mark"
rm -f "$T"/eset/* "$T"/esetlog/*
start || { echo "the receiver did not start for the replay"; exit 1; }
send "$(frame "$H5$BOM$threat")"; settle 1
settle_audit 1
orig=$(events | tail -n 1); id=$(printf '%s' "$orig" | jq -r .collector_id); na=$(audit_lines)
# what esetlog-replay sends: the line as it was written, without its collector_id
back=$(printf '%s' "$orig" | sed -E 's/,"collector_id":"-?[0-9]+"}$/}/')     # hash64 is signed
logger -u "$T/inject.sock" -d --socket-errors=on --size 65000 -t esetlog-replay --id=4242 -- "$back"
# an object of the appliance's own (esetlog-tasks) through the same socket: no mark
logger -u "$T/inject.sock" -d --socket-errors=on --size 65000 -t esetlog-tasks -- '{"collector_event":"task_run","task_name":"replay-test"}'
settle 3
# the task object's audit line, then a second more: a line of the replay would have come with it
settle_audit $((na + 1)); sleep 1
rep=$(events | grep -F '"collector_replay"' | tail -n 1)
check "the replayed event keeps its collector_id" "$rep" ".collector_id == \"$id\""
check "  carries the replay's number" "$rep" '.collector_replay == "4242"'
cases=$((cases + 1))
[ "$(printf '%s' "$rep" | jq -cS 'del(.collector_replay)')" = "$(printf '%s' "$orig" | jq -cS .)" ] && pass "  and is otherwise the event as received" || bad "the replayed event differs: $(printf '%s' "$rep" | cut -c1-200)"
check "an object of the appliance's own gets no replay mark" "$(events | grep -F 'replay-test' | tail -n 1)" 'has("collector_replay") | not'
cases=$((cases + 1)); [ "$(wc -l < "$T/esetlog/eset-audit.log")" = "$((na + 1))" ] && pass "the replay adds no line to the audit log of received messages" || bad "the audit log has $(wc -l < "$T/esetlog/eset-audit.log") lines, expected $((na + 1))"
cases=$((cases + 1)); own=$(tail -n 1 "$T/esetlog/eset-audit.log")
case "$own" in *" peer=127.0.0.1 "*) pass "the appliance's own object has the peer 127.0.0.1 in the audit log (not counted as sent by ESET)" ;;
  *) bad "its audit line: ${own:0:120}" ;; esac
# a seal of the event store (esetlog-seal) through the same socket: written as sent, with a collector_id, no mark
seal='{"collector_event":"seal","seal_version":1,"chain":"c1","file":"eset-20261218-10.json","lines":2,"bytes":80,"sha256":"aa","samples":"1,2","prev":"none","seal":"bb","sealed":"2026-12-18T11:07:00Z"}'
n0=$(events | wc -l)
logger -u "$T/inject.sock" -d --socket-errors=on --size 65000 -t esetlog-seal -- "$seal"
settle $((n0 + 1))
check "a seal goes into the event files as sent, with a collector_id and no replay mark" "$(events | grep -F '"collector_event":"seal"' | tail -n 1)" \
  '.collector_event == "seal" and .seal == "bb" and .lines == 2 and (.collector_id | test("^-?[0-9]+$")) and (has("collector_replay") | not)'
stop

echo "== ESET Cloud Office Security: its LogType is the type the audit log names"
# without the tenant filter, which esetlog-render writes for the addresses of ESET PROTECT only
rm -f "$T"/eset/* "$T"/esetlog/* "$T/tenant.conf"
start || { echo "the receiver did not start for ESET Cloud Office Security"; exit 1; }
send "$(frame "<14>1 $TS eu1.ecos.eset.com ECOS - - - $(tr -d '\r\n' < "$S/ecos-test.json")")"; settle 1; settle_audit 1
check "a message of ESET Cloud Office Security as received, with collector_id" "$(line 1)" '.LogType == "scanResultLog" and (.collector_id | length) > 0'
cases=$((cases + 1)); grep -q ' status=ok bytes=[0-9]* type=scanResultLog ' "$T/esetlog/eset-audit.log" 2>/dev/null &&
  pass "audit log: type=scanResultLog" || bad "its audit line: $(cut -c1-160 "$T/esetlog/eset-audit.log" 2>/dev/null)"
stop

echo
if [ "$fails" = 0 ]; then echo "receiver: $cases checks, all passed"; else echo "receiver: $cases checks, $fails FAILED"; fi
[ "$fails" = 0 ]
