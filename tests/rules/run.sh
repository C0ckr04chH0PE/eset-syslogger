#!/usr/bin/env bash
# tests/rules/run.sh - the rules of wazuh/ on a real Wazuh manager: which rule and level prepared events get
# Runs inside a container of the official manager image, as root (it installs the rules file there and restarts the
# manager's daemons). GitHub Actions runs it for several manager versions; by hand:
#   docker run -d --name wm -v "$PWD:/src:ro" wazuh/wazuh-manager:4.14.9
#   docker exec wm bash /src/tests/rules/run.sh; docker rm -f wm
# Each case sends JSON lines through wazuh-logtest, at the location of the appliance's event files, as the
# appliance writes them (with collector_id and eset_collector), and checks the rule and level of the last line.
set -uo pipefail
SRC="$(cd "$(dirname "$0")/../.." && pwd)"
LT=/var/ossec/bin/wazuh-logtest
LOC=/var/log/eset/eset-20260101-00.json
[ -x "$LT" ] || { echo "run it inside a Wazuh manager container"; exit 2; }
fails=0; cases=0

install -m 0660 -o root -g wazuh "$SRC/wazuh/eset-syslogger-rules.xml" /var/ossec/etc/rules/eset-syslogger-rules.xml
/var/ossec/bin/wazuh-control restart > /tmp/rules-restart.log 2>&1 || /var/ossec/bin/wazuh-control start >> /tmp/rules-restart.log 2>&1
# analysisd takes up logtest some seconds after its start, and the socket of the process before may still be there:
# wait until an event goes through and gets one of these rules (wazuh-logtest prints its result on stderr; grep reads
# all of it: with pipefail, grep -q would leave wazuh-logtest a closed pipe)
probe(){ printf '%s\n' '{"event_type":"Probe_Event","severity":"Information"}' | timeout 20 "$LT" -l "$LOC" 2>&1 |
  grep "id: '100[5-8][0-9][0-9]'" >/dev/null; }
for _ in $(seq 1 90); do probe && break; sleep 2; done
probe || { echo "the manager does not answer through wazuh-logtest with these rules"; tail -n 20 /var/ossec/logs/ossec.log; exit 2; }
echo "manager $(/var/ossec/bin/wazuh-control info -v 2>/dev/null || true), rules $(grep -c '<rule id=' /var/ossec/etc/rules/eset-syslogger-rules.xml)"

check(){ # check <what> <rule> <level> <line>...: the last line must get that rule and level (read at CHECK_LOC,
  # by default the location of the event files)
  local what=$1 want=$2 lvl=$3 out id lv
  shift 3
  cases=$((cases + 1))
  out=$(printf '%s\n' "$@" | "$LT" -l "${CHECK_LOC:-$LOC}" 2>&1)
  id=$(printf '%s\n' "$out" | sed -n "s/^[[:space:]]*id: '\([0-9]*\)'.*/\1/p" | tail -n 1)
  lv=$(printf '%s\n' "$out" | sed -n "s/^[[:space:]]*level: '\([0-9]*\)'.*/\1/p" | tail -n 1)
  if [ "$id" = "$want" ] && [ "$lv" = "$lvl" ]; then echo "  ok   $what: rule $id, level $lv"
  else echo "  FAIL $what: rule ${id:-none} level ${lv:-none}, expected $want level $lvl"; fails=$((fails + 1)); fi
}
add(){ # add <json> <collector_id>: the members the appliance adds to an event
  printf '%s' "$1" | sed 's/}[[:space:]]*$//' | tr -d '\n'
  printf ',"collector_id":"%s","eset_collector":"eset-syslogger"}' "$2"
}
ecos(){ # ecos <extra members>: a scan result of ESET Cloud Office Security
  add "{\"From\":\"sender@example.com\",\"To\":\"user@example.com\",\"Subject\":\"invoice\",\"MailboxOwner\":\"User\",\"Sender\":\"sender@example.com\",\"TimeStamp\":\"2026-01-01T12:00:00.000Z\",\"LogType\":\"scanResultLog\",$1}" "$2"
}
S="$SRC/tests/samples"

echo "== ESET PROTECT and ECOS test messages, heartbeat"
check "ESET PROTECT test message" 100508 3 "$(add "$(cat "$S/test.json")" 101)"
check "ECOS test message" 100632 3 "$(add "$(cat "$S/ecos-test.json")" 102)"
check "heartbeat" 100602 3 '{"srcip":"192.0.2.5","collector_event":"heartbeat","received":"2026-01-01T12:00:00Z","message":"<190>1 2026-01-01T12:00:00Z - ERAServer 1 - - HEARTBEAT","eset_collector":"eset-syslogger"}'

echo "== ECOS scan results: the result value raises the alert, a sender's text does not"
check "malware" 100633 12 "$(ecos '"ScanResult":"Malware"' 201)"
check "malware found by ESET LiveGuard Advanced" 100633 12 "$(ecos '"ScanResult":"Malware (detected by ESET LiveGuard Advanced)"' 202)"
check "scan error" 100634 12 "$(ecos '"ScanResult":"Error"' 203)"
check "clean mail from a sender named Malware Analysis Team" 100631 3 "$(ecos '"FromName":"Malware Analysis Team","ScanResult":"Clean"' 204)"
check "clean mail with a copy to malware@" 100631 3 "$(ecos '"Cc":"malware@example.com","ScanResult":"Clean"' 205)"
check "clean mail with an attachment named malware.pdf" 100631 3 "$(ecos '"Object":"malware.pdf","ScanResult":"Clean"' 206)"

echo "== console audit: levels that do not mail a single event"
fail_login=$(sed 's/"result":"[^"]*"/"result":"Failed"/' "$S/audit.json")
check "one failed console login (not mailed)" 100581 7 "$(add "$fail_login" 301)"
new_pc='{"event_type":"Audit_Event","ipv4":"192.0.2.10","hostname":"ESET-CONSOLE","occured":"01-Jan-2026 12:00:00","severity":"Information","domain":"Computer","action":"Create","target":"PC-NEW","detail":"Creating found computer PC-NEW","user":"Administrator","result":"Success"}'
check "a new computer (not mailed)" 100784 6 "$(add "$new_pc" 302)"
check "five failed logins of one account in a row (mailed)" 100582 12 "$(add "$fail_login" 311)" "$(add "$fail_login" 312)" "$(add "$fail_login" 313)" "$(add "$fail_login" 314)" "$(add "$fail_login" 315)"

echo "== copies of one event: the repeat rules compare collector_id only"
# the sample is a test file (a potentially unwanted application, not mailed): made a trojan, a mailed detection
threat=$(sed -e 's/"threat_type":"test file"/"threat_type":"trojan"/' -e 's/"threat_name":"Eicar"/"threat_name":"Win32\/Agent.TEST"/' "$S/threat.json")
first=$(printf '%s\n' "$(add "$threat" 401)" | "$LT" -l "$LOC" 2>&1 | sed -n "s/^[[:space:]]*id: '\([0-9]*\)'.*/\1/p" | tail -n 1)
echo "  (the malware sample alone: rule ${first:-none})"
check "a copy with the same collector_id is a repeat, not mailed" "$(grep -B1 -A2 "<if_sid>$first</if_sid>" "$SRC/wazuh/eset-syslogger-rules.xml" | grep -m1 -o 'rule id="1008[0-9]*"' | grep -o '[0-9]*')" 3 "$(add "$threat" 402)" "$(add "$threat" 402)"
respelled=$(printf '%s' "$threat" | sed 's/"occured"/"occurred"/')
check "the same with ESET's other spelling (occurred)" "$(grep -B1 -A2 "<if_sid>$first</if_sid>" "$SRC/wazuh/eset-syslogger-rules.xml" | grep -m1 -o 'rule id="1008[0-9]*"' | grep -o '[0-9]*')" 3 "$(add "$respelled" 403)" "$(add "$respelled" 403)"
check "a different event (another collector_id) is mailed again" "$first" 12 "$(add "$threat" 404)" "$(add "$threat" 405)"

echo "== a replayed event (esetlog replay, the field collector_replay): the alert without mail"
replay(){ # replay <json> <collector_id>: the members the appliance adds to an event it replays
  printf '%s' "$1" | sed 's/}[[:space:]]*$//' | tr -d '\n'
  printf ',"collector_id":"%s","collector_replay":"1797400000","eset_collector":"eset-syslogger"}' "$2"
}
replay_rule(){ grep -B1 -A2 "<if_sid>$1</if_sid>" "$SRC/wazuh/eset-syslogger-rules.xml" | grep -o 'rule id="1008[5-8][0-9]"' | head -n 1 | grep -o '[0-9]*'; }
check "a replayed malware detection: its replay rule, not mailed" "$(replay_rule "$first")" 3 "$(replay "$threat" 406)"
check "the same with ESET's other spelling (occurred)" "$(replay_rule "$first")" 3 "$(replay "$respelled" 407)"
check "five replayed failed logins complete no mailed correlation" "$(replay_rule 100582)" 3 "$(replay "$fail_login" 421)" "$(replay "$fail_login" 422)" "$(replay "$fail_login" 423)" "$(replay "$fail_login" 424)" "$(replay "$fail_login" 425)"

echo "== the appliance's own warnings (its system log, as rsyslog writes it)"
syslog(){ printf '2026-12-11T01:00:00.000000+00:00 eset-syslogger %s: %s' "$1" "$2"; }
CHECK_LOC=/var/log/syslog check "the delivery guard set off (mailed once)" 100624 12 "$(syslog esetlog-watchdog "WARNING: delivery guard OFF: set off by the administrator. The guard only feeds the agent from now on, it neither holds the events back nor feeds again")"
CHECK_LOC=/var/log/syslog check "the daily reminder while the guard is off (not mailed)" 100599 10 "$(syslog esetlog-selfcheck "WARNING: delivery guard OFF (set by the administrator): the guard only feeds the agent")"
CHECK_LOC=/var/log/syslog check "the ESET events do not reach the agent (self-check, mailed)" 100625 12 "$(syslog esetlog-selfcheck "WARNING: the Wazuh agent has not opened the feed file /var/log/eset/feed/eset-20261211T120000-000007.json for more than 10 minutes: the ESET events do not reach it")"
CHECK_LOC=/var/log/syslog check "the delivery guard not running (self-check, mailed)" 100625 12 "$(syslog esetlog-selfcheck "WARNING: delivery guard (esetlog-watchdog) not active, the ESET events are not fed to the agent: restarting it")"
CHECK_LOC=/var/log/syslog check "the manager does not answer: feeding paused (mailed)" 100612 12 "$(syslog esetlog-watchdog "manager not answering (agent status: disconnected, last answer 31 s ago): feeding paused, the events wait in /var/log/eset")"
CHECK_LOC=/var/log/syslog check "fed again after a failure" 100614 7 "$(syslog esetlog-watchdog "the agent's connection to the manager was replaced (10.0.0.5:40000-10.0.0.9:1514 before, 10.0.0.5:40002-10.0.0.9:1514 now): the events are fed again from the positions the manager has confirmed (2026-12-11T00:59:50Z; 4096 bytes in 1 event file(s); some events arrive a second time)")"
CHECK_LOC=/var/log/syslog check "the agent does not read the feed (mailed)" 100616 12 "$(syslog esetlog-watchdog "ERROR: the feed file /var/log/eset/feed/eset-20261211T120000-000007.json has not been opened by the agent's reader in 65 s: the Wazuh agent does not read the feed; restarting it")"
CHECK_LOC=/var/log/syslog check "after the agent's start the unconfirmed events are fed again" 100618 5 "$(syslog esetlog-agent "agent start: 2048 bytes in 1 event file(s) the manager has not confirmed (2026-12-11T00:59:50Z) are fed again")"
CHECK_LOC=/var/log/syslog check "the receiver runs but does not listen (self-check, mailed)" 100686 12 "$(syslog esetlog-selfcheck "WARNING: the receiver (rsyslog) runs but does not listen on 6514: ESET cannot deliver (journalctl -u rsyslog; esetlog doctor)")"
CHECK_LOC=/var/log/syslog check "packages the appliance needs are missing (self-check)" 100687 10 "$(syslog esetlog-selfcheck "WARNING: packages the appliance needs are missing: jq rsyslog-openssl (the update window installs them once its Debian mirror answers: sudo esetlog update-now)")"
CHECK_LOC=/var/log/syslog check "another self-check warning" 100597 7 "$(syslog esetlog-selfcheck "WARNING: event store at 3900 MB of the 4096 MB cap")"
CHECK_LOC=/var/log/syslog check "an event file no longer matches its seal (self-check, mailed)" 100629 12 "$(syslog esetlog-selfcheck "WARNING: the event store does not match its seals: CHANGED: eset-20261218-10.json does not match its seal (sealed: 5 lines, 300 bytes, sha256 aa; now: 6 301 bb -) (esetlog verify-store)")"
# the seal of an hourly event file, as the receiver writes it into the event files (through its local socket)
SEAL='{"collector_event":"seal","seal_version":1,"chain":"b6962ba89e7fefc0e91b5183efd55c56","file":"eset-20261218-10.json","hour":"2026-12-18T10:00:00Z","lines":5,"bytes":300,"sha256":"45a42f3bc2333d87160e698e4ca30896b4121d830da5cb274b7f8932693d8c64","samples":"-101,202,303","prev":"none","seal":"351932a59c78bacc762a28624d9c5bd6cda0a74fbeccc48e1464950df4f3cd25","sealed":"2026-12-18T11:07:00Z","collector_id":"-4242","eset_collector":"eset-syslogger"}'
check "the seal of an hourly event file (not an alarm)" 100628 3 "$SEAL"
CHECK_LOC=/var/log/syslog check "no heartbeat from ESET (mailed)" 100598 12 "$(syslog esetlog-selfcheck "WARNING: no ESET heartbeat for more than 30 minutes (last: 2026-12-11T00:20:00Z); check the ESET console, the certificate and the ESET source addresses")"
CHECK_LOC=/var/log/syslog check "no heartbeat from one ESET service while the other sends (mailed)" 100598 12 "$(syslog esetlog-selfcheck "WARNING: no ESET heartbeat from ESET Cloud Office Security for more than 30 minutes (last: 2026-12-11T00:20:00Z), while ESET PROTECT still sends; check its syslog settings, the certificate and its source addresses")"
CHECK_LOC=/var/log/syslog check "a service that sent every day has sent nothing for two days (mailed)" 100598 12 "$(syslog esetlog-selfcheck "WARNING: ESET Cloud Office Security has sent no event for more than 48 hours (last: 2026-12-09T00:20:00Z), although it sent every day before; check its syslog settings in the ESET console, the certificate and its source addresses")"
CHECK_LOC=/var/log/syslog check "an event type that came every day fell silent (not mailed)" 100597 7 "$(syslog esetlog-selfcheck "WARNING: no FirewallAggregated_Event from ESET PROTECT for more than 48 hours (last: 2026-12-09T00:20:00Z), although it came every day before; check the syslog export settings in the ESET console (when that was intended, the warning ends 7 days after the last one came)")"
# the state the appliance reports every 15 minutes (esetlog-state): JSON from a file of its own, not an alarm
STATE='{"collector_event":"state","collector_state":{"time":"2026-01-01T12:00:00Z","version":"1.2.0","agent_status":"connected","guard":"on","feeding":"on","unfed_bytes":0,"unconfirmed_bytes":2048,"confirmed_age_s":12,"ha_mode":"single","warnings":0}}'
CHECK_LOC=/var/log/esetlog/state.log check "the state report of the appliance" 100627 3 "$STATE"

echo "== the checks on the manager (wazuh/eset-syslogger-check.sh): rules, logtest, and index and template on a stand-in"
CHK="$SRC/wazuh/eset-syslogger-check.sh"
PYM=$(command -v python3 || echo /var/ossec/framework/python/bin/python3)
expect(){ # expect <what> <exit status> <text in the output> <command...>
  local what=$1 want=$2 text=$3 out rc
  shift 3
  cases=$((cases + 1))
  out=$("$@" 2>&1); rc=$?
  # (a Python error in the check ends it with 1 too, after what it printed: never as expected)
  if [ "$rc" = "$want" ] && grep -qF -- "$text" <<< "$out" && ! grep -q '^Traceback' <<< "$out"; then echo "  ok   $what"
  else echo "  FAIL $what: exit $rc, expected $want with \"$text\":"; sed 's/^/         /' <<< "$out" | head -n 12; fails=$((fails + 1)); fi
}
expect "logtest: every sample gets the rule and level these rules give it" 0 "as expected" bash "$CHK" logtest
printf '%s  eset-syslogger-rules.xml\n' "$(sha256sum /var/ossec/etc/rules/eset-syslogger-rules.xml | cut -d' ' -f1)" > /tmp/sums-same
printf '%s  eset-syslogger-rules.xml\n' "$(printf other | sha256sum | cut -d' ' -f1)" > /tmp/sums-other
expect "rules: the installed file is the release's, and names its version" 0 "the file of that release" bash "$CHK" rules /tmp/sums-same
expect "  its version line" 0 "version: $(cat "$SRC/VERSION")," bash "$CHK" rules
expect "rules: another release's sums" 1 "NOT the file of that release" bash "$CHK" rules /tmp/sums-other
# three seals of one chain as the indexer holds them (numbers as text, as the manager decodes them)
seals(){ # seals <drop the second: 0|1, or branch: the second hour sealed once more after the first, as an older copy
  # of the disk does, or chain2: a second chain of the same agent> <lines of the second> <sample ids present...>: the
  # stand-in's data
  "$PYM" - "$@" > /tmp/fake-indexer.json <<'EOF'
import hashlib, json, sys
drop, lines2, present = sys.argv[1], sys.argv[2], sys.argv[3:]
def h(*f):
    return hashlib.sha256(("eset-syslogger seal 1|" + "|".join(f)).encode()).hexdigest()
out, prev, made = [], "none", []
for i in range(3):
    f, x = "eset-20261219-0%d.json" % i, "%d1,%d2" % (i, i)
    s = h("c1", f, "2", "80", "aa", x, prev)
    d = {"collector_event": "seal", "chain": "c1", "file": f, "lines": "2", "bytes": "80", "sha256": "aa", "samples": x, "prev": prev, "seal": s}
    if i == 1:
        d["lines"] = lines2
    prev = s
    made.append(s)
    if not (i == 1 and drop == "1"):
        out.append(d)
if drop == "branch":
    f, x = "eset-20261219-01.json", "11,12"
    out.append({"collector_event": "seal", "chain": "c1", "file": f, "lines": "1", "bytes": "40", "sha256": "bb", "samples": x,
                "prev": made[0], "seal": h("c1", f, "1", "40", "bb", x, made[0])})
if drop == "chain2":
    f, x = "eset-20261219-02.json", "21,22"
    out.append({"collector_event": "seal", "chain": "c2", "file": f, "lines": "2", "bytes": "80", "sha256": "cc", "samples": x,
                "prev": "none", "seal": h("c2", f, "2", "80", "cc", x, "none")})
print(json.dumps({"seals": out, "present": present}))
EOF
}
seals 0 2 01 02 11 12 21 22
"$PYM" "$SRC/tests/rules/fake-indexer.py" 19200 /tmp/fake-indexer.json & FAKE=$!
for _ in $(seq 1 25); do curl -s -o /dev/null http://127.0.0.1:19200/ && break; sleep 0.2; done
export INDEXER_URL=http://127.0.0.1:19200 INDEXER_PASSWORD=test INDEXER_INSECURE=1
expect "index: three seals, the chain without a gap, every sample event found" 0 "found among the alerts: 6" bash "$CHK" index 2
seals 0 2 01 02 11 21 22
expect "index: a sample event missing from the alerts" 1 "collector_id 12 (in eset-20261219-01.json)" bash "$CHK" index 2
seals 0 3 01 02 11 12 21 22
expect "index: a seal whose fields were changed" 1 "NOT as stored: the seal of eset-20261219-01.json" bash "$CHK" index 2
seals 1 2 01 02 21 22
expect "index: a seal missing in the chain" 1 "GAPS: 1 seal(s)" bash "$CHK" index 2
seals branch 2 01 02 11 12 21 22
expect "index: a file sealed again after an older seal (store written anew, or an older copy of the disk)" 1 \
  "BRANCH: 1 seal(s) followed by more than one, 1 file(s) sealed more than once" bash "$CHK" index 2
expect "  the file and its two seals" 1 "eset-20261219-01.json: sealed 2 times, with 2 lines, 1 lines" bash "$CHK" index 2
expect "  and the sample events are looked for all the same" 1 "found among the alerts: 6" bash "$CHK" index 2
seals chain2 2 01 02 11 12 21 22
expect "index: a second chain of the same agent (installed again, or seals started anew) is named, not wrong" 0 \
  "note: agent eset-syslogger sealed in 2 chains" bash "$CHK" index 2
expect "template status before it is installed" 0 "mapped as keyword" bash "$CHK" template status
expect "template install" 0 "stored" bash "$CHK" template install
expect "template status after" 0 "mapped as long" bash "$CHK" template status
kill "$FAKE" 2>/dev/null; unset INDEXER_URL INDEXER_PASSWORD INDEXER_INSECURE

echo
if [ "$fails" = 0 ]; then echo "rules: $cases cases, all passed"; else echo "rules: $cases cases, $fails FAILED"; fi
[ "$fails" = 0 ]
