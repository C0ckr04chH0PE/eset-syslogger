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
repeat=$(grep -B1 -A2 "<if_sid>$first</if_sid>" "$SRC/wazuh/eset-syslogger-rules.xml" |
  grep -m1 -o 'rule id="1008[0-9]*"' | grep -o '[0-9]*')
echo "  (the malware sample alone: rule ${first:-none}, its repeat rule ${repeat:-none})"
check "a copy with the same collector_id is a repeat, not mailed" "$repeat" 3 \
  "$(add "$threat" 402)" "$(add "$threat" 402)"
respelled=$(printf '%s' "$threat" | sed 's/"occured"/"occurred"/')
check "the same with ESET's other spelling (occurred)" "$repeat" 3 "$(add "$respelled" 403)" "$(add "$respelled" 403)"
check "a different event (another collector_id) is mailed again" "$first" 12 "$(add "$threat" 404)" "$(add "$threat" 405)"
# a repeat rule is a correlation of level 3 (frequency 2): it takes the newest earlier alert of its rule with the same
# collector_id and marks only the copy, not that alert, so every copy within 15 minutes is a repeat (wazuh/README.md,
# "The same event twice")
check "a third copy within 15 minutes is a repeat too" "$repeat" 3 \
  "$(add "$threat" 431)" "$(add "$threat" 431)" "$(add "$threat" 431)"
check "a copy after the copy of a later event was recognized is a repeat" "$repeat" 3 \
  "$(add "$threat" 432)" "$(add "$threat" 433)" "$(add "$threat" 433)" "$(add "$threat" 432)"
check "a copy after the recognized copy of an earlier event is a repeat" "$repeat" 3 \
  "$(add "$threat" 434)" "$(add "$threat" 435)" "$(add "$threat" 434)" "$(add "$threat" 435)"

echo "== a replayed event (esetlog replay, the field collector_replay): the alert without mail"
replay(){ # replay <json> <collector_id>: the members the appliance adds to an event it replays
  printf '%s' "$1" | sed 's/}[[:space:]]*$//' | tr -d '\n'
  printf ',"collector_id":"%s","collector_replay":"1797400000","eset_collector":"eset-syslogger"}' "$2"
}
replay_rule(){ grep -B1 -A2 "<if_sid>$1</if_sid>" "$SRC/wazuh/eset-syslogger-rules.xml" | grep -o 'rule id="1008[5-8][0-9]"' | head -n 1 | grep -o '[0-9]*'; }
check "a replayed malware detection: its replay rule, not mailed" "$(replay_rule "$first")" 3 "$(replay "$threat" 406)"
check "the same with ESET's other spelling (occurred)" "$(replay_rule "$first")" 3 "$(replay "$respelled" 407)"
check "five replayed failed logins complete no mailed correlation" "$(replay_rule 100582)" 3 "$(replay "$fail_login" 421)" "$(replay "$fail_login" 422)" "$(replay "$fail_login" 423)" "$(replay "$fail_login" 424)" "$(replay "$fail_login" 425)"

echo "== a HIPS event rated Critical: ESET's notification HIPS of high severity"
check "a HIPS event rated Critical is 100783 (mailed), not 100505" 100783 12 \
  "$(add "$(sed 's/"severity":"Warning"/"severity":"Critical"/' "$S/hips.json")" 601)"

echo "== correlations of detections, and the detections that complete one but keep their own rule"
detection(){ # detection <threat type> <threat name> <ipv4> <threat_handled: true|false> <collector_id> [sed script]:
  # the sample detection with these values (and what the sed script changes), as the appliance writes it
  add "$(sed -e "s|\"threat_type\":\"test file\"|\"threat_type\":\"$1\"|" \
    -e "s|\"threat_name\":\"Eicar\"|\"threat_name\":\"$2\"|" -e "s|\"ipv4\":\"192.0.2.77\"|\"ipv4\":\"$3\"|" \
    -e "s|\"threat_handled\":true|\"threat_handled\":$4|" -e "${6:-}" "$S/threat.json")" "$5"
}
PUA="Potentially unwanted application"
check "ransomware on a third endpoint stays 100518 (100513 does not take it)" 100518 14 \
  "$(detection Trojan Win32/Filecoder.TESTA 198.51.100.11 true 501)" \
  "$(detection Trojan Win32/Filecoder.TESTA 198.51.100.12 true 502)" \
  "$(detection Trojan Win32/Filecoder.TESTA 198.51.100.13 true 503)"
check "ransomware a fourth time on one endpoint stays 100518 (100514 does not take it)" 100518 14 \
  "$(detection Trojan Win32/Filecoder.TESTB 198.51.100.14 true 504)" \
  "$(detection Trojan Win32/Filecoder.TESTB 198.51.100.14 true 505)" \
  "$(detection Trojan Win32/Filecoder.TESTB 198.51.100.14 true 506)" \
  "$(detection Trojan Win32/Filecoder.TESTB 198.51.100.14 true 507)"
check "  and is counted: other malware after three ransomware detections on one endpoint is 100514" 100514 12 \
  "$(detection Trojan Win32/Filecoder.TESTC 198.51.100.15 true 508)" \
  "$(detection Trojan Win32/Filecoder.TESTC 198.51.100.15 true 509)" \
  "$(detection Trojan Win32/Filecoder.TESTC 198.51.100.15 true 510)" \
  "$(detection Trojan Win32/Agent.TESTC 198.51.100.15 true 511)"
check "a potentially unwanted application not handled, the fourth on one endpoint, stays 100517 (not 100507)" 100517 9 \
  "$(detection "$PUA" Win32/PUA.TESTD 198.51.100.16 false 512)" \
  "$(detection "$PUA" Win32/PUA.TESTD 198.51.100.16 false 513)" \
  "$(detection "$PUA" Win32/PUA.TESTD 198.51.100.16 false 514)" \
  "$(detection "$PUA" Win32/PUA.TESTD 198.51.100.16 false 515)"
check "  and on a third endpoint stays 100517 (not 100506)" 100517 9 \
  "$(detection "$PUA" Win32/PUA.TESTE 198.51.100.17 false 516)" \
  "$(detection "$PUA" Win32/PUA.TESTE 198.51.100.18 false 517)" \
  "$(detection "$PUA" Win32/PUA.TESTE 198.51.100.19 false 518)"
check "  and is counted: a handled one after three not handled on one endpoint is 100507" 100507 7 \
  "$(detection "$PUA" Win32/PUA.TESTF 198.51.100.20 false 519)" \
  "$(detection "$PUA" Win32/PUA.TESTF 198.51.100.20 false 520)" \
  "$(detection "$PUA" Win32/PUA.TESTF 198.51.100.20 false 521)" \
  "$(detection "$PUA" Win32/PUA.TESTF 198.51.100.20 true 522)"
check "the same malware on a third endpoint is 100513" 100513 12 \
  "$(detection Trojan Win32/Agent.TESTG 198.51.100.21 true 523)" \
  "$(detection Trojan Win32/Agent.TESTG 198.51.100.22 true 524)" \
  "$(detection Trojan Win32/Agent.TESTG 198.51.100.23 true 525)"
check "  also on two endpoints: twice on one, the third time on another" 100513 12 \
  "$(detection Trojan Win32/Agent.TESTH 198.51.100.24 true 526)" \
  "$(detection Trojan Win32/Agent.TESTH 198.51.100.24 true 527)" \
  "$(detection Trojan Win32/Agent.TESTH 198.51.100.25 true 528)"
check "malware a fourth time on one endpoint is 100514" 100514 12 \
  "$(detection Trojan Win32/Agent.TESTJ 198.51.100.26 true 529)" \
  "$(detection Trojan Win32/Agent.TESTJ 198.51.100.26 true 530)" \
  "$(detection Trojan Win32/Agent.TESTJ 198.51.100.26 true 531)" \
  "$(detection Trojan Win32/Agent.TESTJ 198.51.100.26 true 532)"
check "a handled potentially unwanted application on a third endpoint is 100506" 100506 8 \
  "$(detection "$PUA" Win32/PUA.TESTK 198.51.100.27 true 533)" \
  "$(detection "$PUA" Win32/PUA.TESTK 198.51.100.28 true 534)" \
  "$(detection "$PUA" Win32/PUA.TESTK 198.51.100.29 true 535)"
check "a handled potentially unwanted application a fourth time on one endpoint is 100507" 100507 7 \
  "$(detection "$PUA" Win32/PUA.TESTL 198.51.100.30 true 536)" \
  "$(detection "$PUA" Win32/PUA.TESTL 198.51.100.30 true 537)" \
  "$(detection "$PUA" Win32/PUA.TESTL 198.51.100.30 true 538)" \
  "$(detection "$PUA" Win32/PUA.TESTL 198.51.100.30 true 539)"
# 100506 and 100507 are children of 100516 alone: a handled potentially unwanted application that a rule of a higher
# level takes keeps that rule and level when it completes their count, and is counted all the same
MEMORY='s|"scanner_id":"Real-time file system protection"|"scanner_id":"Advanced memory scanner"|'
RESTART='s|"need_restart":false|"need_restart":true|'
check "a handled web shell typed potentially unsafe, the fourth on one endpoint, stays 100504 (not 100507)" 100504 12 \
  "$(detection "$PUA" Win32/PUA.TESTM 198.51.100.31 true 540)" \
  "$(detection "$PUA" Win32/PUA.TESTM 198.51.100.31 true 541)" \
  "$(detection "$PUA" Win32/PUA.TESTM 198.51.100.31 true 542)" \
  "$(detection "Potentially unsafe application" PHP/Webshell.TESTM 198.51.100.31 true 543)"
check "handled ransomware typed suspicious, the fourth on one endpoint, stays 100518 (not 100507)" 100518 14 \
  "$(detection "$PUA" Win32/PUA.TESTN 198.51.100.32 true 544)" \
  "$(detection "$PUA" Win32/PUA.TESTN 198.51.100.32 true 545)" \
  "$(detection "$PUA" Win32/PUA.TESTN 198.51.100.32 true 546)" \
  "$(detection "Suspicious application" Win32/Filecoder.TESTN 198.51.100.32 true 547)"
check "the same application on a third endpoint, found in memory, stays 100782 (not 100506)" 100782 12 \
  "$(detection "$PUA" Win32/PUA.TESTP 198.51.100.33 true 548)" \
  "$(detection "$PUA" Win32/PUA.TESTP 198.51.100.34 true 549)" \
  "$(detection "$PUA" Win32/PUA.TESTP 198.51.100.35 true 550 "$MEMORY")"
check "the same application on a third endpoint, needing a restart, stays 100512 (not 100506)" 100512 12 \
  "$(detection "$PUA" Win32/PUA.TESTQ 198.51.100.36 true 551)" \
  "$(detection "$PUA" Win32/PUA.TESTQ 198.51.100.37 true 552)" \
  "$(detection "$PUA" Win32/PUA.TESTQ 198.51.100.38 true 553 "$RESTART")"
check "  and is counted: a plain one after two found in memory on other endpoints is 100506" 100506 8 \
  "$(detection "$PUA" Win32/PUA.TESTR 198.51.100.39 true 554 "$MEMORY")" \
  "$(detection "$PUA" Win32/PUA.TESTR 198.51.100.40 true 555 "$MEMORY")" \
  "$(detection "$PUA" Win32/PUA.TESTR 198.51.100.41 true 556)"
# a correlation of 3 or more events marks the alert it raises and the newest earlier one it counted with its level, and
# a repeat rule stops at an alert so marked: the copy of the newest detection a correlation counted is mailed again,
# the copy of an older one is a repeat (wazuh/README.md, "The same event twice")
check "a copy of the newest detection that 100514 counted is mailed again" 100510 12 \
  "$(detection Trojan Win32/Agent.TESTV 198.51.100.46 true 566)" \
  "$(detection Trojan Win32/Agent.TESTV 198.51.100.46 true 567)" \
  "$(detection Trojan Win32/Agent.TESTV 198.51.100.46 true 568)" \
  "$(detection Trojan Win32/Agent.TESTV 198.51.100.46 true 569)" \
  "$(detection Trojan Win32/Agent.TESTV 198.51.100.46 true 568)"
# 100506 and 100507 count every detection, mailed ones too
check "a copy of the newest detection that 100506 counted, found in memory, is mailed again" 100782 12 \
  "$(detection "$PUA" Win32/PUA.TESTW 198.51.100.47 true 570)" \
  "$(detection "$PUA" Win32/PUA.TESTW 198.51.100.48 true 571 "$MEMORY")" \
  "$(detection "$PUA" Win32/PUA.TESTW 198.51.100.49 true 572)" \
  "$(detection "$PUA" Win32/PUA.TESTW 198.51.100.48 true 571 "$MEMORY")"
check "  a copy of the oldest one it counted, found in memory, is a repeat" 100829 3 \
  "$(detection "$PUA" Win32/PUA.TESTS 198.51.100.42 true 557 "$MEMORY")" \
  "$(detection "$PUA" Win32/PUA.TESTS 198.51.100.43 true 558)" \
  "$(detection "$PUA" Win32/PUA.TESTS 198.51.100.44 true 559)" \
  "$(detection "$PUA" Win32/PUA.TESTS 198.51.100.42 true 557 "$MEMORY")"
check "  as is the same copy without 100506 before it" 100829 3 \
  "$(detection "$PUA" Win32/PUA.TESTS 198.51.100.42 true 560 "$MEMORY")" \
  "$(detection "$PUA" Win32/PUA.TESTS 198.51.100.43 true 561)" \
  "$(detection "$PUA" Win32/PUA.TESTS 198.51.100.42 true 560 "$MEMORY")"
check "a copy of the oldest detection that 100507 counted, found in memory, is a repeat" 100829 3 \
  "$(detection "$PUA" Win32/PUA.TESTT 198.51.100.45 true 562 "$MEMORY")" \
  "$(detection "$PUA" Win32/PUA.TESTT 198.51.100.45 true 563)" \
  "$(detection "$PUA" Win32/PUA.TESTT 198.51.100.45 true 564)" \
  "$(detection "$PUA" Win32/PUA.TESTT 198.51.100.45 true 565)" \
  "$(detection "$PUA" Win32/PUA.TESTT 198.51.100.45 true 562 "$MEMORY")"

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
# more warnings of the self-check, each message built as esetlog-selfcheck builds it
m="WARNING: the hourly seals of the event store are not made: esetlog-seal failed at its last run (journalctl -u"
m="$m esetlog-seal: an event file it cannot read, seals.log it cannot write, jq missing)"
CHECK_LOC=/var/log/syslog check "the hourly seals not made (self-check, not mailed)" 100597 7 \
  "$(syslog esetlog-selfcheck "$m")"
m="WARNING: Wazuh agent not started: no enrollment password or key yet (node B: it comes from node A after the"
m="$m pairing; otherwise esetlog set-enroll-password)"
CHECK_LOC=/var/log/syslog check "an agent that can neither enroll nor connect (self-check, not mailed)" 100597 7 \
  "$(syslog esetlog-selfcheck "$m")"
m="WARNING: /etc/esetlog/config does not parse (sh -n /etc/esetlog/config shows where): the tools stop until it is"
m="$m corrected (sudoedit /etc/esetlog/config)"
CHECK_LOC=/var/log/syslog check "a configuration that does not parse (self-check, not mailed)" 100597 7 \
  "$(syslog esetlog-selfcheck "$m")"
m="WARNING: HA pair: the shared settings differ between the nodes (esetlog ha status; esetlog ha sync)"
CHECK_LOC=/var/log/syslog check "the shared settings differ (self-check of the pair, not mailed)" 100662 8 \
  "$(syslog esetlog-selfcheck "$m")"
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
# a report in which the receiver does not listen is 100688 (not mailed), and 100689 (mailed) while a 100688 of the
# appliance is at most 30 minutes old: the second of two reports in a row. 100689 marks no earlier report. Wazuh
# counts by the time the reports arrive, so reports that arrive together count as within 30 minutes, also with one
# between in which the receiver listens
listens(){ # listens <yes|no>: the state report with receiver_listens set so
  printf '%s' "$STATE" | sed "s/\"confirmed_age_s\":12,/&\"receiver_listens\":\"$1\",/"
}
STATE_LOG=/var/log/esetlog/state.log
CHECK_LOC=$STATE_LOG check "a state report in which the receiver listens" 100627 3 "$(listens yes)"
CHECK_LOC=$STATE_LOG check "a state report in which the receiver does not listen (not mailed)" 100688 5 "$(listens no)"
CHECK_LOC=$STATE_LOG check "  after one in which it listens (not mailed)" 100688 5 "$(listens yes)" "$(listens no)"
CHECK_LOC=$STATE_LOG check "  two in a row (mailed)" 100689 12 "$(listens no)" "$(listens no)"
CHECK_LOC=$STATE_LOG check "  a third in a row that arrives with them (the first is within 30 minutes)" 100689 12 \
  "$(listens no)" "$(listens no)" "$(listens no)"
CHECK_LOC=$STATE_LOG check "  a fourth in a row (mailed again)" 100689 12 \
  "$(listens no)" "$(listens no)" "$(listens no)" "$(listens no)"
CHECK_LOC=$STATE_LOG check "  two that arrive together with one between in which it listens" 100689 12 \
  "$(listens no)" "$(listens yes)" "$(listens no)"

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
# ALERTS as the pattern of the template: the pattern of Wazuh's own indices too
expect "template install with ALERTS=wazuh-alerts-4.x-*" 0 "stored" \
  env ALERTS='wazuh-alerts-4.x-*' bash "$CHK" template install
expect "  template status after: the daily index takes it" 0 "mapped as long" \
  env ALERTS='wazuh-alerts-4.x-*' bash "$CHK" template status
expect "template status while the indexer does not answer" 2 "did not answer" \
  env INDEXER_URL=http://127.0.0.1:1 bash "$CHK" template status
expect "template install while the indexer does not answer" 2 "did not answer" \
  env INDEXER_URL=http://127.0.0.1:1 bash "$CHK" template install
kill "$FAKE" 2>/dev/null; unset INDEXER_URL INDEXER_PASSWORD INDEXER_INSECURE

echo
if [ "$fails" = 0 ]; then echo "rules: $cases cases, all passed"; else echo "rules: $cases cases, $fails FAILED"; fi
[ "$fails" = 0 ]
