#!/usr/bin/env bash
# send-all-types.sh - sends one message of every kind ESET can produce, to check the whole path end to end
# (receiver, event files, Wazuh agent, manager rules)
#   ./send-all-types.sh <host-or-ip> [port] [ca.pem] [sni-name]
# Without ca.pem the chain is not verified (transport test only). The appliance firewall must allow the sender
# (TEST_SOURCES or ESET_SYSLOG_SOURCES in config.env).
# Connection 1, octet-counted: the eight event types (tests/samples/*.json) in the Syslog (RFC 5424) envelope, a
# HEARTBEAT in it and in the BSD (RFC 3164) envelope, an event in the BSD envelope, two events cut at 8000 characters
# as ESET shortens long messages (event type at the start of the object, and at its end), JSON without an event type,
# CEF, LEEF, plain text, and the "Test log" of the ESET PROTECT console, whose Syslog header has an empty host name.
# Connection 2: an event and a HEARTBEAT without octet counts (frames ended by a line feed).
# Connection 3: what ESET Cloud Office Security sends with "Terminate the log with newline character": its test
# message and an audit message.
# Connection 4: three audit entries of client tasks, in the order ESET sends them (see TK1 to TK3).
set -euo pipefail
export LC_ALL=C                       # byte lengths (the BOM is 3 bytes)
HOST="${1:?host}"; PORT="${2:-6514}"; CA="${3:-}"; SNI="${4:-$HOST}"
D="$(dirname "$0")/samples"
BOM=$'\xEF\xBB\xBF'
TEN="00000000-0000-4000-8000-000000000005"
TS="$(date -u +%Y-%m-%dT%H:%M:%S.000Z)"; TSB="$(date -u '+%b %e %H:%M:%S')"
H5="1 ${TS} ${TEN} ERAServer 74 - - "           # Syslog (RFC 5424) header after the priority
HB="${TSB} - ERAServer[74]: "                   # BSD (RFC 3164) header after the priority
one(){ tr -d '\r\n' < "$1"; }
LONG="$(printf 'A%.0s' $(seq 1 9000))"
SHORT1="{\"event_type\":\"ESET Inspect Alert\",\"ipv4\":\"192.0.2.77\",\"hostname\":\"PC-TEST\",\"tenant_uuid\":\"${TEN}\",\"severity\":\"Warning\",\"rulename\":\"shortened, type first\",\"severity_score\":\"45\",\"command_line\":\"${LONG}"
SHORT2="{\"source_uuid\":\"00000000-0000-4000-8000-000000000002\",\"occured\":\"01-Jan-2026 12:00:00\",\"rulename\":\"shortened, type last\",\"tenant_uuid\":\"${TEN}\",\"command_line\":\"${LONG}"

MSGS=()
for t in threat firewall hips audit web inspect blocked incident; do MSGS+=("<14>${H5}${BOM}$(one "$D/$t.json")"); done
MSGS+=("<190>1 ${TS} - ERAServer 74 - - ${BOM}HEARTBEAT")
MSGS+=("<190>${HB}HEARTBEAT")
MSGS+=("<14>${HB}${BOM}$(one "$D/threat.json")")
MSGS+=("<14>${H5}${BOM}${SHORT1:0:8000}")
MSGS+=("<14>${H5}${BOM}${SHORT2:0:8000}")
MSGS+=("<14>${H5}${BOM}{\"note\":\"test message without an event type\",\"tenant_uuid\":\"${TEN}\"}")
MSGS+=("<14>${H5}${BOM}$(one "$D/threat.cef")")
MSGS+=("<14>${H5}${BOM}$(one "$D/threat.leef")")
MSGS+=("<14>${H5}plain text test message")
MSGS+=("<14>1 ${TS}  ERAServer 32683 - - ${BOM}$(one "$D/test.json")")
LF1="<14>${H5}${BOM}$(one "$D/audit.json")"
LF2="<190>1 ${TS} - ERAServer 74 - - HEARTBEAT"
E5="1 ${TS} eu1.ecos.eset.com ECOS - - - "        # ESET Cloud Office Security: Syslog header, the sending ECOS host
EC1="<14>${E5}$(one "$D/ecos-test.json")"
EC2="<14>${E5}$(one "$D/ecos-audit.json")"
# ESET sends its batches out of order: a run of a task before the entry that created the task, then that entry, and
# a run of a task the appliance never saw created
TK1="<14>${H5}${BOM}$(one "$D/task-assign.json")"
TK2="<14>${H5}${BOM}$(one "$D/task-create.json")"
TK3="<14>${H5}${BOM}$(one "$D/task-assign-unknown.json")"

OPTS=(-connect "${HOST}:${PORT}" -servername "$SNI" -quiet -no_ign_eof)
if [[ -n "$CA" ]]; then                       # verify the chain AND the identity, the way ESET does
  OPTS+=(-CAfile "$CA" -verify_return_error)
  if [[ "$SNI" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then OPTS+=(-verify_ip "$SNI"); else OPTS+=(-verify_hostname "$SNI"); fi
fi
send(){   # the status of openssl decides (grep prints nothing on a quiet success and would fail the pipeline otherwise)
  local rc
  set +e
  openssl s_client "${OPTS[@]}" 2>&1 | grep -vE '^(depth=|verify |Connecting|DONE)'
  rc=${PIPESTATUS[0]}
  set -e
  if [[ $rc -ne 0 ]]; then echo ">> FAILED: openssl exit status $rc (connection refused, firewall, or certificate verification)"; exit "$rc"; fi
}
echo ">> connection 1: ${#MSGS[@]} octet-counted frames to ${HOST}:${PORT}, SNI ${SNI}"
for m in "${MSGS[@]}"; do printf '%d %s' "${#m}" "$m"; done | send
echo ">> connection 2: 2 frames ended by a line feed"
printf '%s\n%s\n' "$LF1" "$LF2" | send
echo ">> connection 3: 2 messages of ESET Cloud Office Security, ended by a line feed"
printf '%s\n%s\n' "$EC1" "$EC2" | send
echo ">> connection 4: 3 octet-counted frames, audit entries of client tasks (a run before its task's creation, a run of an unknown task)"
for m in "$TK1" "$TK2" "$TK3"; do printf '%d %s' "${#m}" "$m"; done | send
cat <<'EOT'
>> sent. Expected on the appliance (esetlog status, esetlog tail) and as alerts on the Wazuh manager:
   Threat_Event (EICAR, Syslog and BSD envelope)   rule 100516     FirewallAggregated_Event   rule 100520
   HipsAggregated_Event                            rule 100530     Audit_Event (twice)        rule 100580
   FilteredWebsites_Event                          rule 100540     ESET Inspect Alert         rule 100563
   BlockedFiles_Event                              rule 100550     Incident_Event (new)       rule 100571
   HEARTBEAT (three)                               rule 100602     plain text                 rule 100604
   shortened event, type first                     rule 100562 (collector_truncated: yes)
   shortened event, type last                      rule 100603     JSON without an event type rule 100600
   CEF event                                       rule 100609     LEEF event                 rule 100609
   ESET PROTECT test message                       rule 100508
   ESET Cloud Office Security test message         rule 100632     ECOS audit message         rule 100636
   client task created (Product activation)        rule 100709     its two runs (audit)       rule 100580
   the run with the type the appliance learned     rule 100750 (task_type_source: learned)
   the run of the task never seen created          rule 100741 (task_type_source: unknown, after 5 minutes)
EOT
