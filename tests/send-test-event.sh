#!/usr/bin/env bash
# send-test-event.sh - sends three messages over TLS the way ESET PROTECT does: RFC 5424 Syslog envelope in
# octet-counted frames (RFC 5425), APP-NAME ERAServer, payload a UTF-8 BOM followed by JSON
#   ./send-test-event.sh <host-or-ip> [port] [ca.pem] [sni-name] [event.json]
# The frames: an event with BOM, a HEARTBEAT (local7), an event without BOM.
# Without ca.pem the chain is not verified (transport test only). The appliance firewall must allow the sender
# (TEST_SOURCES or ESET_SYSLOG_SOURCES in config.env).
set -euo pipefail
export LC_ALL=C                       # byte lengths (the BOM is 3 bytes)
HOST="${1:?host}"; PORT="${2:-6514}"; CA="${3:-}"; SNI="${4:-$HOST}"
JSONFILE="${5:-$(dirname "$0")/event-sample.json}"
BOM=$'\xEF\xBB\xBF'
TS="$(date -u +%Y-%m-%dT%H:%M:%S.000Z)"
JSON="$(tr -d '\r\n' < "$JSONFILE")"
M1="<15>1 ${TS} 00000000-0000-4000-8000-000000000001 ERAServer 74 - - ${BOM}${JSON}"
M2="<190>1 ${TS} - ERAServer 74 - - ${BOM}HEARTBEAT"
M3="<14>1 ${TS} 00000000-0000-4000-8000-000000000001 ERAServer 74 - - ${JSON}"
OPTS=(-connect "${HOST}:${PORT}" -servername "$SNI" -quiet -no_ign_eof)
if [[ -n "$CA" ]]; then                       # verify the chain AND the identity, the way ESET does
  OPTS+=(-CAfile "$CA" -verify_return_error)
  if [[ "$SNI" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then OPTS+=(-verify_ip "$SNI"); else OPTS+=(-verify_hostname "$SNI"); fi
fi
echo ">> sending 3 frames (event with BOM, HEARTBEAT, event without BOM) to ${HOST}:${PORT}, SNI ${SNI}"
# the status of openssl decides (grep prints nothing on a quiet success and would fail the pipeline otherwise)
set +e
{ printf '%d %s' "${#M1}" "$M1"; printf '%d %s' "${#M2}" "$M2"; printf '%d %s' "${#M3}" "$M3"; } \
  | openssl s_client "${OPTS[@]}" 2>&1 | grep -vE '^(depth=|verify |Connecting|DONE)'
rc=${PIPESTATUS[1]}
set -e
if [[ $rc -ne 0 ]]; then echo ">> FAILED: openssl exit status $rc (connection refused, firewall, or certificate verification)"; exit "$rc"; fi
echo ">> sent. On the appliance: esetlog status / esetlog tail (hourly file eset-YYYYMMDD-HH.json, UTC)"
