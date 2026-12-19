#!/bin/sh
# tests/seen/run.sh - what ESET sends, by sender and by event type (rootfs/usr/local/lib/esetlog/seen.sh): the summary
# built from an audit log and a heartbeat log made up in a directory of their own (rotated copies, lines added, a line
# still being written, rotations), what the state report and esetlog status take from it, and what the self-check
# finds silent, on summaries written as tables. Needs no root, only what the appliance has (awk, gzip, GNU date and
# stat):   sh tests/seen/run.sh
set -u
SRC="$(cd "$(dirname "$0")/../.." && pwd)"
. "$SRC/rootfs/usr/local/lib/esetlog/seen.sh"
W=$(mktemp -d) || exit 2
# readable for the receiver's account: run as root where the account esetlog exists (as after the tests that
# install the appliance's files), the library reads the store with its rights
chmod 755 "$W"
trap 'rm -rf -- "${W:?}"' EXIT
ESETLOG_SEEN=$W/seen; ESETLOG_SEEN_AUDIT=$W/eset-audit.log; ESETLOG_SEEN_BEAT=$W/heartbeat.log
ESET_SYSLOG_SOURCES="20.170.86.116 4.184.232.0/24"; ECOS_SOURCES="51.144.165.221"; TEST_SOURCES="198.51.100.50"
P1=20.170.86.116; P2=4.184.232.133; EC=51.144.165.221; TS=198.51.100.50; OT=203.0.113.9
cases=0; fails=0
check(){ # check <what> <expected> <got>
  cases=$((cases + 1))
  if [ "$2" = "$3" ]; then echo "  ok   $1: $3"; else echo "  FAIL $1: $3 (expected $2)"; fails=$((fails + 1)); fi
}
iso(){ date -u -d "@$1" +%Y-%m-%dT%H:%M:%S.123456+00:00; }                       # iso <epoch>: as rsyslog writes it
isoz(){ date -u -d "@$1" +%Y-%m-%dT%H:%M:%SZ; }                                  # isoz <epoch>: as the report gives it
ev(){ printf '%s peer=%s tenant=t-1 status=%s bytes=120 type=%s host=pc-1 sev=Warning\n' "$(iso "$1")" "$2" "${4:-ok}" "$3"; }   # ev <epoch> <peer> <type> [status]
hb(){ printf '%s peer=%s tenant=t-1 HEARTBEAT\n' "$(iso "$1")" "$2"; }           # hb <epoch> <peer>
field(){ awk -v k="$1 $2 $3" -v n="$4" '$1 " " $2 " " $3 == k { print $n }' "$ESETLOG_SEEN"; }   # field <kind> <sender> <type> <n>

# the time: not within the last minute of an hour, so that the last full hour stays the same while the test runs
while [ "$(date -u +%M)" = 59 ]; do sleep 5; done
NOW=$(date +%s); LH=$(( NOW / 3600 * 3600 - 3600 )); DL=$(( LH / 86400 ))   # the last full hour, its day
noon(){ echo $(( ($1) * 86400 + 43200 )); }                                      # noon <day>: its noon

echo "== the first run: the rotated copies first, oldest first"
# Audit_Event of ESET PROTECT on the 7 days before the last full hour's day (at noon, from both of its addresses) and
# three times in that hour; Threat_Event two days apart; scanResultLog of ESET Cloud Office Security the day before
# and in that hour; a test source, an address in no list, the appliance's own object; ESET PROTECT's heartbeats
for d in 7 6 5; do ev "$(noon $(( DL - d )))" "$P1" Audit_Event; done | gzip > "$ESETLOG_SEEN_AUDIT.2.gz"
{ for d in 4 3 2; do ev "$(noon $(( DL - d )))" "$P2" Audit_Event; done; ev "$(noon $(( DL - 3 )))" "$P1" Threat_Event; } > "$ESETLOG_SEEN_AUDIT.1"
{ ev "$(noon $(( DL - 1 )))" "$P1" Audit_Event; ev "$(noon $(( DL - 1 )))" "$P1" Threat_Event; ev "$(noon $(( DL - 1 )))" "$EC" scanResultLog
  ev $(( LH + 600 )) "$P1" Audit_Event; ev $(( LH + 610 )) "$P2" Audit_Event; ev $(( LH + 620 )) "$P1" Audit_Event
  ev $(( LH + 700 )) "$P1" "" unparsed; ev $(( LH + 900 )) "$EC" scanResultLog; ev $(( LH + 950 )) "$TS" Threat_Event
  ev $(( LH + 960 )) "$OT" Threat_Event; ev $(( LH + 970 )) 127.0.0.1 ""; } > "$ESETLOG_SEEN_AUDIT"
{ hb $(( LH + 60 )) "$P1"; hb $(( LH + 120 )) "$P2"; } > "$ESETLOG_SEEN_BEAT"
seen_update; check "the summary is kept" 0 $?
check "the senders: ESET PROTECT (both addresses), ESET Cloud Office Security, a test source, another address" \
  "ecos other protect test" "$(awk '$1 == "ev" && $3 == "-" { print $2 }' "$ESETLOG_SEEN" | tr '\n' ' ' | sed 's/ $//')"
check "the appliance's own object is not counted" "" "$(awk '$2 == "local" || $2 == ""' "$ESETLOG_SEEN")"
check "Audit_Event of ESET PROTECT: the last time, on 8 days in a row, 3 in its hour" "$(( LH + 620 )) 8 $(( LH / 3600 )) 3" \
  "$(field ev protect Audit_Event 4) $(field ev protect Audit_Event 5) $(field ev protect Audit_Event 6) $(field ev protect Audit_Event 7)"
check "Threat_Event of ESET PROTECT: two days apart, so 1 day in a row" "1" "$(field ev protect Threat_Event 5)"
check "the hour before the last one of Audit_Event: the day before at noon, 1" "$(( $(noon $(( DL - 1 ))) / 3600 )) 1" \
  "$(field ev protect Audit_Event 8) $(field ev protect Audit_Event 9)"
check "ESET PROTECT as a whole: its last message, 4 in the last full hour" "$(( LH + 700 )) 4" "$(field ev protect - 4) $(field ev protect - 7)"
check "the message without a type counts for its sender only" "" "$(awk '$1 == "ev" && $2 == "protect" && $3 == ""' "$ESETLOG_SEEN")"
check "heartbeats: ESET PROTECT's last one (both addresses), none of ESET Cloud Office Security" "$(( LH + 120 )) 2 -" \
  "$(seen_last hb protect) $(field hb protect - 7) $(e=$(seen_last hb ecos); echo "${e:--}")"
check "how far each log was read: its inode, its size" \
  "$(stat -c '%i %s' "$ESETLOG_SEEN_AUDIT") $(stat -c '%i %s' "$ESETLOG_SEEN_BEAT")" \
  "$(awk '$1 == "pos" && $2 == "audit" { print $3, $4 }' "$ESETLOG_SEEN") $(awk '$1 == "pos" && $2 == "beat" { print $3, $4 }' "$ESETLOG_SEEN")"

echo "== the state report and esetlog status"
seen_report "" "$NOW"
check "the last event and heartbeat of each ESET service" "$(( LH + 700 )) $(( LH + 120 )) $(( LH + 900 )) -1" \
  "$SN_protect_event $SN_protect_beat $SN_ecos_event $SN_ecos_beat"
check "the senders of the last full hour" "protect:4 ecos:1 test:1 other:1" "$SN_senders_hour"
check "the event types of the last full hour (of the ESET services only)" "Audit_Event:3 scanResultLog:1" "$SN_types_hour"
check "the last event of each type" "Audit_Event:$(isoz $(( LH + 620 ))) Threat_Event:$(isoz "$(noon $(( DL - 1 )))") scanResultLog:$(isoz $(( LH + 900 )))" "$SN_types_last"
check "the types that came every day" "Audit_Event" "$SN_types_daily"
sum=$(cksum < "$ESETLOG_SEEN"); ev $(( LH + 630 )) "$P1" Audit_Event >> "$ESETLOG_SEEN_AUDIT"; seen_report "" "$NOW"
check "what the log gained since counts in the report" "Audit_Event:4 scanResultLog:1" "$SN_types_hour"
check "  and the report writes nothing" "$sum" "$(cksum < "$ESETLOG_SEEN")"
seen_report "" $(( NOW + 3 * 3600 ))
check "three hours later nothing is in the last full hour" "||" "$SN_senders_hour|$SN_types_hour|"

echo "== what the logs gain: read once"
seen_update
check "the line added: counted once, with the three of the hour" "$(( LH + 630 )) 4" "$(field ev protect Audit_Event 4) $(field ev protect Audit_Event 7)"
seen_update
check "nothing added: nothing changes" "$(( LH + 630 )) 4" "$(field ev protect Audit_Event 4) $(field ev protect Audit_Event 7)"
part="$(iso $(( LH + 640 ))) peer=$P1 tenant=t-1 status=ok bytes=120 type=Partial_Event"
printf '%s' "$part" >> "$ESETLOG_SEEN_AUDIT"; seen_update
check "a line still being written is not read" ":$(( $(stat -c %s "$ESETLOG_SEEN_AUDIT") - ${#part} ))" \
  "$(field ev protect Partial_Event 4):$(awk '$1 == "pos" && $2 == "audit" { print $4 }' "$ESETLOG_SEEN")"
printf ' host=pc-1 sev=Warning\n' >> "$ESETLOG_SEEN_AUDIT"; seen_update
check "  once complete it is, whole" "$(( LH + 640 )) 1" "$(field ev protect Partial_Event 4) $(field ev protect Partial_Event 7)"

echo "== rotations"
mv "$ESETLOG_SEEN_AUDIT" "$ESETLOG_SEEN_AUDIT.1"; ev $(( LH + 650 )) "$P1" Rest_Event >> "$ESETLOG_SEEN_AUDIT.1"
ev $(( LH + 660 )) "$P1" New_Event > "$ESETLOG_SEEN_AUDIT"; seen_update
check "rotated: the rest of the copy (written before the receiver took the new file), then the new file" \
  "$(( LH + 650 )) $(( LH + 660 ))" "$(field ev protect Rest_Event 4) $(field ev protect New_Event 4)"
mv "$ESETLOG_SEEN_AUDIT" "$ESETLOG_SEEN_AUDIT.2"; ev $(( LH + 670 )) "$P1" Gone_Event >> "$ESETLOG_SEEN_AUDIT.2"; rm -f "$ESETLOG_SEEN_AUDIT.1"
ev $(( LH + 680 )) "$P1" Later_Event > "$ESETLOG_SEEN_AUDIT"; seen_update
check "rotated twice: what the lost file gained is not read, the new file is" ":$(( LH + 680 ))" \
  "$(field ev protect Gone_Event 4):$(field ev protect Later_Event 4)"
check "the heartbeat log, unchanged meanwhile, is not read again" "2" "$(field hb protect - 7)"

echo "== limits"
i=0
while [ "$i" -lt 70 ]; do ev $(( LH + 700 + i )) "$P1" "Type_$i"; i=$((i + 1)); done >> "$ESETLOG_SEEN_AUDIT"
ev $(( LH + 800 )) "$P1" 'bad:type' >> "$ESETLOG_SEEN_AUDIT"; seen_update
check "a sender keeps at most 64 types, the rest are counted as (more)" "64 1" \
  "$(awk '$1 == "ev" && $2 == "protect" && $3 != "-" && $3 !~ /^[(]/' "$ESETLOG_SEEN" | wc -l | tr -d ' ') $(awk '$3 == "(more)"' "$ESETLOG_SEEN" | wc -l | tr -d ' ')"
check "a type that is not a name is counted as (more) as well, past the limit" "" "$(field ev protect bad:type 4)"
printf 'ev protect Old_Event %s 3 1 1 -1 0\n' $(( NOW - 40 * 86400 )) >> "$ESETLOG_SEEN"; seen_update
check "an entry not seen for 35 days is dropped" "" "$(field ev protect Old_Event 4)"

echo "== silence: what came every day and is silent (the self-check)"
V=$W/view; H=$(( NOW / 3600 ))
cat > "$V" <<EOF
pos audit 1 0
pos beat 1 0
ev protect - $(( NOW - 3600 )) 9 $H 1 -1 0
ev protect Audit_Event $(( NOW - 50 * 3600 )) 8 1 1 -1 0
ev protect Threat_Event $(( NOW - 50 * 3600 )) 3 1 1 -1 0
ev protect FirewallAggregated_Event $(( NOW - 8 * 86400 )) 9 1 1 -1 0
ev protect (more) $(( NOW - 50 * 3600 )) 9 1 1 -1 0
ev ecos - $(( NOW - 60 * 3600 )) 10 1 1 -1 0
ev ecos scanResultLog $(( NOW - 60 * 3600 )) 10 1 1 -1 0
ev test - $(( NOW - 50 * 3600 )) 9 1 1 -1 0
hb protect - $(( NOW - 60 )) 9 $H 30 -1 0
EOF
check "silent for 48 hours: a type and a whole service, whose types are not listed; not: a type that did not come every day, one silent for more than 7 days, (more), a test source" \
  "ecos - $(( NOW - 60 * 3600 ))|protect Audit_Event $(( NOW - 50 * 3600 ))" "$(seen_silent "$NOW" 0 172800 "$V" | tr '\n' '|' | sed 's/|$//')"
check "an HA node active for an hour: counted from then, nothing is silent yet" "" "$(seen_silent "$NOW" $(( NOW - 3600 )) 172800 "$V")"
check "ESET Cloud Office Security not configured: not watched" "protect Audit_Event $(( NOW - 50 * 3600 ))" \
  "$(ECOS_SOURCES=""; seen_silent "$NOW" 0 172800 "$V")"
seen_report "$V" "$NOW"
check "the types that came every day, in the report: within 7 days of their last event" "Audit_Event scanResultLog" "$SN_types_daily"
check "seen_last of an entry that does not exist" "" "$(seen_last ev protect No_Event "$V")"

echo
if [ "$fails" = 0 ]; then echo "seen: $cases cases, all passed"; else echo "seen: $cases cases, $fails FAILED"; fi
[ "$fails" = 0 ]
