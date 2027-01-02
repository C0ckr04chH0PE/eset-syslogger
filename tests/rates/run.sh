#!/bin/sh
# shellcheck disable=SC2154,SC2034  # the RP_ names come from rates_report (delivery.sh), RETENTION_DAYS goes to it
# tests/rates/run.sh - how fast events are written, fed and confirmed (rootfs/usr/local/lib/esetlog/delivery/rates.sh):
# the samples the guard takes once a minute, on event files and fed and confirmed positions made up in a directory of
# their own, and what follows from rates for what waits, as a table; then when the state report says the store
# reaches its limit, with the retention. Needs no root and no agent, only what the appliance has (GNU find, jq,
# awk):   sh tests/rates/run.sh
set -u
SRC="$(cd "$(dirname "$0")/../.." && pwd)"
ESETLOG_LIB="$SRC/rootfs/usr/local/lib/esetlog"
. "$ESETLOG_LIB/delivery.sh"
W=$(mktemp -d) || exit 2
trap 'rm -rf -- "${W:?}"' EXIT
ESETLOG_EVENTS=$W/eset; ESETLOG_FED=$W/fed; ESETLOG_DELIVERED=$W/delivered.json
ESETLOG_RATES=$W/rates; ESETLOG_RATES_LAST=$W/rates-last; ESETLOG_FEED_CAP=$W/feed-capacity
mkdir -p "$ESETLOG_EVENTS"
E1=$ESETLOG_EVENTS/eset-20261216-10.json; E2=$ESETLOG_EVENTS/eset-20261216-11.json; E3=$ESETLOG_EVENTS/eset-20261216-12.json
cases=0; fails=0
check(){ # check <what> <expected> <got>
  cases=$((cases + 1))
  if [ "$2" = "$3" ]; then echo "  ok   $1: $3"; else echo "  FAIL $1: $3 (expected $2)"; fails=$((fails + 1)); fi
}
grow(){ head -c "$2" /dev/zero >> "$1"; }           # grow <file> <bytes>
ino(){ stat -c %i "$1"; }
fed(){ # fed "<offset> <file>" ...: the fed positions
  : > "$ESETLOG_FED"; for _f in "$@"; do echo "${_f% *} $(ino "${_f#* }") ${_f#* }" >> "$ESETLOG_FED"; done
}
confirmed(){ # confirmed <offset> <file>: the confirmed position of one file
  jq -cn --arg p "$2" --argjson o "$1" --argjson i "$(ino "$2")" '{time: "2026-12-16T10:00:00Z", files: [{path: $p, offset: $o, ino: $i}]}' \
    > "$ESETLOG_DELIVERED"
}
last(){ tail -n 1 "$ESETLOG_RATES" 2>/dev/null; }    # the newest sample
lines(){ if [ -s "$ESETLOG_RATES" ]; then grep -c . "$ESETLOG_RATES"; else echo 0; fi; }   # samples kept

echo "== samples"
grow "$E1" 1000; : > "$E2"; fed "600 $E1"; confirmed 400 "$E1"
rates_sample 0 1000
check "the first sample only notes the positions" 0 "$(lines)"
check "  and what waits then" "t 1000 400 0" "$(head -n 1 "$ESETLOG_RATES_LAST")"
grow "$E1" 500; grow "$E2" 300; fed "1500 $E1" "100 $E2"; confirmed 1200 "$E1"
rates_sample 0 1060
check "a minute later: written, fed (a file new in the list counts whole), confirmed, not fed" "1060 60 800 1000 800 200 0 0" "$(last)"
rates_sample 0 1080
check "20 s later no sample" 1 "$(lines)"
fed "1200 $E1" "0 $E2"
rates_sample 0 1120
check "fed again from the confirmed positions: nothing counts as fed" "1120 60 0 0 0 600 0 0" "$(last)"
grow "$E3" 3145728; fed "1500 $E1" "300 $E2" "0 $E3"
rates_sample 0 1500
check "after more than three gaps only the positions" 2 "$(lines)"
fed "1500 $E1" "300 $E2" "1048576 $E3"
rates_sample 0 1560
check "a minute with a backlog all along: busy" "1560 60 0 1048576 0 2097152 0 1" "$(last)"
check "  the feed's speed" "17476 1560" "$(rates_cap)"
check "the rates over the last samples, bytes a second" "4 5831 4" "$(rates_now 5 1560)"
check "  none when the newest sample is old" "-1 -1 -1" "$(rates_now 5 2000)"
fed "1500 $E1" "300 $E2" "2097152 $E3"
rates_sample 1 1620
check "feeding held back now: not busy" "1620 60 0 1048576 0 1048576 1 0" "$(last)"
check "  the speed stays the fastest busy minute" "17476 1560" "$(rates_cap)"
echo "17476 1560 x" > "$ESETLOG_FEED_CAP"
check "a damaged speed file: not known" "-1 0" "$(rates_cap)"
rm -f "$ESETLOG_FEED_CAP"
check "no speed file: not known" "-1 0" "$(rates_cap)"
for i in $(seq 1 70); do echo "$(( 2000 + i * 60 )) 60 1 1 1 0 0 0" >> "$ESETLOG_RATES"; done
grow "$E2" 10; rates_sample 0 1680
check "the last 60 samples are kept" 60 "$(lines)"

echo "== what follows for what waits: <not fed> <written/s> <fed/s> <speed/s> <held> <room> -> <catch up s> <limit s> <word>"
M10=10485760
p(){ _want=$1; shift; check "rates_predict $*" "$_want" "$(rates_predict "$@")"; }
p "0 -1 yes"       0      100000 100000 -1     0 6000000
p "0 -1 yes"       500000 100000 100000 -1     0 6000000
p "53 -1 yes"      $M10   100000 0      300000 0 6000000
p "70 -1 yes"      $M10   100000 250000 -1     0 6000000
p "-1 20 no"       $M10   300000 200000 200000 0 6000000
p "-1 0 no"        $M10   300000 200000 200000 0 0
p "53 60 held"     $M10   100000 0      300000 1 6000000
p "0 60 held"      0      100000 0      300000 1 6000000
p "-1 60 held"     $M10   100000 0      -1     1 6000000
p "-1 -1 unknown"  $M10   100000 -1     -1     0 6000000
p "-1 -1 unknown"  $M10   -1     -1     300000 0 6000000

echo "== what the state report says (rates_report): when the store reaches its limit, or the retention comes first"
# one event file, fed and not confirmed; 10 bytes a second written in the last minute, nothing fed or confirmed
rm -f "$ESETLOG_EVENTS"/* "$ESETLOG_DELIVERED" "$ESETLOG_FEED_CAP"; grow "$E1" 1000; fed "1000 $E1"; RETENTION_DAYS=7
rates_at(){ echo "$(date +%s) 60 600 $1 $1 0 $2 0" > "$ESETLOG_RATES"; }   # rates_at <fed and confirmed> <held>
within(){ # within <n> <lo> <hi>: "<lo> to <hi>" when n is within, else n
  if [ "$1" -ge "$2" ] && [ "$1" -le "$3" ]; then echo "$2 to $3"; else echo "$1"; fi; }
rates_at 0 1; touch -d "@$(( $(date +%s) - 6 * 86400 ))" "$E1"; rates_report 1 20 100
check "held back, the store's limit 24 days away, the waiting file 6 days old: the retention's day comes first" \
  "held 86000 to 86400" "$RP_word $(within "$RP_limit" 86000 86400)"
touch "$E1"; rates_report 1 20 100
check "  the waiting file new: the retention's 7 days" "held 604000 to 604800" \
  "$RP_word $(within "$RP_limit" 604000 604800)"
rates_report 1 1 100
check "  a store's limit of 1 MB: about 1.2 days, before the retention" "held 104757" "$RP_word $RP_limit"
RETENTION_DAYS=x; touch -d "@$(( $(date +%s) - 6 * 86400 ))" "$E1"; rates_report 1 20 100
check "  RETENTION_DAYS not a number: 7 days, as the retention takes it" "held 86000 to 86400" \
  "$RP_word $(within "$RP_limit" 86000 86400)"
RETENTION_DAYS=7; rates_at 6000 0; rates_report 0 20 100
check "  feeding on and catching up: no limit, the retention changes nothing" "yes -1" "$RP_word $RP_limit"

echo
if [ "$fails" = 0 ]; then echo "rates: all $cases cases passed"; exit 0; fi
echo "rates: $fails of $cases cases FAILED"; exit 1
