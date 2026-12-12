#!/bin/sh
# shellcheck disable=SC2086  # $H: the four buffer and connection limits of decide_hold, one word each
# tests/decide/run.sh - the delivery guard's decisions (rootfs/usr/local/lib/esetlog/delivery/decide.sh): every word
# of every decide_ function from the inputs that lead to it. The functions read only their arguments, so this runs
# anywhere, without root and without an agent:   sh tests/decide/run.sh
set -u
SRC="$(cd "$(dirname "$0")/../.." && pwd)"
. "$SRC/rootfs/usr/local/lib/esetlog/delivery/decide.sh"
cases=0; fails=0
t(){ # t <expected word> <function> <arguments...>
  _want=$1; shift; cases=$((cases + 1)); DECISION=""
  "$@"
  if [ "$DECISION" = "$_want" ]; then echo "  ok   $* -> $_want"
  else echo "  FAIL $* -> $DECISION (expected $_want)"; fails=$((fails + 1)); fi
}

echo "== the feed file"
t ok      decide_feed_file 1 0 on
t new     decide_feed_file 0 0 on
t rewind  decide_feed_file 0 100 on
t new     decide_feed_file 0 100 off

echo "== what may have been lost"
t restarted decide_stopping 100 200 "" 5
t stale     decide_stopping 100 100 "" 700
t stale     decide_stopping 100 "" 300 700
t wait      decide_stopping 100 "" "" 700
t wait      decide_stopping 100 100 "" 5
t same      decide_procs "1 2" 1 2
t first     decide_procs "" 1 2
t changed   decide_procs "1 2" 1 3
t same      decide_procs "1 2" "" 3
t first     decide_conn "" 1 "a-b"
t same      decide_conn "1|a-b" 1 "a-b"
t replaced  decide_conn "1|a-b" 1 "c-b"
t first     decide_conn "2|a-b" 1 "a-b"
t none      decide_conn "1|a-b" 1 "a-b,c-d"
t none      decide_conn "1|a-b" "" "a-b"
t none      decide_drops 0 5 10 1 10
t none      decide_drops 1 "" 10 1 10
t dropped   decide_drops 1 5 10 1 10
t note      decide_drops 1 1 10 1 10
t note      decide_drops 1 5 11 1 10
t note      decide_drops 1 5 "" "" 10
t note      decide_drops 1 5 10 x 10
t full      decide_buffer_full 1 100 95
t room      decide_buffer_full 1 10 95
t room      decide_buffer_full 0 100 95
t skipped   decide_skipped 1 500 500 10 100 90 95 8
t fine      decide_skipped 1 500 500 10 100 90 95 10
t fine      decide_skipped 1 500 500 10 100 97 99 8
t fine      decide_skipped 1 500 500 10 100 90 91 8
t fine      decide_skipped 0 500 500 10 100 90 95 8
t fine      decide_skipped 1 400 500 10 100 90 95 8
t fine      decide_skipped 1 500 500 10 100 90 95 ""
t fine      decide_skipped 1 0 0 0 100 90 95 0
t no        decide_rewind 0 on 100 0 30
t no        decide_rewind 1 off 100 0 30
t rewind    decide_rewind 1 on 100 50 30
t wait      decide_rewind 1 on 100 80 30

echo "== holding back (mode answering reader stopping held why since-start start-gets state buffer sendq"
echo "   buffer-low buffer-high sendq-low sendq-high mark mark-age mark-min drain-max)"
H="1000 8000 65536 262144"
t off-resume    decide_hold off 0 1 0 1 outage 0 30 1 0 "" $H 0 0 8 900
t off           decide_hold off 0 1 0 0 "" 0 30 1 0 "" $H 0 0 8 900
t idle          decide_hold on 0 0 0 0 "" 0 30 1 0 "" $H 0 0 8 900
t idle          decide_hold on 0 1 1 0 "" 0 30 1 0 "" $H 0 0 8 900
t grace         decide_hold on 0 1 0 0 "" 5 30 1 0 "" $H 0 0 8 900
t outage        decide_hold on 0 1 0 0 "" 40 30 1 0 "" $H 0 0 8 900
t outage        decide_hold on 0 1 0 1 buffer 40 30 1 0 "" $H 0 0 8 900
t outage-wait   decide_hold on 0 1 0 1 outage 40 30 1 0 "" $H 0 0 8 900
t outage-wait   decide_hold on 0 1 0 1 outage 5 30 1 0 "" $H 0 0 8 900
t buffer-resume decide_hold on 1 1 0 1 buffer 0 30 1 500 "" $H 0 0 8 900
t buffer-wait   decide_hold on 1 1 0 1 buffer 0 30 1 5000 "" $H 0 0 8 900
t buffer-resume decide_hold on 1 1 0 1 buffer 0 30 0 "" 1000 $H 0 0 8 900
t buffer-resume decide_hold on 1 1 0 1 buffer 0 30 0 "" "" $H 0 0 8 900
t buffer-wait   decide_hold on 1 1 0 1 buffer 0 30 0 "" 100000 $H 0 0 8 900
t mark          decide_hold on 1 1 0 1 outage 0 30 1 0 "" $H 0 0 8 900
t resume        decide_hold on 1 1 0 1 outage 0 30 1 0 "" $H 1 10 8 900
t mark-wait     decide_hold on 1 1 0 1 outage 0 30 1 5 "" $H 1 10 8 900
t resume        decide_hold on 1 1 0 1 outage 0 30 1 5 "" $H 1 901 8 900
t mark-wait     decide_hold on 1 1 0 1 outage 0 30 1 0 "" $H 1 5 8 900
t mark-wait     decide_hold on 1 1 0 1 outage 0 30 0 "" "" $H 1 10 8 900
t resume        decide_hold on 1 1 0 1 outage 0 30 0 "" 0 $H 1 10 8 900
t buffer-state  decide_hold on 1 1 0 0 "" 0 30 1 9000 "" $H 0 0 8 900
t buffer-conn   decide_hold on 1 1 0 0 "" 0 30 0 "" 300000 $H 0 0 8 900
t none          decide_hold on 1 1 0 0 "" 0 30 0 "" "" $H 0 0 8 900
t none          decide_hold on 1 1 0 0 "" 0 30 1 100 "" $H 0 0 8 900

echo "== the way to the manager and the next dose"
t ok        decide_flow 1 1 0 0 ""
t ok        decide_flow 1 1 0 0 0
t no        decide_flow 1 1 0 0 5
t no        decide_flow 0 1 0 0 ""
t no        decide_flow 1 0 0 0 ""
t no        decide_flow 1 1 1 0 ""
t no        decide_flow 1 1 0 1 ""
t dose      decide_feed 1 1 0 on 1 0 0 10 100
t rotate    decide_feed 1 1 0 on 1 0 0 100 100
t dose      decide_feed 1 1 0 off 0 1 1 10 100
t none      decide_feed 1 0 0 on 1 0 0 10 100
t none      decide_feed 0 1 0 on 1 0 0 10 100
t none      decide_feed 1 1 1 on 1 0 0 10 100
t none      decide_feed 1 1 0 on 1 1 0 10 100
t none      decide_feed 1 1 0 on 0 0 0 10 100
t none      decide_feed 1 1 0 on 1 0 1 10 100

echo "== slower checks and the next look"
t unopened  decide_repair 0 70 70 60 0 0 1 0 120
t none      decide_repair 0 70 30 60 0 0 1 0 120
t none      decide_repair 0 30 0 60 0 0 1 0 120
t unread    decide_repair 1 0 0 60 0 10 1 130 120
t none      decide_repair 1 0 0 60 1 10 1 130 120
t none      decide_repair 1 0 0 60 0 10 0 130 120
t none      decide_repair 1 0 0 60 0 0 1 130 120
t none      decide_repair 1 0 0 60 0 10 1 100 120
t quiet-if-confirmed decide_quiet 1 1 0 0 0 on
t quiet     decide_quiet 1 1 0 0 0 off
t busy      decide_quiet 0 1 0 0 0 on
t busy      decide_quiet 1 0 0 0 0 on
t busy      decide_quiet 1 1 1 0 0 on
t busy      decide_quiet 1 1 0 1 0 on
t busy      decide_quiet 1 1 0 0 1 on

echo
if [ "$fails" = 0 ]; then echo "decide: $cases cases, all passed"; else echo "decide: $cases cases, $fails FAILED"; fi
[ "$fails" = 0 ]
