#!/usr/bin/env bash
# shellcheck disable=SC2154  # the S_, R_, L_, D_ and FR_ names come from delivery.sh (sourced by libs)
# tests/agent-contract/inside.sh - the steps of tests/agent-contract/run.sh inside the agent's container
#   inside.sh setup <manager address> <agent version> <agent name> <enrollment password>
#   inside.sh start | read <tag> <from> <to> | confirmed | cut <tag> | state <tag> | crash <tag> |
#             restart-outside <tag> | outage-start | outage-end | backlog <tag> <lines> | drops-start | drops-end |
#             change <version> <tag> | final
# Runs the appliance's own scripts unchanged (esetlog-agent-prestart and -prestop, esetlog-watchdog, the libraries)
# with stand-ins for logger (a file) and systemctl (the agent's unit: its hooks and the agent's control script, as
# systemd runs them). Lines of the test event file carry an id ("contract-<name>-<tag>-<n>") the manager's archive is
# searched for.
set -uo pipefail
SRC=/src
E=/var/log/eset/eset-20990101-00.json      # the test's event file
MSG=/tmp/contract.messages                  # what the appliance's scripts log
BIN=/tmp/contract-bin
export PATH="$BIN:$PATH" TZ=UTC
fails=0
pass(){ echo "  ok   $*"; }
bad(){ echo "  FAIL $*"; fails=$((fails + 1)); }
info(){ echo "  info $*"; }
libs(){ . /usr/local/lib/esetlog/outage.sh; . /usr/local/lib/esetlog/delivery.sh; . /usr/local/lib/esetlog/guard.sh; }
name(){ cat /tmp/contract.name; }
ctl(){ local c; for c in /var/ossec/bin/wazuh-control /var/ossec/bin/ossec-control; do [ -x "$c" ] && { "$c" "$@"; return; }; done; return 1; }
lines(){ # lines <file> <tag> <from> <to>: test events, the id first (the manager's archive is searched for it)
  local i; for i in $(seq "$3" "$4"); do printf '{"id":"contract-%s-%s-%05d","event_type":"ContractTest","n":%d,"pad":"%s"}\n' "$(name)" "$2" "$i" "$i" "$(printf '%040d' "$i")"; done >> "$1"
}
wait_for(){ # wait_for <seconds> <command...>: true once the command is
  local n=$1 i; shift
  for i in $(seq 1 "$n"); do "$@" && return 0; sleep 1; done; return 1
}
connected(){ libs; agent_link; agent_state_read || true; [ "$S_status" = connected ] || [ -n "$L_conn" ]; }
fed_all(){ libs; feed_dose; [ "$(unfed)" = "0 0" ] && feed_reader && [ "$(fd_pos "$FR_pid" "$FR_fd")" = "$D_bytes" ]; }
confirmed_all(){ libs; [ "$(unfed)" = "0 0" ] && all_confirmed; }
paused(){ [ "$(cat /run/esetlog/pause-reason 2>/dev/null)" = outage ] && [ -f /run/esetlog/feed-paused ]; }
watchdog_start(){ nohup /usr/local/sbin/esetlog-watchdog --loop >> /tmp/contract.watchdog.out 2>&1 & echo $! > /tmp/contract.watchdog.pid; }
started(){ [ "$(cat /tmp/contract.started 2>/dev/null | wc -l)" -gt "$1" ]; }
unit_restart(){ # the unit's restart (the systemctl stand-in), waited for until the agent runs and is connected again
  local n; n=$(cat /tmp/contract.started 2>/dev/null | wc -l)
  systemctl restart wazuh-agent
  wait_for 200 started "$n" && wait_for 120 connected
}
agent_start(){ /usr/local/sbin/esetlog-agent-prestart && ctl start >/dev/null 2>&1; echo "$(date -u +%T) started" >> /tmp/contract.started; }

case "${1:-}" in
  setup)
    mgr=$2 ver=$3; echo "$4" > /tmp/contract.name
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq >/dev/null && apt-get install -y -qq --no-install-recommends ca-certificates gnupg jq procps iproute2 perl >/dev/null 2>&1 ||
      { echo "FAIL tools could not be installed"; exit 1; }
    # the agent from Wazuh's repository, verified with the key the appliance ships
    install -m 0644 "$SRC/rootfs/usr/local/lib/esetlog/wazuh.gpg" /usr/share/keyrings/wazuh.gpg
    echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list
    apt-get update -qq >/dev/null 2>&1 && apt-get install -y -qq "wazuh-agent=$ver" >/tmp/contract.apt 2>&1 ||
      { tail -n 5 /tmp/contract.apt; echo "FAIL wazuh-agent $ver could not be installed"; exit 1; }
    # the appliance's libraries, the scripts of its delivery guard and its agent configuration, for this version
    mkdir -p /usr/local/lib/esetlog /usr/local/sbin /etc/esetlog /var/log/eset /var/log/esetlog /var/lib/esetlog /run/esetlog "$BIN"
    cp "$SRC"/rootfs/usr/local/lib/esetlog/*.sh /usr/local/lib/esetlog/
    for d in "$SRC"/rootfs/usr/local/lib/esetlog/*/; do cp -r "$d" /usr/local/lib/esetlog/; done   # delivery/, ...
    for s in esetlog-watchdog esetlog-agent-prestart esetlog-agent-prestop esetlog-precreate; do install -m 0755 "$SRC/rootfs/usr/local/sbin/$s" /usr/local/sbin/; done
    cp "$SRC/rootfs/etc/esetlog/ossec.conf.tpl" /etc/esetlog/
    printf "WAZUH_MANAGER='%s'\nWAZUH_AGENT_NAME='%s'\nWAZUH_AGENT_GROUP='default'\n" "$mgr" "$4" > /etc/esetlog/config
    . /etc/esetlog/config; libs; . /usr/local/lib/esetlog/nodes.sh; . /usr/local/lib/esetlog/agentconf.sh
    agent_conf_write || { echo "FAIL the appliance's agent configuration could not be written"; exit 1; }
    printf '%s' "$5" > /var/ossec/etc/authd.pass; chown "root:$(agent_group)" /var/ossec/etc/authd.pass; chmod 0640 /var/ossec/etc/authd.pass
    # an agent before Wazuh 4.1 enrolls through agent-auth, as the appliance's first boot does it
    agent_enroll_old || { echo "FAIL the agent $(agent_version) could not enroll with agent-auth"; exit 1; }
    : > "$E"; chmod 0644 "$E"
    # the state reports' file is there before the agent's first start, as esetlog-precreate makes it at boot
    : > /var/log/esetlog/state.log; chmod 0640 /var/log/esetlog/state.log
    cat > "$BIN/logger" <<'EOF'
#!/bin/sh
t=logger; while [ $# -gt 0 ]; do case "$1" in -t) t=$2; shift 2 ;; -*) shift ;; *) break ;; esac; done
printf '%s %s: %s\n' "$(date -u +%T)" "$t" "$*" >> /tmp/contract.messages
EOF
    cat > "$BIN/systemctl" <<'EOF'
#!/bin/sh
# systemctl for the test: wazuh-agent is active while a process holds the agent's connection or a feed file; a restart
# runs the unit's hooks around the agent's control script as systemd would; every other unit is inactive
q=0; verb=""; unit=""
for a in "$@"; do case "$a" in -q|--quiet) q=1 ;; -*) ;; *) if [ -z "$verb" ]; then verb=$a; elif [ -z "$unit" ]; then unit=$a; fi ;; esac; done
ctl(){ for c in /var/ossec/bin/wazuh-control /var/ossec/bin/ossec-control; do [ -x "$c" ] && { "$c" "$@"; return; }; done; }
case "$verb:$unit" in
  is-active:wazuh-agent) if ctl status 2>/dev/null | grep -qE 'agentd is running'; then [ "$q" = 1 ] || echo active; exit 0; fi; [ "$q" = 1 ] || echo inactive; exit 3 ;;
  is-active:*) [ "$q" = 1 ] || echo inactive; exit 3 ;;
  show:wazuh-agent) exit 0 ;;
  restart:wazuh-agent)
    echo "$(date -u +%T) restart" >> /tmp/contract.restarts
    ( /usr/local/sbin/esetlog-agent-prestop; ctl stop
      /usr/local/sbin/esetlog-agent-prestart && ctl start
      echo "$(date -u +%T) started" >> /tmp/contract.started ) >> /tmp/contract.restart.log 2>&1 &
    exit 0 ;;
  *) exit 0 ;;
esac
EOF
    chmod 0755 "$BIN/logger" "$BIN/systemctl"
    echo "agent $(ctl info -v 2>/dev/null) installed, the appliance's configuration written" ;;

  start)
    libs
    agent_start || { bad "the agent did not start: $(tail -n 3 "$MSG"; grep -E 'ERROR|CRITICAL' /var/ossec/logs/ossec.log | tail -n 3)"; exit 1; }
    watchdog_start
    wait_for 120 connected && pass "the agent enrolled and connected ($(guard_version_note))" || { bad "the agent did not connect: $(grep -E 'ERROR|CRITICAL' /var/ossec/logs/ossec.log | tail -n 2)"; exit 1; }
    wait_for 60 feed_reader && pass "the agent's reader holds the feed file $(feed_current) open (process $FR_pid)" || bad "no process of the agent holds the feed file $(feed_current) open"
    sleep 30                                                           # the views are checked over several looks
    info "the guard goes by $(guard_views_note)"
    agent_link; [ -n "$L_conn" ] && pass "the agent's connection as the system shows it: $L_conn (last data from the node ${L_rcv:-?} ms ago)" || bad "no connection of the agent to a node on 1514 (ss)"
    q=$(agent_queue "$FR_pid" "$L_pid"); info "the local socket the reader sends to: ${q:-not found} bytes waiting"
    grep -E 'esetlog-(watchdog|agent):' "$MSG" | tail -n 4 | cut -c1-200 | sed 's/^/  info /' ;;

  read) # read <tag> <from> <to>: lines into the event file; true once they are fed and the reader has read them
    lines "$E" "$2" "$3" "$4"
    wait_for 90 fed_all && pass "lines $2-$3..$4: fed and read" || bad "lines $2-$3..$4: not fed and read within 90 s (unfed: $(libs; unfed))" ;;

  confirmed)
    libs
    wait_for 150 confirmed_all && pass "the manager confirmed everything fed ($(delivered_time))" || bad "no confirmation of everything fed within 150 s (unconfirmed: $(unconfirmed); views: $(guard_views_note))" ;;

  cut) # cut <tag>: an older event file whose writer stopped in the middle of its last line (the receiver killed while
    # it wrote): its lines are fed and the cut rest is passed over (the agent forwards only JSON objects and would not
    # count it), so the agent's reader passes over no line of the feed and nothing is fed again
    libs; C=/var/log/eset/eset-20981231-23.json; T=/var/log/eset/.contract-cut; n0=$(grep -c 'passed over lines' "$MSG")
    lines "$T" "$2" 1 40
    printf '{"id":"contract-%s-%s-cut","event_type":"ContractTest","detail":"cut by a po' "$(name)" "$2" >> "$T"
    chmod 0644 "$T"; touch -d '-3 minutes' "$T"; mv "$T" "$C"            # older than the test's event file, idle
    wait_for 120 fed_all && pass "lines $2-1..40 of a file cut in its last line: fed, the cut rest passed over" ||
      bad "the file cut in its last line is not fed to its end within 120 s (unfed: $(unfed))"
    grep -q "$C ends in a line without its end (its writer stopped there): passed over" "$MSG" &&
      pass "said: $(grep "$C ends in a line" "$MSG" | tail -n 1 | cut -c1-160)" ||
      bad "the cut rest was not said to be passed over"
    sleep 15                          # the reader rests at the end of the feed: the guard compares its statistics
    n1=$(grep -c 'passed over lines' "$MSG")
    [ "$n1" = "$n0" ] && pass "the reader passed over no line of the feed (its statistics)" ||
      bad "the reader passed over lines $((n1 - n0)) time(s): $(grep 'passed over lines' "$MSG" | tail -n 1)"
    wait_for 150 confirmed_all && pass "the manager confirmed everything fed, the cut file to its end" ||
      bad "no confirmation of everything fed within 150 s (unconfirmed: $(unconfirmed))" ;;

  state) # state <tag>: a state report written while the agent is stopped (esetlog-state, every 15 minutes) reaches the
    # manager once the agent runs again: the agent takes state.log up at the position it saved (from agent 4.2 on; an
    # older one starts at the end of the file, and run.sh only shows whether the report arrived)
    libs; sleep 6                                                      # read positions are saved every 5 s
    /usr/local/sbin/esetlog-agent-prestop >/dev/null 2>&1; ctl stop >/dev/null 2>&1
    printf '{"collector_event":"state","id":"contract-%s-%s-00001","collector_state":{"time":"%s"}}\n' "$(name)" "$2" \
      "$(date -u +%FT%TZ)" >> /var/log/esetlog/state.log
    agent_start
    if wait_for 120 connected && wait_for 60 feed_reader; then pass "the agent runs again after the stop"
    else bad "the agent is not connected again after its stop"; fi ;;

  crash) # crash <tag>: lines come in, the agent's processes are killed (as by a crash), the unit starts the agent again
    libs; lines "$E" "$2" 1 300; sleep 3
    for p in $(ps -eo pid,comm | awk '$2 ~ /(wazuh|ossec)-(agentd|logcollec|execd|syscheckd|modulesd)/ {print $1}'); do kill -9 "$p" 2>/dev/null; done
    sleep 2; agent_start
    wait_for 120 connected && wait_for 120 fed_all && pass "after a crash of the agent: connected again and the feed read to its end" || bad "after the crash: not connected or not everything fed (unfed: $(unfed))" ;;

  restart-outside) # restart-outside <tag>: the agent restarted by its control script, its unit's hooks never run
    libs; lines "$E" "$2" 1 300; sleep 2
    ctl restart >/dev/null 2>&1
    wait_for 120 connected && wait_for 90 bash -c "grep -q 'agent.s processes changed' $MSG" && pass "the guard noticed the new processes and feeds again: $(grep "agent's processes changed" "$MSG" | tail -n 1 | cut -c1-150)" || bad "the guard did not notice the agent restarted outside its service"
    wait_for 120 fed_all && pass "the feed read to its end again" || bad "not everything fed after the restart (unfed: $(unfed))" ;;

  outage-start) # the manager is frozen now: lines come in; the guard must hold the feed back
    libs; lines "$E" o 1 20
    wait_for 60 paused && pass "manager silent: the guard paused feeding ($(cat /run/esetlog/feed-paused))" || bad "the guard did not pause feeding within 60 s"
    lines "$E" o 21 40; sleep 5
    feed_dose; d0=$D_bytes; sleep 6; feed_dose
    [ "$D_bytes" = "$d0" ] && pass "nothing is fed while the manager is silent" || bad "doses were fed while the manager was silent ($d0 then $D_bytes bytes)" ;;

  outage-end) # the manager answers again: feeding goes on (or the guard feeds again), everything is fed
    libs
    wait_for 150 bash -c '! [ -f /run/esetlog/feed-paused ]' && pass "the manager answers: feeding goes on" || bad "feeding still paused 150 s after the manager came back"
    wait_for 120 fed_all && pass "the lines written during the outage are fed and read" || bad "the lines written during the outage are not all fed"
    grep -E 'esetlog-watchdog: (manager reachable again|.*fed again)' "$MSG" | tail -n 2 | cut -c1-200 | sed 's/^/  info /' ;;

  backlog) # backlog <tag> <lines>: many lines at once (as after an outage): fed in doses, none dropped by any agent
    libs; lines "$E" "$2" 1 "$3"
    wait_for 300 fed_all && pass "a backlog of $3 lines: fed in doses and read" || bad "the backlog is not fed within 300 s (unfed: $(unfed))"
    sk=$(grep -c "passed over lines" "$MSG"); [ "$sk" = 0 ] && pass "the reader passed over no line of the feed (its statistics)" || bad "the reader passed over lines $sk time(s): $(grep 'passed over lines' "$MSG" | tail -n 1 | cut -c1-160)" ;;

  drops-start) # a send buffer of 50 messages emptied at 1 a second: the agent drops what does not fit
    libs; . /usr/local/lib/esetlog/nodes.sh
    n0=$(grep -c 'esetlog-watchdog: .*fed again from the positions' "$MSG")
    sed -i 's|<queue_size>20000</queue_size>|<queue_size>50</queue_size>|; s|<events_per_second>1000</events_per_second>|<events_per_second>1</events_per_second>|' /var/ossec/etc/ossec.conf
    unit_restart || bad "not connected after the restart with the small buffer"
    lines "$E" p 1 600
    wait_for 150 bash -c "[ \$(grep -c 'esetlog-watchdog: .*fed again from the positions' $MSG) -gt $n0 ]" && pass "the guard sees the dropped messages and feeds again: $(grep -E 'fed again' "$MSG" | tail -n 1 | cut -c1-180)" || bad "the guard did not feed again after dropped messages"
    info "drops counted by the reader: $(jq -r '[.global.files[]? | .targets[]? | .drops] | add // 0' "$(reader_stats_file)" 2>/dev/null)"
    grep -E "$ESETLOG_DROP_RE" /var/ossec/logs/ossec.log | tail -n 1 | cut -c1-150 | sed 's/^/  info the agent logged: /' ;;

  drops-end) # the buffer as the appliance has it again: everything is fed again from the confirmed positions
    libs; . /etc/esetlog/config; . /usr/local/lib/esetlog/nodes.sh; . /usr/local/lib/esetlog/agentconf.sh
    agent_conf_write
    sleep 35                                                           # a rewind under way ends first
    unit_restart && wait_for 240 fed_all && pass "with the appliance's buffer again, everything is fed" || bad "not everything fed after the drops (unfed: $(unfed))"
    wait_for 150 confirmed_all && pass "the manager confirmed everything fed ($(delivered_time))" || bad "the manager did not confirm everything fed" ;;

  change) # change <version> <tag>: another agent version installed under the running appliance (as esetlog
    # agent-upgrade does it): lines come in meanwhile; the appliance's configuration is written for that version
    libs; lines "$E" "$3" 1 200
    export DEBIAN_FRONTEND=noninteractive
    ctl stop >/dev/null 2>&1
    apt-get install -y -qq --allow-downgrades -o Dpkg::Options::=--force-confold "wazuh-agent=$2" >/tmp/contract.apt2 2>&1 || { bad "wazuh-agent $2 could not be installed: $(tail -n 2 /tmp/contract.apt2)"; exit 1; }
    . /etc/esetlog/config; . /usr/local/lib/esetlog/nodes.sh; . /usr/local/lib/esetlog/agentconf.sh; agent_conf_write || bad "the configuration could not be written for $2"
    lines "$E" "$3" 201 300
    unit_restart && pass "agent $(ctl info -v 2>/dev/null) running after the change, connected" || bad "the agent $2 did not connect after the change"
    wait_for 240 fed_all && pass "everything fed to the agent $2" || bad "not everything fed to the agent $2 (unfed: $(unfed))"
    wait_for 150 confirmed_all && pass "the manager confirmed everything fed through the agent $2" || bad "no confirmation through the agent $2" ;;

  final) # what the appliance's scripts said
    libs
    echo "  info fed again by the guard (rewinds): $(grep -c 'esetlog-watchdog: .*fed again from the positions' "$MSG"); the guard went by: $(guard_views_note)"
    echo "  -- the last messages of the appliance's scripts"; tail -n 12 "$MSG" | cut -c1-220 | sed 's/^/     /' ;;

  *) u="setup|start|read|confirmed|cut|state|crash|restart-outside|outage-start|outage-end|backlog|drops-start"
     echo "usage: inside.sh $u|drops-end|change|final"; exit 2 ;;
esac
[ "$fails" = 0 ]
