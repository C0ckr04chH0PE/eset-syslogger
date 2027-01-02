# shellcheck shell=sh
# shellcheck disable=SC2034,SC2154
# guard.sh - the delivery guard's setting (DELIVERY_GUARD) and the views of the Wazuh agent it goes by
#   . /usr/local/lib/esetlog/delivery.sh; . /usr/local/lib/esetlog/guard.sh    (POSIX sh)
# SC2034 is off because several names set here are used only by the scripts that source this file, SC2154 because
# the S_, R_, L_ and FR_ names come from delivery.sh.
#
# The guard (esetlog-watchdog) feeds the ESET events to the agent (delivery.sh) and needs nothing of a given agent
# version but what every one does with a log file it is told to read. To confirm deliveries sooner and to see the
# messages the agent drops it reads two statistics files Wazuh documents: the agent's state file (wazuh-agentd.state)
# and its reader's statistics (wazuh-logcollector.state). Each is checked, for every agent process, against what the
# system shows (guard_views): one that is missing, out of date or does not fit for ESETLOG_VIEW_BAD looks in a row
# (half a minute: a process that has just started or connected is given the time) is left aside for that process, and the guard goes by the system's view alone (it confirms later and feeds more again;
# it loses nothing). esetlog status shows which views are in use.
# DELIVERY_GUARD in /etc/esetlog/config:
#   auto  (default) the guard feeds, holds back while the manager does not answer, and feeds again what may have been
#         lost
#   off   the guard only feeds: no holding back, no feeding again. What the agent holds when a connection breaks, a
#         process ends or a queue overflows is lost, as with any log file the agent reads. A switch for the
#         administrator, should the guard's holding back ever stand in the way; the banner, esetlog status and doctor
#         and the self-check say it is off.
# the agent versions tests/agent-contract/run.sh passed with for this release (the newest last): a note in esetlog
# status, not a condition
ESETLOG_AGENT_TESTED="4.0.4 4.1.5 4.2.7 4.3.11 4.4.5 4.5.4 4.6.0 4.7.5 4.8.2 4.9.2 4.10.3 4.11.2 4.12.0 4.13.1 4.14.0 4.14.9 4.14.11 4.14.12"
# agent_version_ok <version>: a Wazuh 4 agent the appliance installs (4.x.y or 4.x.y-n), not older than the oldest
# version tested, where the delivery contract starts (esetlog agent-upgrade)
agent_version_ok(){ case "$1" in ''|*[!0-9.-]*) return 1 ;; esac
  printf '%s\n' "$1" | grep -qxE '4\.[0-9]+\.[0-9]+(-[0-9]+)?' && dpkg --compare-versions "${1%%-*}" ge "${ESETLOG_AGENT_TESTED%% *}"; }
# agents older than this drop the line after every logcollector.max_lines lines they read from one file in one go (a
# Wazuh bug, fixed in 4.12.0): the feed never gives them that many, the appliance's own logs can when the agent
# catches up with one
ESETLOG_AGENT_SAFE_FROM=4.12.0

guard_setting(){ # the administrator's choice: auto or off (missing or anything else: auto); a comment after the
  # value counts for nothing, as when the shell reads the file (build.sh copies the lines of config.env with theirs)
  _gr="^DELIVERY_GUARD=[\"']\{0,1\}\([a-z]*\)[\"']\{0,1\}\([[:space:]][[:space:]]*#.*\)\{0,1\}[[:space:]]*\$"
  _gs=$(sed -n "s/$_gr/\1/p" /etc/esetlog/config 2>/dev/null | tail -n 1)
  case "$_gs" in off) echo off ;; *) echo auto ;; esac
}
guard_mode(){ if [ "$(guard_setting)" = off ]; then echo off; else echo on; fi; }   # on or off

guard_version_note(){ # the installed agent against the versions this release was tested with
  _gv=$(agent_version)
  [ -n "$_gv" ] || { echo "Wazuh agent version unknown"; return 0; }
  _glo=${ESETLOG_AGENT_TESTED%% *}; _ghi=${ESETLOG_AGENT_TESTED##* }
  case " $ESETLOG_AGENT_TESTED " in *" $_gv "*) echo "Wazuh agent $_gv, a version this release was tested with"; return 0 ;; esac
  if dpkg --compare-versions "$_gv" gt "$_ghi" 2>/dev/null; then echo "Wazuh agent $_gv, newer than the versions this release was tested with ($_glo to $_ghi)"
  elif dpkg --compare-versions "$_gv" lt "$_glo" 2>/dev/null; then echo "Wazuh agent $_gv, older than the versions this release was tested with ($_glo to $_ghi)"
  else echo "Wazuh agent $_gv, between the versions this release was tested with"; fi
}
guard_agent_note(){ # what the installed agent version is known to do with the appliance's own logs (nothing: nothing)
  _gv=$(agent_version); [ -n "$_gv" ] || return 0
  if dpkg --compare-versions "$_gv" lt "$ESETLOG_AGENT_SAFE_FROM" 2>/dev/null; then
    echo "the Wazuh agent $_gv drops the line after every $ESETLOG_MAX_LINES it reads from a file in one go (a Wazuh bug, fixed in $ESETLOG_AGENT_SAFE_FROM): the ESET events are fed in smaller doses and not affected; an appliance log the agent catches up with can lose a line in $(( ESETLOG_MAX_LINES + 1 ))"
  fi
}

guard_views(){ # after agent_link, agent_state_read, feed_reader and reader_stats: V_state and V_stats (1: the agent's
  # state file, the reader's statistics are in use for the processes running now) and VIEW_LEFT (set when a view is
  # left aside at this look, for the guard's log)
  _gnow=$(date +%s); VIEW_LEFT=""
  _gap=""; _gsb=0; _gso=0; _grp=""; _grb=0; _gro=0
  [ ! -s "$ESETLOG_VIEWS" ] || read -r _gap _gsb _gso _grp _grb _gro _ < "$ESETLOG_VIEWS"
  for _gx in "$_gsb" "$_gso" "$_grb" "$_gro"; do case "$_gx" in ''|*[!0-9]*) _gsb=0; _gso=0; _grb=0; _gro=0; break ;; esac; done
  # a new process of wazuh-agentd or of the reader is checked anew
  if [ -n "$L_pid" ] && [ "$L_pid" != "$_gap" ]; then _gap=$L_pid; _gsb=0; _gso=0; fi
  if [ -n "$FR_pid" ] && [ "$FR_pid" != "$_grp" ]; then _grp=$FR_pid; _grb=0; _gro=0; fi
  # the state file: written within 10 s (every 2 s: agent.state_interval), its fields as documented, and "connected"
  # only with a connection the system shows (and the other way round)
  _gsw=""
  if [ "$S_form" != 1 ]; then _gsw="its fields are not as documented"
  elif [ $(( _gnow - S_mtime )) -gt 10 ]; then _gsw="not written for $(( _gnow - S_mtime )) s"
  elif [ "$S_status" = connected ] && [ -z "$L_conn" ]; then _gsw="it says connected, the system shows no connection"
  elif [ "$S_status" != connected ] && [ -n "$L_conn" ] && [ -n "$L_rcv" ] && [ "$L_rcv" -le 3000 ]; then _gsw="it says $S_status, the system shows a connection that answers"; fi
  # counted only while the agent runs (a connection or a reader): a stopped agent writes no state
  if [ "$_gso" = 0 ] && [ -n "$_gap" ] && { [ -n "$L_pid" ] || [ -n "$FR_pid" ]; }; then
    if [ -n "$_gsw" ]; then _gsb=$(( _gsb + 1 )); else _gsb=0; fi
    if [ "$_gsb" -ge "$ESETLOG_VIEW_BAD" ]; then _gso=1; VIEW_LEFT="the agent's state file ($(agent_state_file): $_gsw)"; fi
  fi
  # the reader's statistics: written within 10 s (every 2 s: logcollector.state_interval), as documented, and never
  # more lines read from the feed file than were fed to it (D_lines of feed_dose)
  _grw=""
  if [ -n "$FR_pid" ]; then
    if [ "$R_form" != 1 ]; then _grw="not there or not as documented"
    elif [ $(( _gnow - R_mtime )) -gt 10 ]; then _grw="not written for $(( _gnow - R_mtime )) s"
    elif [ -n "$R_lines" ] && [ "$R_lines" -gt "${D_lines:-0}" ]; then _grw="more lines read ($R_lines) than were fed (${D_lines:-0})"; fi
    if [ "$_gro" = 0 ]; then
      if [ -n "$_grw" ]; then _grb=$(( _grb + 1 )); else _grb=0; fi
      if [ "$_grb" -ge "$ESETLOG_VIEW_BAD" ]; then _gro=1; VIEW_LEFT="${VIEW_LEFT:+$VIEW_LEFT; }the reader's statistics ($(reader_stats_file): $_grw)"; fi
    fi
  fi
  V_state=1; [ "$_gso" = 0 ] && [ -z "$_gsw" ] || V_state=0
  V_stats=1; [ "$_gro" = 0 ] && [ -z "$_grw" ] && [ -n "$FR_pid" ] || V_stats=0
  printf '%s %s %s %s %s %s\n' "${_gap:--}" "$_gsb" "$_gso" "${_grp:--}" "$_grb" "$_gro" > "$ESETLOG_VIEWS"
}
guard_views_read(){ # after agent_state_read: V_state and V_stats as the guard's last look left them (for the hooks)
  _gso=0; _gro=0; [ ! -s "$ESETLOG_VIEWS" ] || read -r _ _ _gso _ _ _gro _ < "$ESETLOG_VIEWS"
  V_state=1; [ "$_gso" = 0 ] && [ "${S_form:-0}" = 1 ] || V_state=0
  V_stats=1; [ "$_gro" = 0 ] || V_stats=0
}
guard_views_note(){ # one line for the status tools: which views the guard goes by (as of its last look)
  _gso=0; _gro=0; [ ! -s "$ESETLOG_VIEWS" ] || read -r _ _ _gso _ _ _gro _ < "$ESETLOG_VIEWS"
  if [ "$_gso" = 1 ] && [ "$_gro" = 1 ]; then echo "the system's view of the agent only (its state file and its reader's statistics do not fit this agent: confirmations come later, more is fed again after a failure)"
  elif [ "$_gso" = 1 ]; then echo "the reader's statistics and the system's view (the agent's state file does not fit this agent: confirmations come later)"
  elif [ "$_gro" = 1 ]; then echo "the agent's state file and the system's view (the reader's statistics do not fit this agent: dropped messages are seen in the agent's log only)"
  else echo "the agent's state file, the reader's statistics and the system's view"; fi
}
