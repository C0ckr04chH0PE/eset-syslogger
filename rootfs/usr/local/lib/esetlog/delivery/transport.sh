# shellcheck shell=sh
# shellcheck disable=SC2034  # several names set here are used only by the scripts that source delivery.sh
# shellcheck disable=SC2154  # the S_ names: the agent's state file as agent_state_read (delivery/agent.sh) read it
# delivery/transport.sh - the way to the manager: messages the agent dropped (its own log), whether the
# manager answers, and the open way the checkpoint needs
# Part of delivery.sh, which sets the ESETLOG_ constants and sources this file (POSIX sh). answering reads the agent
# as the guard's look observed it: S_status, S_ka, S_ack (agent_state_read), L_conn, L_rcv (agent_link), V_state
# (guard_views, guard.sh).

# --- the agent's own log: the lines of a message it dropped (a second source next to the reader's statistics) ------
ESETLOG_DROP_RE="Target 'agent' message queue is full|Socket busy, discarding message|Agent buffer is full|Unable to send message to 'server'|Partial write to server|Error creating encrypted message"
agent_log_mark(){ # skip what the agent's log holds so far (a new agent process starts)
  mkdir -p "$(dirname "$ESETLOG_LOGPOS")"
  if [ -f "$ESETLOG_AGENT_LOG" ]; then stat -c '%i %s' "$ESETLOG_AGENT_LOG" > "$ESETLOG_LOGPOS"; else rm -f "$ESETLOG_LOGPOS"; fi
}
agent_log_trouble(){ # prints the last drop line (ESETLOG_DROP_RE) written since the previous call
  [ -f "$ESETLOG_AGENT_LOG" ] || return 0
  if [ ! -s "$ESETLOG_LOGPOS" ]; then agent_log_mark; return 0; fi
  read -r _li _lo < "$ESETLOG_LOGPOS"
  # shellcheck disable=SC2046
  set -- $(stat -c '%i %s' "$ESETLOG_AGENT_LOG"); _ni=$1; _ns=$2
  case "$_lo" in ''|*[!0-9]*) _lo=0;; esac
  if [ "$_li" != "$_ni" ] || [ "$_lo" -gt "$_ns" ]; then _lo=0; fi           # rotated: the new file from its beginning
  [ "$_li $_lo" = "$_ni $_ns" ] && return 0
  printf '%s %s\n' "$_ni" "$_ns" > "$ESETLOG_LOGPOS"
  [ "$_ns" -gt "$_lo" ] || return 0
  tail -c "+$(( _lo + 1 ))" "$ESETLOG_AGENT_LOG" | head -c "$(( _ns - _lo ))" | grep -E "$ESETLOG_DROP_RE" | tail -n 1
}

# --- the way to the manager -------------------------------------------------------------------------------------------
answering(){ # after agent_link and agent_state_read (with V_state, below): true when the manager answers the agent.
  # Either view that sees answers counts: a view that misses them must not hold the events back.
  _an=""; _now=$(date +%s)
  if [ "${V_state:-0}" = 1 ]; then
    if [ "$S_status" = connected ]; then
      if [ "$S_ka" -eq 0 ] || [ "$S_ack" -eq 0 ]; then _an=1                    # no times yet: the status decides
      elif [ $(( S_ka - S_ack )) -le "$ESETLOG_KEEPALIVE_GRACE" ] && [ $(( _now - S_ack )) -le "$ESETLOG_ACK_MAX" ]; then _an=1
      else _an=0; fi
    else _an=0; fi
  fi
  [ "$_an" = 1 ] && return 0
  # the system's view: data came back from the node within a keepalive and the grace (answers every 2 s)
  if [ -n "$L_conn" ] && [ -n "$L_rcv" ]; then [ "$L_rcv" -le $(( (ESETLOG_KEEPALIVE_GRACE + 2) * 1000 )) ] && return 0; return 1; fi
  [ "$_an" = 0 ] && return 1
  [ -n "$L_conn" ]                                     # a connection, nothing more known: taken as answering
}
flow_look(){ # flow_look <ok|no>: one look at the way from the reader to the manager ("ok": answering, the reader holds
  # the feed file, nothing paused or uncertain, nothing waiting in the agent's local socket)
  if [ "$1" = ok ]; then [ -s "$ESETLOG_FLOW" ] || date +%s > "$ESETLOG_FLOW"; else rm -f "$ESETLOG_FLOW"; fi
}
