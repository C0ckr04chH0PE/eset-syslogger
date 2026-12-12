# shellcheck shell=sh
# shellcheck disable=SC2034  # several names set here are used only by the scripts that source delivery.sh
# shellcheck disable=SC2154  # the S_ names: the agent's state file as agent_state_read (delivery/agent.sh) read it
# delivery/checkpoint.sh - the checkpoint: candidate, settled, ready, confirmed (delivered.json)
# Part of delivery.sh, which sets the ESETLOG_ constants and sources this file (POSIX sh). Reads the agent as the
# guard's look observed it: S_status, S_sent, S_buffer, S_mtime, S_ka, S_ack (agent_state_read), V_state
# (guard_views, guard.sh).

# --- the checkpoint ---------------------------------------------------------------------------------------------------
# checkpoint_drop: forgets the candidate position and its state (it can no longer become a confirmed one)
checkpoint_drop(){ rm -f "$ESETLOG_CAND" "$ESETLOG_CAND_ST"; }
checkpoint_settled(){ # true once the lines of the candidate are in the agent's send buffer
  _x=""; [ ! -s "$ESETLOG_CAND_ST" ] || read -r _ _ _x _ < "$ESETLOG_CAND_ST"
  case "$_x" in ''|0|*[!0-9]*) return 1;; esac
}
# checkpoint_candidate_time: when the candidate position was taken (UTC, ISO 8601;
# empty: no candidate)
checkpoint_candidate_time(){ _ct=""; [ ! -s "$ESETLOG_CAND_ST" ] || read -r _ _ct _ < "$ESETLOG_CAND_ST"; [ -z "$_ct" ] || date -u -d "@$_ct" +%FT%TZ; }
checkpoint_step(){ # checkpoint_step <connection> <bytes of the current feed file the reader has read through (empty:
  # not known)>, after agent_state_read and flow_look; true when this step confirms a candidate. With the agent's state
  # file (V_state 1) its keepalives and buffer decide, else the system's view of the connection.
  _conn=$1; _now=$(date +%s)
  [ -n "$_conn" ] || { checkpoint_drop; return 1; }
  _how=sys; [ "${V_state:-0}" = 1 ] && [ "$S_status" = connected ] && _how=doc
  if [ ! -s "$ESETLOG_CAND" ] || [ ! -s "$ESETLOG_CAND_ST" ]; then
    checkpoint_drop
    # a candidate: the positions fed up to what the reader has read through, after ESETLOG_FLOW_BEFORE s of an open
    # way, when they are past what the manager has confirmed
    case "${2:-}" in ''|*[!0-9]*) return 1 ;; esac
    _fl=""; [ ! -s "$ESETLOG_FLOW" ] || read -r _fl < "$ESETLOG_FLOW"
    case "$_fl" in ''|*[!0-9]*) return 1;; esac
    [ "$_fl" -le $(( _now - ESETLOG_FLOW_BEFORE )) ] || return 1
    fed_at "$2" > "$ESETLOG_CAND.tmp" && [ -s "$ESETLOG_CAND.tmp" ] && beyond_confirmed "$ESETLOG_CAND.tmp" || { rm -f "$ESETLOG_CAND.tmp"; return 1; }
    mv -f "$ESETLOG_CAND.tmp" "$ESETLOG_CAND" && printf '%s %s 0 0 0 0 0 %s\n' "$_conn" "$_now" "$_how" > "$ESETLOG_CAND_ST"
    return 1
  fi
  read -r _cc _tp _ts _s0 _b0 _ready _ka1 _ch _ < "$ESETLOG_CAND_ST"
  if [ "$_cc" != "$_conn" ]; then checkpoint_drop; return 1; fi         # taken on another connection
  case "$_tp$_ts$_s0$_b0$_ready${_ka1:-x}" in ''|*[!0-9]*) checkpoint_drop; return 1;; esac
  [ "$_ch" = "$_how" ] || { checkpoint_drop; return 1; }                # the view changed: begin again
  if [ "$_ts" -eq 0 ]; then
    # not settled yet: the way must have stayed open from before the candidate until now
    _fl=""; [ ! -s "$ESETLOG_FLOW" ] || read -r _fl < "$ESETLOG_FLOW"
    case "$_fl" in ''|*[!0-9]*) _fl="";; esac
    if [ -z "$_fl" ] || [ "$_fl" -gt $(( _tp - ESETLOG_FLOW_BEFORE )) ]; then checkpoint_drop; return 1; fi
    if [ "$_how" = doc ]; then
      [ "$S_mtime" -ge $(( _tp + ESETLOG_FLOW_AFTER )) ] || return 1
      _ready=0; [ "$S_buffer" -ne 0 ] || _ready=$_now
      printf '%s %s %s %s %s %s 0 %s\n' "$_conn" "$_tp" "$S_mtime" "$S_sent" "$S_buffer" "$_ready" "$_how" > "$ESETLOG_CAND_ST"
    else
      [ "$_now" -ge $(( _tp + ESETLOG_FLOW_AFTER )) ] || return 1
      printf '%s %s %s 0 0 0 0 %s\n' "$_conn" "$_tp" "$_now" "$_how" > "$ESETLOG_CAND_ST"
    fi
    return 1
  fi
  if [ "$_ready" -eq 0 ]; then
    if [ "$_how" = doc ]; then
      [ "$S_mtime" -gt "$_ts" ] || return 1                            # a state newer than the one it settled on
      # keepalives and other control messages are counted as sent too: one per second is allowed for them
      if [ "$S_buffer" -eq 0 ] || [ "$S_sent" -ge $(( _s0 + _b0 + 5 + S_mtime - _ts )) ]; then _ready=$_now; else return 1; fi
    else
      # without the agent's counters: once a full send buffer would have left, with nothing waiting in the connection
      [ "$_now" -ge $(( _ts + ESETLOG_DRAIN_SYS )) ] && [ "${L_sendq:-1}" = 0 ] || return 1
      _ready=$_now
    fi
    printf '%s %s %s %s %s %s 0 %s\n' "$_conn" "$_tp" "$_ts" "$_s0" "$_b0" "$_ready" "$_how" > "$ESETLOG_CAND_ST"
  fi
  if [ "$_how" = doc ]; then
    if [ "$_ka1" -eq 0 ]; then
      [ "$S_ka" -gt "$_ready" ] || return 1
      printf '%s %s %s %s %s %s %s %s\n' "$_conn" "$_tp" "$_ts" "$_s0" "$_b0" "$_ready" "$S_ka" "$_how" > "$ESETLOG_CAND_ST"
      return 1                                                         # first keepalive after "ready": the next decides
    fi
    # a later keepalive, answered more than the grace after "ready": an answer cannot be matched to its keepalive, and
    # one up to that late may be for a keepalive sent before "ready"
    [ "$S_ka" -gt "$_ka1" ] && [ "$S_ack" -ge "$S_ka" ] && [ "$S_ack" -gt $(( _ready + ESETLOG_KEEPALIVE_GRACE )) ] || return 1
  else
    # the system's view: data came back from the node later than the grace after "ready", and once more at least a
    # keepalive's time (2 s) later: answers that keep coming are answers to keepalives sent after "ready" (the node
    # sends little else, and that only now and then)
    [ -n "$L_rcv" ] && [ "$L_rcv" -le 3000 ] || return 1
    _rt=$(( _now - (L_rcv + 999) / 1000 ))
    [ "$_rt" -gt $(( _ready + ESETLOG_KEEPALIVE_GRACE )) ] || return 1
    if [ "$_ka1" -eq 0 ]; then
      printf '%s %s %s %s %s %s %s %s\n' "$_conn" "$_tp" "$_ts" "$_s0" "$_b0" "$_ready" "$_rt" "$_how" > "$ESETLOG_CAND_ST"
      return 1
    fi
    [ "$_rt" -ge $(( _ka1 + 2 )) ] || return 1
  fi
  mkdir -p "$(dirname "$ESETLOG_DELIVERED")"
  # the positions of the candidate; files no longer there are left out
  _ct=$(date -u -d "@$_tp" +%FT%TZ); _cn=$(date -u +%FT%TZ)
  awk '$1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ { p = $0; sub(/^[0-9]+ [0-9]+ /, "", p); print $1, $2, p }' "$ESETLOG_CAND" |
    while read -r _po _pi _pp; do [ -f "$_pp" ] && printf '%s %s %s\n' "$_po" "$_pi" "$_pp"; done |
    jq -R -n -c --arg t "$_ct" --arg c "$_cn" '{time: $t, confirmed: $c,
        files: [inputs | capture("^(?<offset>[0-9]+) (?<ino>[0-9]+) (?<path>.+)$") | {path, offset: (.offset | tonumber), ino: (.ino | tonumber)}]}' \
      > "$ESETLOG_DELIVERED.tmp" 2>/dev/null && [ -s "$ESETLOG_DELIVERED.tmp" ] || { rm -f "$ESETLOG_DELIVERED.tmp"; return 1; }
  [ ! -s "$ESETLOG_DELIVERED" ] || cp -f "$ESETLOG_DELIVERED" "$ESETLOG_DELIVERED.prev"
  mv -f "$ESETLOG_DELIVERED.tmp" "$ESETLOG_DELIVERED"
  checkpoint_drop
}
