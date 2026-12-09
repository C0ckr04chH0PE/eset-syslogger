# shellcheck shell=sh
# shellcheck disable=SC2034
# delivery.sh - what the Wazuh manager has confirmed: a checkpoint of the agent's read positions
#   . /usr/local/lib/esetlog/delivery.sh    (POSIX sh)
# Shared by the outage guard (esetlog-watchdog), the hooks of the agent's unit, the retention and the status tools.
# SC2034 is off because several names set here are used only by the scripts that source this file.
#
# The agent gets no acknowledgement per event. A line passes, in order, the file, the reader (wazuh-logcollector,
# with its own queue of up to 16384 lines), a local socket, the send buffer (wazuh-agentd) and one TCP connection.
# The manager answers every keepalive, so an answer to a keepalive sent after an event proves the event arrived.
# checkpoint_step (every 2 s) takes a checkpoint through these steps:
#   candidate: the positions the reader saved, after ESETLOG_FLOW_BEFORE s of flow to the send buffer (flow_look)
#   settled:   the flow went on for ESETLOG_FLOW_AFTER s after the save, so those lines are in the send buffer; the
#              number of buffered messages is noted
#   ready:     those messages have left (the buffer, a queue, was seen empty since, or that many and more were sent)
#   confirmed: two keepalives sent after "ready", and an answer after the second one and more than
#              ESETLOG_KEEPALIVE_GRACE s after "ready", all on the connection the candidate was taken on
# The confirmed positions (with each file's inode) go to delivered.json; every agent start reads again from them
# (esetlog-agent-prestart). Whatever a checkpoint cannot vouch for (a replaced connection, a dropped message, agent
# processes restarted without the start hook) makes the guard restart the agent: an event may arrive twice, none is
# lost. Details: docs/DESIGN.md, "Delivery to the manager".
ESETLOG_DELIVERED=/var/lib/esetlog/delivered.json
ESETLOG_CAND=/run/esetlog/checkpoint-candidate.json      # the positions of the candidate
ESETLOG_CAND_ST=/run/esetlog/checkpoint-candidate.state  # "<connection> <tp> <ts> <sent> <buffer> <ready> <ka1>"
ESETLOG_CONN=/run/esetlog/agent-connection        # "<agentd pid>|<connection>" of the agent process the guard follows
ESETLOG_PROCS=/run/esetlog/agent-processes        # "<agentd pid> <reader pid>" the start hook has prepared
ESETLOG_TOKEN=/run/esetlog/started-on-confirmed   # the agent processes started next read from the confirmed positions
ESETLOG_FLOW=/run/esetlog/flowing-since           # epoch of the first look of the current unbroken flow (flow_look)
ESETLOG_REWIND=/run/esetlog/rewind-in-progress    # the guard has asked for a restart of the agent (holds the time)
ESETLOG_UNSURE=/run/esetlog/delivery-uncertain    # the agent has reported messages it dropped (holds its log line)
ESETLOG_NODE_HINT=/run/esetlog/rewind-node        # the node answering when the guard asked for that restart
ESETLOG_LOGPOS=/run/esetlog/agent-log-position    # "<inode> <size>": how far the agent's own log has been examined
ESETLOG_AGENT_STATE=/var/ossec/var/run/wazuh-agentd.state
ESETLOG_AGENT_FS=/var/ossec/queue/logcollector/file_status.json
ESETLOG_AGENT_LOG=/var/ossec/logs/ossec.log
ESETLOG_AGENT_LOCK=/var/ossec/queue/sockets/.wait  # exists while the agent holds its modules back (not connected)
ESETLOG_EMPTY_SHA1=da39a3ee5e6b4b0d3255bfef95601890afd80709      # SHA-1 of zero bytes: what Wazuh stores for offset 0
ESETLOG_KEEPALIVE_GRACE=5     # s: keepalives (one every 2 s) may go out this long after the last answer
ESETLOG_ACK_MAX=25            # s: no answer for longer: manager not answering (also when no keepalive goes out)
ESETLOG_FLOW_BEFORE=6         # s of unbroken flow before a candidate's positions were saved (the reader's sender
                              #   thread checks for the end of an agent lock every 5 s)
ESETLOG_FLOW_AFTER=4          # s of unbroken flow after them (the reader's queue is passed on within that time)

agentd_pid(){ pgrep -o -x wazuh-agentd; }
# -f: the name is longer than the 15 characters "pgrep -x" compares
reader_pid(){ pgrep -o -f -x /var/ossec/bin/wazuh-logcollector; }
reader_state(){ # T = stopped
  _rs=""; [ ! -r "/proc/$1/stat" ] || read -r _ _ _rs _ < "/proc/$1/stat" 2>/dev/null; echo "$_rs"
}
agent_sockets(){ # A_conn: "<local address:port>-<node address:port>" of the agent's connection (empty: none);
  # A_queue: bytes waiting in the local socket the agent takes events from (empty: socket not found)
  A_conn=""; A_queue=""
  eval "$(ss -Htxanp 2>/dev/null | awk '
    /"wazuh-agentd"/ && $1 == "tcp" && $2 == "ESTAB" && $6 ~ /:1514$/ { c = c (c == "" ? "" : ",") $5 "-" $6 }
    /"wazuh-agentd"/ && $1 == "u_dgr" && $5 ~ /(^|\/)queue\/sockets\/queue$/ { q += $3; f = 1 }
    END { gsub(/[^]0-9A-Fa-f:.,%[-]/, "", c); printf "A_conn=\047%s\047\n", c; if (f) printf "A_queue=%d\n", q }')"
}
agent_connection(){ agent_sockets; echo "$A_conn"; }
utc_epoch(){ # utc_epoch "YYYY-MM-DD HH:MM:SS": sets EPOCH to that UTC time in seconds since 1970, 0 if it is not one
  EPOCH=0
  case "$1" in [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]\ [0-9][0-9]:[0-9][0-9]:[0-9][0-9]) ;; *) return 0;; esac
  _y=${1%%-*}; _r=${1#*-}; _m=${_r%%-*}; _r=${_r#*-}; _d=${_r%% *}; _r=${_r#* }; _H=${_r%%:*}; _r=${_r#*:}; _M=${_r%%:*}; _S=${_r#*:}
  _m=${_m#0}; _d=${_d#0}; _H=${_H#0}; _M=${_M#0}; _S=${_S#0}
  if [ "$_m" -le 2 ]; then _y=$(( _y - 1 )); _m=$(( _m + 12 )); fi
  EPOCH=$(( (365 * _y + _y / 4 - _y / 100 + _y / 400 + (153 * (_m - 3) + 2) / 5 + _d - 719469) * 86400 + _H * 3600 + _M * 60 + _S ))
}
state_epoch(){ utc_epoch "$1"; echo "$EPOCH"; }                              # the agent writes UTC (TZ=UTC in its unit)
state_field(){ # state_field <text of the state file> <name>
  printf '%s\n' "$1" | awk -F"'" -v k="$2" 'index($0, k "=") == 1 {print $2}'
}
agent_state_read(){ # the state file into S_status, S_sent, S_buffer, S_ka, S_ack (epoch), S_mtime; false if none
  S_status=""; S_msg_sent=""; S_msg_buffer=""; S_last_keepalive=""; S_last_ack=""; S_sent=""; S_buffer=""; S_ka=0; S_ack=0
  # mtime first: the text read next is not older than it
  S_mtime=$(stat -c %Y "$ESETLOG_AGENT_STATE" 2>/dev/null) || { S_mtime=0; return 1; }
  eval "$(sed -n "s/^\(status\|last_keepalive\|last_ack\|msg_sent\|msg_buffer\)='\([A-Za-z0-9 :-]*\)'\$/S_\1='\2'/p" "$ESETLOG_AGENT_STATE" 2>/dev/null)"
  case "$S_msg_sent" in ''|*[!0-9]*) ;; *) S_sent=$S_msg_sent;; esac
  case "$S_msg_buffer" in ''|*[!0-9]*) ;; *) S_buffer=$S_msg_buffer;; esac
  utc_epoch "$S_last_keepalive"; S_ka=$EPOCH; utc_epoch "$S_last_ack"; S_ack=$EPOCH
  [ -n "$S_status" ]
}
agent_answering(){ # after agent_state_read: true when the manager answers the agent's keepalives
  [ "$S_status" = connected ] || return 1
  [ "$S_ka" -ne 0 ] && [ "$S_ack" -ne 0 ] || return 0                # timestamps not readable: the status decides
  _now=$(date +%s)
  # no keepalive went out longer than the grace after the last answer, and that answer is recent
  [ $(( S_ka - S_ack )) -le "$ESETLOG_KEEPALIVE_GRACE" ] && [ $(( _now - S_ack )) -le "$ESETLOG_ACK_MAX" ]
}
flow_look(){ # flow_look <ok|no>, after agent_sockets: one look at the flow from the reader to the send buffer;
  # "ok" from the caller: the manager answers and the reader runs; checked here: no agent lock, local socket empty
  if [ "$1" = ok ] && [ ! -e "$ESETLOG_AGENT_LOCK" ] && [ "$A_queue" = 0 ]; then
    [ -s "$ESETLOG_FLOW" ] || date +%s > "$ESETLOG_FLOW"
  else
    rm -f "$ESETLOG_FLOW"
  fi
}
delivered_time(){ jq -r '.time // empty' "$ESETLOG_DELIVERED" 2>/dev/null; }          # time of the confirmed positions
delivered_offset(){ # delivered_offset <file>: the confirmed read position of <file>, nothing when it has none
  jq -r --arg p "$1" '(.files // [])[] | select(.path==$p) | .offset' "$ESETLOG_DELIVERED" 2>/dev/null | tail -n 1
}
delivered_age(){ # seconds since the last confirmation, nothing when there has been none
  [ -s "$ESETLOG_DELIVERED" ] && echo $(( $(date +%s) - $(stat -c %Y "$ESETLOG_DELIVERED") ))
}

# the agent's log lines for a message it drops: the reader's queue or the send buffer was full, the local socket
# refused it, or a send failed. The read positions move past it all the same. The reader reports a full queue and a
# busy socket only once per process.
ESETLOG_DROP_RE="wazuh-logcollector: WARNING: Target 'agent' message queue is full|wazuh-logcollector: WARNING: Socket busy, discarding message|wazuh-agentd: WARNING: Agent buffer is full|wazuh-agentd: WARNING: \\(1218\\): Unable to send message to 'server'|wazuh-agentd: WARNING: Partial write to server|wazuh-agentd: ERROR: \\(1217\\): Error creating encrypted message"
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

checkpoint_drop(){ rm -f "$ESETLOG_CAND" "$ESETLOG_CAND_ST"; }
checkpoint_candidate_time(){ jq -r '.time // empty' "$ESETLOG_CAND" 2>/dev/null; }    # time of the candidate positions
checkpoint_settled(){ # true once the lines read up to the candidate's positions are in the send buffer
  _x=""; [ ! -s "$ESETLOG_CAND_ST" ] || read -r _ _ _x _ < "$ESETLOG_CAND_ST"
  case "$_x" in ''|0|*[!0-9]*) return 1;; esac
}

_checkpoint_snap(){ # _checkpoint_snap <connection>: a candidate from the positions the reader saved last
  [ -s "$ESETLOG_AGENT_FS" ] || return 1
  _fl=""; [ ! -s "$ESETLOG_FLOW" ] || read -r _fl < "$ESETLOG_FLOW"
  case "$_fl" in ''|*[!0-9]*) return 1;; esac
  # shellcheck disable=SC2046
  set -- "$1" $(stat -c '%Y %y' "$ESETLOG_AGENT_FS" 2>/dev/null); _tp=${2:-0}; _m1="${3:-} ${4:-}"
  [ "$_tp" -gt 0 ] && [ "$_fl" -le $(( _tp - ESETLOG_FLOW_BEFORE )) ] || return 1
  mkdir -p "$(dirname "$ESETLOG_CAND")"
  # per file the position and (below) the inode: a power loss can leave a file shorter than its read position, or
  # with NUL bytes where its last lines were, and the inode tells that file from a new one
  jq -c --arg t "$(date -u -d "@$_tp" +%FT%TZ)" '{time: $t, files: [(.files // [])[] | {path, offset: (.offset | tonumber)}]}' \
    "$ESETLOG_AGENT_FS" > "$ESETLOG_CAND.tmp" 2>/dev/null || { rm -f "$ESETLOG_CAND.tmp"; return 1; }
  # the status must not have changed while it was read (the reader rewrites it in place)
  # shellcheck disable=SC2046
  set -- "$1" $(stat -c '%y' "$ESETLOG_AGENT_FS" 2>/dev/null)
  if [ "${2:-} ${3:-}" != "$_m1" ] || [ ! -s "$ESETLOG_CAND.tmp" ]; then rm -f "$ESETLOG_CAND.tmp"; return 1; fi
  # add the inodes only while every file is at least as long as its position and none was created after the save:
  # a file rotated (made anew) since would pair the position of one file with the inode of another
  _st=$(jq -r '.files[].path' "$ESETLOG_CAND.tmp" 2>/dev/null | xargs -r -d '\n' stat -c '%i %s %W %n' 2>/dev/null)
  jq -c --arg st "$_st" --argjson tp "$_tp" '
      ($st | split("\n") | map(select(length > 0) | capture("^(?<ino>[0-9]+) (?<size>[0-9]+) (?<born>-?[0-9]+) (?<path>.+)$"))
        | map({key: .path, value: {ino: (.ino | tonumber), size: (.size | tonumber), born: (.born | tonumber)}}) | from_entries) as $sm
      | if any(.files[]; ($sm[.path] // null) as $s | $s != null and ($s.size < .offset or $s.born > $tp)) then empty
        else .files |= map(. + {ino: (($sm[.path] // {}).ino // 0)}) end' "$ESETLOG_CAND.tmp" > "$ESETLOG_CAND.ino" 2>/dev/null
  if [ ! -s "$ESETLOG_CAND.ino" ]; then rm -f "$ESETLOG_CAND.tmp" "$ESETLOG_CAND.ino"; return 1; fi
  rm -f "$ESETLOG_CAND.tmp"; mv -f "$ESETLOG_CAND.ino" "$ESETLOG_CAND"
  printf '%s %s 0 0 0 0 0\n' "$1" "$_tp" > "$ESETLOG_CAND_ST"
}

checkpoint_step(){ # checkpoint_step <connection>, after agent_state_read and flow_look; 0 when this step confirms one
  _conn=$1
  [ -n "$_conn" ] && [ "$S_status" = connected ] && [ -n "$S_sent" ] && [ -n "$S_buffer" ] || return 1
  if [ ! -s "$ESETLOG_CAND" ] || [ ! -s "$ESETLOG_CAND_ST" ]; then checkpoint_drop; _checkpoint_snap "$_conn"; return 1; fi
  read -r _cc _tp _ts _s0 _b0 _ready _ka1 _ < "$ESETLOG_CAND_ST"
  if [ "$_cc" != "$_conn" ]; then checkpoint_drop; return 1; fi         # taken on another connection
  case "$_tp$_ts$_s0$_b0$_ready${_ka1:-x}" in ''|*[!0-9]*) checkpoint_drop; return 1;; esac
  if [ "$_ts" -eq 0 ]; then
    # not settled yet: the flow must have lasted from before the save until now, else a new candidate is taken
    _fl=""; [ ! -s "$ESETLOG_FLOW" ] || read -r _fl < "$ESETLOG_FLOW"
    case "$_fl" in ''|*[!0-9]*) _fl="";; esac
    if [ -z "$_fl" ] || [ "$_fl" -gt $(( _tp - ESETLOG_FLOW_BEFORE )) ]; then checkpoint_drop; return 1; fi
    [ "$S_mtime" -ge $(( _tp + ESETLOG_FLOW_AFTER )) ] || return 1
    _ready=0; [ "$S_buffer" -ne 0 ] || _ready=$(date +%s)
    printf '%s %s %s %s %s %s 0\n' "$_conn" "$_tp" "$S_mtime" "$S_sent" "$S_buffer" "$_ready" > "$ESETLOG_CAND_ST"
    return 1
  fi
  if [ "$_ready" -eq 0 ]; then
    [ "$S_mtime" -gt "$_ts" ] || return 1                            # a state newer than the one it settled on
    # keepalives and other control messages are counted as sent too: one per second is allowed for them
    if [ "$S_buffer" -eq 0 ] || [ "$S_sent" -ge $(( _s0 + _b0 + 5 + S_mtime - _ts )) ]; then _ready=$(date +%s); else return 1; fi
    printf '%s %s %s %s %s %s 0\n' "$_conn" "$_tp" "$_ts" "$_s0" "$_b0" "$_ready" > "$ESETLOG_CAND_ST"
  fi
  if [ "$_ka1" -eq 0 ]; then
    [ "$S_ka" -gt "$_ready" ] || return 1
    printf '%s %s %s %s %s %s %s\n' "$_conn" "$_tp" "$_ts" "$_s0" "$_b0" "$_ready" "$S_ka" > "$ESETLOG_CAND_ST"
    return 1                                                         # first keepalive after "ready": the next decides
  fi
  # a later keepalive, answered more than the grace after "ready": an answer cannot be matched to its keepalive, and
  # one up to that late may be for a keepalive sent before "ready" (keepalives go every 2 s, so two of them alone
  # would not tell)
  [ "$S_ka" -gt "$_ka1" ] && [ "$S_ack" -ge "$S_ka" ] && [ "$S_ack" -gt $(( _ready + ESETLOG_KEEPALIVE_GRACE )) ] || return 1
  mkdir -p "$(dirname "$ESETLOG_DELIVERED")"
  jq -c --arg c "$(date -u +%FT%TZ)" '{time, confirmed: $c, files}' "$ESETLOG_CAND" > "$ESETLOG_DELIVERED.tmp" 2>/dev/null && [ -s "$ESETLOG_DELIVERED.tmp" ] || { rm -f "$ESETLOG_DELIVERED.tmp"; return 1; }
  mv -f "$ESETLOG_DELIVERED.tmp" "$ESETLOG_DELIVERED"
  checkpoint_drop
}
