# shellcheck shell=sh
# shellcheck disable=SC2034  # several names set here are used only by the scripts that source delivery.sh
# delivery/agent.sh - the Wazuh agent as the guard observes it: its statistics files, its processes, its
# connection to a node (ss), its state file and its reader's statistics
# Part of delivery.sh, which sets the ESETLOG_ constants and sources this file (POSIX sh).

# --- the agent's files Wazuh documents (statistics files); the names before Wazuh 4.2 began with ossec- -------------
# agent_state_file: the agent's state file (ossec-agentd.state before Wazuh 4.2; the newer name when neither exists)
agent_state_file(){ for _sf in /var/ossec/var/run/wazuh-agentd.state /var/ossec/var/run/ossec-agentd.state; do [ -f "$_sf" ] && { echo "$_sf"; return 0; }; done; echo /var/ossec/var/run/wazuh-agentd.state; }
# reader_stats_file: the statistics file of the agent's reader (named ossec- before Wazuh 4.2;
# the newer name when neither exists)
reader_stats_file(){ for _sf in /var/ossec/var/run/wazuh-logcollector.state /var/ossec/var/run/ossec-logcollector.state; do [ -f "$_sf" ] && { echo "$_sf"; return 0; }; done; echo /var/ossec/var/run/wazuh-logcollector.state; }
agent_version(){ # the installed agent's version, from the agent itself (any way it was installed), else from dpkg
  _av=""
  for _ab in /var/ossec/bin/wazuh-control /var/ossec/bin/ossec-control; do
    [ -x "$_ab" ] || continue
    _av=$(timeout 10 "$_ab" info -v 2>/dev/null | sed -n 's/^v\{0,1\}\([0-9][0-9.]*\).*/\1/p' | head -n 1); [ -z "$_av" ] || break
  done
  # shellcheck disable=SC2016
  [ -n "$_av" ] || _av=$(dpkg-query -W -f '${db:Status-Status} ${Version}\n' wazuh-agent 2>/dev/null | sed -n 's/^installed \([0-9.]*\).*/\1/p')
  echo "$_av"
}

agent_queue_size(){ # messages the agent's send buffer holds (client_buffer of ossec.conf; 20000 when not found)
  _qs=$(sed -n 's|.*<queue_size>\([0-9][0-9]*\)</queue_size>.*|\1|p' /var/ossec/etc/ossec.conf 2>/dev/null | head -n 1)
  echo "${_qs:-20000}"
}

# --- the agent's processes as the system shows them (their names differ between versions) --------------------------
agent_pids(){ # the processes of the agent's service (its control group), one per line; nothing when not known
  _ag=$(systemctl show -p ControlGroup --value wazuh-agent 2>/dev/null)
  case "$_ag" in /*) cat "/sys/fs/cgroup$_ag/cgroup.procs" 2>/dev/null ;; esac
}
file_holder(){ # file_holder <path>: "<pid> <fd>" of a process holding <path> open; the agent's processes are looked at
  # first, then every process (an agent started outside its service)
  _fh=""; _fl=$(agent_pids | sed -n 's|^\([0-9][0-9]*\)$|/proc/\1/fd|p' | tr '\n' ' ')
  for _fs in "$_fl" "/proc/[0-9]*/fd"; do
    [ -n "${_fs% }" ] || continue
    # shellcheck disable=SC2086
    _fh=$(find $_fs -maxdepth 1 -lname "$1" 2>/dev/null | head -n 1)
    [ -z "$_fh" ] || break
  done
  [ -n "$_fh" ] || return 1
  _fh=${_fh#/proc/}; echo "${_fh%%/*} ${_fh##*/}"
}
fd_pos(){ sed -n 's/^pos:[[:space:]]*\([0-9][0-9]*\)$/\1/p' "/proc/$1/fdinfo/$2" 2>/dev/null; }   # fd_pos <pid> <fd>
# proc_state <pid>: the state letter of the process in /proc (R, S, D, T, Z...; empty: none)
proc_state(){ _ps=""; [ ! -r "/proc/$1/stat" ] || read -r _ _ _ps _ < "/proc/$1/stat" 2>/dev/null; echo "$_ps"; }
agent_link(){ # the agent's connection to a Wazuh node (1514/tcp) as ss shows it: L_pid (the process holding it, the
  # agent's wazuh-agentd), L_conn "<local>-<node>" (empty: none; several, separated by commas: changing), L_sendq
  # (bytes the node has not acknowledged yet), L_rcv (ms since data last came from the node; empty: not shown)
  L_pid=""; L_conn=""; L_sendq=""; L_rcv=""
  eval "$(ss -Htnpi state established '( dport = :1514 )' 2>/dev/null | awk '
    /^[0-9]/ { n++; q[n] = $2; c[n] = $3 "-" $4; if (match($0, /pid=[0-9]+/)) p[n] = substr($0, RSTART + 4, RLENGTH - 4) }
    n && match($0, /lastrcv:[0-9]+/) { r[n] = substr($0, RSTART + 8, RLENGTH - 8) }
    END {
      for (i = 1; i <= n; i++) { cc = cc (cc == "" ? "" : ",") c[i] }
      gsub(/[^]0-9A-Fa-f:.,%[-]/, "", cc); printf "L_conn=\047%s\047\n", cc
      if (n == 1) { printf "L_sendq=\047%s\047\nL_rcv=\047%s\047\nL_pid=\047%s\047\n", q[1] + 0, r[1], p[1] }
    }')"
  case "$L_rcv" in *[!0-9]*) L_rcv="" ;; esac; case "$L_pid" in *[!0-9]*) L_pid="" ;; esac
}
agent_queue(){ # agent_queue <reader pid> <agentd pid>: bytes waiting in the local socket the agent takes the reader's
  # messages from (the datagram socket of <agentd pid> the reader's is connected to, whatever its name); nothing when
  # it is not found
  ss -Hxanp 2>/dev/null | awk -v r="pid=$1," -v a="pid=$2," '
    $1 == "u_dgr" && index($0, r) && $8 ~ /^[0-9]+$/ && $8 != "0" { peer[$8] = 1 }
    $1 == "u_dgr" && index($0, a) && $6 ~ /^[0-9]+$/ { rq[$6] = $3 }
    END { for (i in rq) if (i in peer) { q += rq[i]; f = 1 } if (f) print q + 0 }'
}

# --- the agent's state file (wazuh-agentd.state) ----------------------------------------------------------------------
utc_epoch(){ # utc_epoch "YYYY-MM-DD HH:MM:SS": sets EPOCH to that time read as UTC, 0 if it is not one
  EPOCH=0
  case "$1" in [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]\ [0-9][0-9]:[0-9][0-9]:[0-9][0-9]) ;; *) return 0;; esac
  _y=${1%%-*}; _r=${1#*-}; _m=${_r%%-*}; _r=${_r#*-}; _d=${_r%% *}; _r=${_r#* }; _H=${_r%%:*}; _r=${_r#*:}; _M=${_r%%:*}; _S=${_r#*:}
  _m=${_m#0}; _d=${_d#0}; _H=${_H#0}; _M=${_M#0}; _S=${_S#0}
  if [ "$_m" -le 2 ]; then _y=$(( _y - 1 )); _m=$(( _m + 12 )); fi
  EPOCH=$(( (365 * _y + _y / 4 - _y / 100 + _y / 400 + (153 * (_m - 3) + 2) / 5 + _d - 719469) * 86400 + _H * 3600 + _M * 60 + _S ))
}
agent_state_read(){ # S_status, S_sent, S_buffer, S_ka and S_ack (epoch of the last keepalive and answer), S_mtime;
  # S_form=1 when every field the guard uses is there in the documented form. False when there is no state file.
  S_status=""; S_msg_sent=""; S_msg_buffer=""; S_last_keepalive=""; S_last_ack=""; S_sent=""; S_buffer=""; S_ka=0; S_ack=0; S_form=0
  _sf=$(agent_state_file)
  # mtime first: the text read next is not older than it
  S_mtime=$(stat -c %Y "$_sf" 2>/dev/null) || { S_mtime=0; return 1; }
  eval "$(sed -n "s/^\(status\|last_keepalive\|last_ack\|msg_sent\|msg_buffer\)='\([A-Za-z0-9 :-]*\)'\$/S_\1='\2'/p" "$_sf" 2>/dev/null)"
  case "$S_msg_sent" in ''|*[!0-9]*) ;; *) S_sent=$S_msg_sent;; esac
  case "$S_msg_buffer" in ''|*[!0-9]*) ;; *) S_buffer=$S_msg_buffer;; esac
  utc_epoch "$S_last_keepalive"; _k=$EPOCH; utc_epoch "$S_last_ack"; _a=$EPOCH
  # the agent writes local times without a zone: its unit runs it in UTC, an agent started some other way writes the
  # system's local time. The state file is written every 2 s, and while the agent is connected its last keepalive went
  # out a few seconds before: the difference, rounded to a quarter of an hour, is the zone's offset (kept per process
  # of wazuh-agentd, L_pid of agent_link)
  _co=0; _cp=""; _cs=0; [ ! -s "$ESETLOG_CLOCK" ] || read -r _cp _cs < "$ESETLOG_CLOCK" 2>/dev/null
  case "$_cs" in ''|*[!0-9-]*) _cs=0 ;; esac
  if [ -z "${L_pid:-}" ] || [ "$_cp" = "${L_pid:-}" ]; then _co=$_cs; fi
  if [ "$S_status" = connected ] && [ "$_k" -gt 0 ]; then
    _cd=$(( S_mtime - _k )); _cq=$(( (_cd >= 0 ? _cd + 450 : _cd - 450) / 900 * 900 ))
    if [ $(( _cd - _cq )) -ge -60 ] && [ $(( _cd - _cq )) -le 60 ] && [ "$_cq" -ge -54000 ] && [ "$_cq" -le 54000 ]; then
      _co=$_cq; [ -z "${L_pid:-}" ] || [ "$_cp $_cs" = "$L_pid $_cq" ] || echo "$L_pid $_cq" > "$ESETLOG_CLOCK" 2>/dev/null
    fi
  fi
  [ "$_k" -eq 0 ] || S_ka=$(( _k + _co )); [ "$_a" -eq 0 ] || S_ack=$(( _a + _co ))
  case "$S_status" in pending|connected|disconnected)
    if [ -n "$S_sent" ] && [ -n "$S_buffer" ] && { [ -z "$S_last_keepalive" ] || [ "$_k" -gt 0 ]; } &&
       { [ -z "$S_last_ack" ] || [ "$_a" -gt 0 ]; }; then S_form=1; fi ;;
  esac
  # times the guard cannot place (a keepalive or an answer after the file was written, or no keepalive for a minute
  # while connected) leave the file aside: the guard's checkpoint compares them with its own clock
  if [ "$S_form" = 1 ]; then
    if [ "$S_ka" -gt $(( S_mtime + 5 )) ] || [ "$S_ack" -gt $(( S_mtime + 5 )) ]; then S_form=0
    elif [ "$S_status" = connected ] && { [ "$S_ka" -eq 0 ] || [ $(( S_mtime - S_ka )) -gt 60 ]; }; then S_form=0; fi
  fi
  [ -n "$S_status" ]
}
# --- the reader's statistics (wazuh-logcollector.state) ----------------------------------------------------------------
reader_stats(){ # reader_stats <feed file>: R_bytes and R_lines read from it by the running reader since it started
  # (R_bytes counts the messages as the agent makes them, with what it adds to each line, not the file's bytes),
  # R_drops (messages of any feed file the reader dropped), R_mtime; R_form=1 when the file is in the documented form
  R_bytes=""; R_lines=""; R_drops=""; R_form=0
  _rs=$(reader_stats_file); R_mtime=$(stat -c %Y "$_rs" 2>/dev/null) || { R_mtime=0; return 1; }
  eval "$(jq -r --arg p "$1" --arg d "$ESETLOG_FEED_DIR/" '
      if (.global.files | type) == "array" then
        "R_form=1",
        ([.global.files[] | select(.location == $p)][0] // {} | "R_bytes=\(.bytes // "")", "R_lines=\(.events // "")"),
        "R_drops=\([.global.files[] | select((.location // "") | startswith($d)) | .targets[]? | .drops // 0] | add // 0)"
      else "R_form=0" end' "$_rs" 2>/dev/null | sed -n 's/^\(R_[a-z]*\)=\([0-9]*\)$/\1=\2/p')"
  case "$R_bytes" in *[!0-9]*) R_bytes="" ;; esac; case "$R_lines" in *[!0-9]*) R_lines="" ;; esac
  case "$R_drops" in *[!0-9]*) R_drops="" ;; esac
  [ "$R_form" = 1 ]
}
