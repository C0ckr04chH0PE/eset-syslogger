# shellcheck shell=sh
# shellcheck disable=SC2034
# delivery.sh - how the ESET events reach the Wazuh manager: the appliance feeds them to the Wazuh agent in doses and
# keeps its own account of what the manager has confirmed
#   . /usr/local/lib/esetlog/delivery.sh    (POSIX sh)
# Shared by the delivery guard (esetlog-watchdog), the hooks of the agent's unit, the retention and the status tools.
# SC2034 is off because several names set here are used only by the scripts that source this file.
#
# The receiver writes the events into hourly files (ESETLOG_EVENTS/eset-YYYYMMDD-HH.json, UTC), which the agent never
# reads. The guard copies their complete lines, in order, into a feed file (ESETLOG_FEED_DIR/eset-<time>-<n>.json), the
# one file of ESET events the agent is told to read, in doses of at most ESETLOG_DOSE_LINES lines, and appends a dose
# only once the agent's reader has read the one before (its position in the feed file, /proc). The appliance decides
# what the agent reads and when, and relies only on what every agent version does with a log file it is told to read:
#   * a feed file is created empty and written only once the reader holds it open, so it is read from its start; its
#     name is never used again, so no read position an agent kept for an earlier file can apply to it
#   * a dose has at most a quarter of the lines the reader takes from one file in one go (logcollector.max_lines), so
#     even the doses a slow reader finds in one go stay below it: the agents before 4.12, which drop the line that
#     follows a full batch, never meet a full batch of the feed
#   * nothing is fed while the manager does not answer or the agent's send buffer fills up: the events wait in their
#     files, and the agent holds at most one dose of them
#   * whenever something may have been lost on the way (another connection, another agent process, a message the agent
#     dropped, lines its reader skipped), the guard starts a new feed file and feeds again from what the manager has
#     confirmed (a rewind): an event may arrive twice, none is lost
# Confirmation (checkpoint_step, at every look of the guard): the manager answers each keepalive of the agent at once,
# on the same connection and in order, so an answer to a keepalive sent after a dose had left the agent proves that the
# dose has arrived.
#   candidate: the positions fed up to the last dose the reader has read through (the lines its statistics count, or
#              its position a look before), with the way to the manager open for ESETLOG_FLOW_BEFORE s
#   settled:   it stayed open ESETLOG_FLOW_AFTER s more: those lines are in the agent's send buffer
#   ready:     they have left it (the buffer was seen empty since, or that many messages and more were sent)
#   confirmed: the manager answered a keepalive sent after "ready", more than ESETLOG_KEEPALIVE_GRACE s after it, on the
#              connection the candidate was taken on
# The confirmed positions (with each event file's inode) go to delivered.json, and a rewind feeds again from there.
#
# What the guard reads about the agent: its state file (wazuh-agentd.state) and its reader's statistics
# (wazuh-logcollector.state), two statistics files Wazuh documents, and the system's own view of the agent's
# processes, whatever their names: which one holds the feed file open and how far it has read it (/proc), which one
# holds the connection to a Wazuh node and when data last came back on it (ss). The views are checked against each
# other while the agent runs; a statistics file that is missing or does not fit is left aside and the system's view
# decides alone (it confirms later and sends more again, it loses nothing). Details: docs/DESIGN.md.
ESETLOG_EVENTS=/var/log/eset
# in the event store, whose location the Wazuh rules match (rule 100600), and root's alone: the store is root's with
# the receiver's group and the sticky bit (esetlog-precreate), so the receiver may create files there but cannot rename
# or replace a directory root made; anything else found under this name is removed before root makes it (feed_new).
# The event files are read only by name (eset-YYYYMMDD-HH.json), as the regular file and inode listed, never through
# a symbolic link.
ESETLOG_FEED_DIR=/var/log/eset/feed
ESETLOG_FEED_SEQ=/var/lib/esetlog/feed.seq            # the last number a feed file got: none is given twice
ESETLOG_FEED_CUR=/run/esetlog/feed-current            # "<feed file> <epoch created>": the file doses go to
ESETLOG_FEED_RD=/run/esetlog/feed-reader              # "<pid> <fd> <epoch>": the process holding it open, since
ESETLOG_FED=/run/esetlog/fed                          # "<offset> <inode> <event file>" per line: fed since the rewind
ESETLOG_FEED_BASE=/run/esetlog/feed-base              # ESETLOG_FED when the current feed file was made
ESETLOG_JOURNAL=/run/esetlog/feed-journal             # "<feed bytes> <feed lines> <offset> <inode> <event file>" per dose
ESETLOG_DOSE=/run/esetlog/feed-dose                   # "<bytes> <lines> <epoch>" of the feed file after the last dose
ESETLOG_READ=/run/esetlog/feed-read                   # "<bytes> <epoch>": the reader seen at that position since
ESETLOG_READ_PREV=/run/esetlog/feed-read-prev         # "<bytes> <epoch>": the reader's position at the guard's last look
ESETLOG_DELIVERED=/var/lib/esetlog/delivered.json     # confirmed: {time, confirmed, files: [{path, offset, ino}]}
ESETLOG_CAND=/run/esetlog/checkpoint-candidate        # the positions of the candidate (as ESETLOG_FED)
ESETLOG_CAND_ST=/run/esetlog/checkpoint-candidate.state  # "<connection> <tp> <ts> <sent> <buffer> <ready> <ka1> <how>"
ESETLOG_CONN=/run/esetlog/agent-connection            # "<agentd pid>|<connection>": the connection the guard follows
ESETLOG_PROCS=/run/esetlog/agent-processes            # "<agentd pid> <reader pid>" the doses since the rewind went to
ESETLOG_FLOW=/run/esetlog/flowing-since               # epoch of the first look of the current open way (flow_look)
ESETLOG_UNSURE=/run/esetlog/delivery-uncertain        # something may have been lost (holds what): a rewind is due
ESETLOG_REWIND=/run/esetlog/rewind-at                 # the last rewind (holds its time)
ESETLOG_STOPPING=/run/esetlog/agent-stopping          # "<agentd pid>": that agent process is being stopped: no dose
ESETLOG_LOGPOS=/run/esetlog/agent-log-position        # "<inode> <size>": how far the agent's own log was examined
ESETLOG_CLOCK=/run/esetlog/agent-clock                # "<agentd pid> <s>": the zone offset of its state file's times
ESETLOG_VIEWS=/run/esetlog/agent-views                # "<agentd pid> <bad looks> <reader pid> <bad looks> <drops>"
ESETLOG_AGENT_LOG=/var/ossec/logs/ossec.log
ESETLOG_KEEPALIVE_GRACE=5     # s: keepalives (one every 2 s) may go out this long after the last answer
ESETLOG_ACK_MAX=25            # s: no answer for longer: the manager does not answer (also when no keepalive goes out)
ESETLOG_FLOW_BEFORE=6         # s of an open way before a candidate
ESETLOG_FLOW_AFTER=4          # s of an open way after it (the reader hands what it read to the agent within that time)
ESETLOG_DRAIN_SYS=25          # s: without the agent's state file a settled candidate counts as ready this much later,
                              #   when nothing waits in the connection (a full send buffer, 20000 messages at 1000 per
                              #   second, has left by then)
ESETLOG_MAX_LINES=1000        # logcollector.max_lines (agentconf.sh): lines the reader takes from a file in one go
ESETLOG_DOSE_LINES=250        # a dose has at most a quarter
ESETLOG_DOSE_BYTES=1048576    # and at most this many bytes (a line is never longer than 64 KiB)
ESETLOG_FEED_ROTATE=33554432  # bytes: a new feed file once the current one is this large and read to its end
ESETLOG_REWIND_GAP=30         # s: at most one rewind within this time (what happens meanwhile waits for the next)
ESETLOG_VIEW_BAD=30           # looks in a row (half a minute) a statistics file does not fit before it is left aside

# --- the agent's files Wazuh documents (statistics files); the names before Wazuh 4.2 began with ossec- -------------
agent_state_file(){ for _sf in /var/ossec/var/run/wazuh-agentd.state /var/ossec/var/run/ossec-agentd.state; do [ -f "$_sf" ] && { echo "$_sf"; return 0; }; done; echo /var/ossec/var/run/wazuh-agentd.state; }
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

# --- the feed --------------------------------------------------------------------------------------------------------
feed_current(){ _fc=""; [ ! -s "$ESETLOG_FEED_CUR" ] || read -r _fc _ < "$ESETLOG_FEED_CUR"; echo "$_fc"; }
feed_dose(){ # D_bytes, D_lines: the current feed file after the last dose; D_at: when it was appended
  D_bytes=0; D_lines=0; D_at=0; [ ! -s "$ESETLOG_DOSE" ] || read -r D_bytes D_lines D_at < "$ESETLOG_DOSE"
  case "$D_bytes$D_lines$D_at" in ''|*[!0-9]*) D_bytes=0; D_lines=0; D_at=0 ;; esac
}
feed_dir(){ # ESETLOG_FEED_DIR as root's own directory (0750): a link or a directory someone else made under its name
  # (the receiver may create entries in the event store) is removed, not followed, and the directory made anew
  mkdir -p "$(dirname "$ESETLOG_FEED_DIR")" 2>/dev/null
  for _ in 1 2; do
    mkdir -m 0750 "$ESETLOG_FEED_DIR" 2>/dev/null
    if [ -d "$ESETLOG_FEED_DIR" ] && [ ! -L "$ESETLOG_FEED_DIR" ] && [ "$(stat -c %u "$ESETLOG_FEED_DIR" 2>/dev/null)" = 0 ]; then
      chmod 0750 "$ESETLOG_FEED_DIR" 2>/dev/null; return 0
    fi
    rm -rf -- "$ESETLOG_FEED_DIR" 2>/dev/null
  done
  return 1
}
feed_new(){ # a new, empty feed file the doses go to from now on; every other feed file is removed
  mkdir -p "$(dirname "$ESETLOG_FEED_SEQ")" "$(dirname "$ESETLOG_FEED_CUR")" 2>/dev/null
  feed_dir || return 1
  _fn=0; [ ! -s "$ESETLOG_FEED_SEQ" ] || read -r _fn < "$ESETLOG_FEED_SEQ"; case "$_fn" in ''|*[!0-9]*) _fn=0 ;; esac
  _fn=$(( _fn + 1 )); echo "$_fn" > "$ESETLOG_FEED_SEQ.tmp" && mv -f "$ESETLOG_FEED_SEQ.tmp" "$ESETLOG_FEED_SEQ"
  # the time and a number: no name is ever used twice, even after the number was lost
  _ff="$ESETLOG_FEED_DIR/eset-$(date -u +%Y%m%dT%H%M%S)-$(printf '%06d' "$_fn").json"
  find "$ESETLOG_FEED_DIR" -maxdepth 1 -type f -name 'eset-*.json' -delete 2>/dev/null
  install -m 0640 -o root -g root /dev/null "$_ff" 2>/dev/null || return 1
  printf '%s %s\n' "$_ff" "$(date +%s)" > "$ESETLOG_FEED_CUR"
  echo "0 0 $(date +%s)" > "$ESETLOG_DOSE"; rm -f "$ESETLOG_FEED_RD" "$ESETLOG_READ" "$ESETLOG_READ_PREV" "$ESETLOG_PROCS"
}
feed_base_set(){ # the positions the current feed file starts from: what was fed so far (after a rewind: what the
  # manager confirmed); the doses written to it since are noted in the journal
  cp -f "$ESETLOG_FED" "$ESETLOG_FEED_BASE" 2>/dev/null || : > "$ESETLOG_FEED_BASE"
  : > "$ESETLOG_JOURNAL"
}
feed_reader(){ # FR_pid, FR_fd: the process holding the current feed file open (the agent's reader); false when none
  FR_pid=""; FR_fd=""; _rf=$(feed_current); [ -n "$_rf" ] || return 1
  if [ -s "$ESETLOG_FEED_RD" ]; then
    read -r FR_pid FR_fd _ < "$ESETLOG_FEED_RD"
    [ "$(readlink "/proc/$FR_pid/fd/$FR_fd" 2>/dev/null)" = "$_rf" ] && return 0
    FR_pid=""; FR_fd=""; rm -f "$ESETLOG_FEED_RD"
  fi
  _rh=$(file_holder "$_rf") || return 1
  FR_pid=${_rh% *}; FR_fd=${_rh#* }; echo "$FR_pid $FR_fd $(date +%s)" > "$ESETLOG_FEED_RD"
}

# --- positions: fed (since the last rewind) and confirmed (delivered.json) ---------------------------------------------
event_files(){ # "<size> <inode> <path>" of every hourly event file, oldest first: regular files named exactly
  # eset-YYYYMMDD-HH.json (the receiver may create others there; no such name holds a space or a line end)
  find "$ESETLOG_EVENTS" -maxdepth 1 -type f -regextype posix-extended -regex '.*/eset-[0-9]{8}-[0-9]{2}\.json' \
    -printf '%s %i %p\n' 2>/dev/null | sort -k3
}
delivered_lines(){ # "<offset> <inode> <path>" per file the manager has confirmed (inode 0: not noted); the copy of
  # the confirmation before stands in when the file is damaged
  for _dl in "$ESETLOG_DELIVERED" "$ESETLOG_DELIVERED.prev"; do
    jq -e '.files | type == "array"' "$_dl" >/dev/null 2>&1 || continue
    jq -r '.files[] | select((.path | type) == "string") | "\(.offset // 0 | tonumber) \(.ino // 0) \(.path)"' "$_dl" 2>/dev/null
    return 0
  done
}
delivered_time(){ jq -r '.time // empty' "$ESETLOG_DELIVERED" 2>/dev/null; }          # time of the confirmed positions
delivered_offset(){ # delivered_offset <file>: the confirmed position of an event file, nothing when there is none
  jq -r --arg p "$1" '(.files // [])[] | select(.path==$p) | .offset' "$ESETLOG_DELIVERED" 2>/dev/null | tail -n 1
}
delivered_age(){ # seconds since the last confirmation, nothing when there has been none
  [ -s "$ESETLOG_DELIVERED" ] && echo $(( $(date +%s) - $(stat -c %Y "$ESETLOG_DELIVERED") ))
}
fed_offset(){ awk -v p="$1" '$3 == p {print $1}' "$ESETLOG_FED" 2>/dev/null | tail -n 1; }   # fed_offset <file>
through_bytes(){ # through_bytes <lines>: the bytes of the current feed file up to the end of the last dose within
  # <lines> lines (the reader's statistics count lines; their bytes include what the agent adds to each line)
  awk -v l="$1" '$2 <= l { b = $1 } END { print b + 0 }' "$ESETLOG_JOURNAL" 2>/dev/null
}
fed_at(){ # fed_at <bytes>: "<offset> <inode> <event file>" as fed up to <bytes> of the current feed file: its starting
  # positions with every dose that ends there or before
  { cat "$ESETLOG_FEED_BASE" 2>/dev/null; awk -v r="$1" '$1 <= r { print $3, $4, $5 }' "$ESETLOG_JOURNAL" 2>/dev/null; } |
    awk 'NF >= 3 { if (!($3 in o)) n[++c] = $3; o[$3] = $1; i[$3] = $2 } END { for (k = 1; k <= c; k++) print o[n[k]], i[n[k]], n[k] }'
}
beyond_confirmed(){ # beyond_confirmed <positions file>: true when it is past what the manager has confirmed for a file
  { delivered_lines; echo "--"; cat "$1" 2>/dev/null; } | awk '
    $0 == "--" { e = 1; next } !e { d[$3] = $1; next } { if (($3 in d) ? d[$3] < $1 : $1 > 0) b = 1 } END { exit b ? 0 : 1 }'
}
fed_reset(){ # what is fed from now on starts where the manager has confirmed: per event file its confirmed position
  # (same inode; a file without one is fed from its beginning, one shorter than it from its end)
  mkdir -p "$(dirname "$ESETLOG_FED")"
  { delivered_lines; echo "--"; event_files; } | awk '
    $0 == "--" { e = 1; next }
    !e { d[$3] = $1; di[$3] = $2; next }
    { o = 0; if ($3 in d && (di[$3] == 0 || di[$3] == $2)) { o = d[$3]; if (o > $1) o = $1 }; print o, $2, $3 }' > "$ESETLOG_FED.tmp" &&
    mv -f "$ESETLOG_FED.tmp" "$ESETLOG_FED"
}
unfed(){ # "<bytes> <files>" written to the event files and not fed yet
  { cat "$ESETLOG_FED" 2>/dev/null; echo "--"; event_files; } | awk '
    $0 == "--" { e = 1; next } !e { f[$3] = $1; fi[$3] = $2; next }
    { o = ($3 in f && fi[$3] == $2) ? f[$3] : 0; if ($1 > o) { b += $1 - o; n++ } } END { printf "%d %d\n", b, n }'
}
unconfirmed(){ # "<bytes> <files>" written to the event files and not confirmed by the manager
  { delivered_lines; echo "--"; event_files; } | awk '
    $0 == "--" { e = 1; next } !e { f[$3] = $1; fi[$3] = $2; next }
    { o = ($3 in f && (fi[$3] == 0 || fi[$3] == $2)) ? f[$3] : 0; if ($1 > o) { b += $1 - o; n++ } } END { printf "%d %d\n", b, n }'
}
all_confirmed(){ ! beyond_confirmed "$ESETLOG_FED"; }   # true when the manager has confirmed everything fed so far

dose_append(){ # dose_append <event file> <offset> <inode> <feed file> [rest]: appends the complete lines of <event
  # file> from <offset>, at most ESETLOG_DOSE_LINES of them and ESETLOG_DOSE_BYTES (a longer single line whole), to
  # <feed file> in one write; with "rest" everything from <offset> to the end as one line, given a line end. The event
  # file is read only while it is the regular file of that inode, the feed file written only while it exists, neither
  # through a symbolic link. Prints "<bytes taken> <lines> <bytes written>", nothing when no complete line is there
  # yet. perl is Essential in Debian.
  perl -e '
    use Fcntl qw(O_RDONLY O_WRONLY O_APPEND O_NOFOLLOW O_NONBLOCK);
    my ($src, $off, $ino, $maxb, $maxl, $dst, $rest) = @ARGV;
    sysopen(my $in, $src, O_RDONLY | O_NOFOLLOW | O_NONBLOCK) or exit 2;
    my @st = stat($in); exit 2 unless @st && -f _ && $st[1] == $ino;
    binmode($in); seek($in, $off, 0) or exit 2;
    my $buf = ""; my ($end, $lines, $add) = (0, 0, "");
    if ($rest eq "rest") {
      my $more; while (length($buf) < 67108864 && read($in, $more, 1048576)) { $buf .= $more }
      ($end, $lines) = (length($buf), 1); $add = "\n" if $end > 0 && substr($buf, -1) ne "\n";
    } else {
      my $got = read($in, $buf, $maxb); exit 3 unless defined $got;
      while ($lines < $maxl) { my $i = index($buf, "\n", $end); last if $i < 0; $end = $i + 1; $lines++; }
      if ($end == 0 && $got == $maxb) {        # one line longer than a dose: taken whole (up to 64 MiB)
        my $more; while (length($buf) < 67108864 && read($in, $more, 1048576)) {
          $buf .= $more; my $i = index($buf, "\n", $maxb); if ($i >= 0) { ($end, $lines) = ($i + 1, 1); last } }
      }
    }
    exit 0 if $end == 0;
    my $out_buf = substr($buf, 0, $end) . $add;
    sysopen(my $out, $dst, O_WRONLY | O_APPEND | O_NOFOLLOW) or exit 4; binmode($out);
    my $w = syswrite($out, $out_buf); exit 5 unless defined $w && $w == length($out_buf);
    close($out) or exit 6;
    print "$end $lines " . length($out_buf) . "\n";' \
    "$1" "$2" "$3" "$ESETLOG_DOSE_BYTES" "$ESETLOG_DOSE_LINES" "$4" "${5:-}"
}
feed_once(){ # one dose from the oldest event file with complete lines not fed yet into the current feed file: 0 fed,
  # 1 nothing to feed, 2 the feed file is not as the guard left it or a dose could not be written whole (FO_WHY; a
  # rewind is due). A file whose rest is a line without its end is passed over while it may still grow; an older one
  # that has not grown for 2 minutes (its writer ended in the middle of a line) gives that rest as a line of its own.
  FO_WHY=""
  _of=$(feed_current); if [ -z "$_of" ] || [ ! -f "$_of" ]; then FO_WHY="the feed file $_of is missing"; return 2; fi
  feed_dose
  [ "$(stat -c %s "$_of" 2>/dev/null)" = "$D_bytes" ] || { FO_WHY="the feed file $_of is not as the guard left it ($(stat -c %s "$_of" 2>/dev/null) bytes, $D_bytes fed)"; return 2; }
  _ol=$({ cat "$ESETLOG_FED" 2>/dev/null; echo "--"; event_files; } | awk '
    $0 == "--" { e = 1; next } !e { f[$3] = $1; fi[$3] = $2; next }
    { o = ($3 in f && fi[$3] == $2) ? f[$3] : 0; if ($1 > o) print o, $2, $3 }')
  [ -n "$_ol" ] || return 1
  _on=$(event_files | tail -n 1); _on=${_on##* }                  # the newest event file
  while read -r _oo _oi _op; do
    [ -n "$_op" ] || continue
    _oa=$(dose_append "$_op" "$_oo" "$_oi" "$_of") || { FO_WHY="a dose of $_op could not be written to $_of (exit $?)"; return 2; }
    if [ -z "$_oa" ] && [ "$_op" != "$_on" ] && [ $(( $(date +%s) - $(stat -c %Y "$_op" 2>/dev/null || echo 0) )) -ge 120 ]; then
      _oa=$(dose_append "$_op" "$_oo" "$_oi" "$_of" rest) || { FO_WHY="a dose of $_op could not be written to $_of (exit $?)"; return 2; }
      logger -t esetlog-watchdog "WARNING: $_op ends in a line without its end (its writer stopped there): fed as it is"
    fi
    [ -n "$_oa" ] || continue
    # shellcheck disable=SC2086
    set -- $_oa
    printf '%s %s %s\n' "$(( D_bytes + $3 ))" "$(( D_lines + $2 ))" "$(date +%s)" > "$ESETLOG_DOSE"
    # the event file's position: replaced (or added) in the list of what was fed, and noted with the dose
    { awk -v p="$_op" '$3 != p' "$ESETLOG_FED" 2>/dev/null; echo "$(( _oo + $1 )) $_oi $_op"; } > "$ESETLOG_FED.tmp" &&
      mv -f "$ESETLOG_FED.tmp" "$ESETLOG_FED"
    echo "$(( D_bytes + $3 )) $(( D_lines + $2 )) $(( _oo + $1 )) $_oi $_op" >> "$ESETLOG_JOURNAL"
    return 0
  done <<EOF
$_ol
EOF
  return 1
}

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

# --- the way to the manager and the checkpoint -----------------------------------------------------------------------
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
checkpoint_drop(){ rm -f "$ESETLOG_CAND" "$ESETLOG_CAND_ST"; }
checkpoint_settled(){ # true once the lines of the candidate are in the agent's send buffer
  _x=""; [ ! -s "$ESETLOG_CAND_ST" ] || read -r _ _ _x _ < "$ESETLOG_CAND_ST"
  case "$_x" in ''|0|*[!0-9]*) return 1;; esac
}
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
