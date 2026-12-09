# shellcheck shell=sh
# outage.sh - helpers shared by the outage guard (esetlog-watchdog) and the tools that must respect it
#   . /usr/local/lib/esetlog/outage.sh    (POSIX sh)
# While no reader follows the hourly files (the guard has paused the agent's reader, or the agent is not running),
# the receiver's output is pinned to one file, named in the rsyslog lookup table /run/esetlog/freeze.json (empty
# value: the hourly files).
ESETLOG_FREEZE=/run/esetlog/freeze.json
ESETLOG_PAUSE_FLAG=/run/esetlog/logcollector-paused     # exists while the reader is paused (holds the pause time)
ESETLOG_PAUSE_REASON=/run/esetlog/pause-reason          # outage: manager not answering; buffer: send buffer filling up

freeze_table(){ # freeze_table <file-or-empty>: the lookup table text for <file>
  printf '{ "version": 1, "nomatch": "", "type": "string", "table": [ { "index": "file", "value": "%s" } ] }\n' "$1"
}
pinned_file(){ # prints the pinned event file, nothing when the hourly files are written
  sed -n 's/.*"index": *"file", *"value": *"\([^"]*\)".*/\1/p' "$ESETLOG_FREEZE" 2>/dev/null | head -n 1
}
is_pinned(){ # true while a file is pinned (starts no process)
  _pl=""; [ ! -r "$ESETLOG_FREEZE" ] || read -r _pl < "$ESETLOG_FREEZE"
  case "$_pl" in *'"index": "file", "value": ""'*|'') return 1;; esac
}
pin_file(){ # pin_file <file-or-empty>: rsyslog writes <file> until unpinned (the table is reloaded on HUP)
  mkdir -p "$(dirname "$ESETLOG_FREEZE")"
  # a temporary file per process: the guard and a hook of the agent's unit can pin at the same moment (a start of
  # the appliance), and with a shared one the second would find it already moved
  _pt="$ESETLOG_FREEZE.$$"
  { freeze_table "$1" > "$_pt" && chmod 0644 "$_pt" && mv -f "$_pt" "$ESETLOG_FREEZE"; } || rm -f "$_pt"
  # HUP to the main process only (a signal to the whole unit would end the helpers of its start), and only once the
  # receiver has started: during its start the main process exists before rsyslogd runs, and a HUP then ends the
  # start. A receiver that is not running reads the table when it starts.
  _pi=0
  while [ "$(systemctl is-active rsyslog 2>/dev/null)" = activating ] && [ "$_pi" -lt 30 ]; do sleep 1; _pi=$((_pi + 1)); done
  ! systemctl is-active -q rsyslog || systemctl kill --kill-whom=main -s HUP rsyslog 2>/dev/null
}
outage_in_progress(){ # true while the reader is paused or the output is still pinned
  [ -f "$ESETLOG_PAUSE_FLAG" ] || [ -n "$(pinned_file)" ]
}
event_store_mb(){ # size of the event store in MB: the hourly event files only (ESET's own products, when installed
  # on the appliance, log to subdirectories of /var/log/eset, which are not events)
  find /var/log/eset -maxdepth 1 -type f -name 'eset-*.json*' -printf '%s\n' 2>/dev/null | awk '{s += $1} END {printf "%d\n", s / 1048576}'
}
pause_note(){ # one line for the status tools while the reader is paused, nothing otherwise
  [ -f "$ESETLOG_PAUSE_FLAG" ] || return 0
  if [ "$(cat "$ESETLOG_PAUSE_REASON" 2>/dev/null)" = buffer ]; then
    echo "event reading held back since $(cat "$ESETLOG_PAUSE_FLAG") (the agent is sending a backlog; reading continues when its buffer is empty)"
  else
    echo "event reading PAUSED since $(cat "$ESETLOG_PAUSE_FLAG") (the agent has no manager, esetlog doctor tells why): events accumulate in /var/log/eset and are delivered once the agent is connected again"
  fi
}
