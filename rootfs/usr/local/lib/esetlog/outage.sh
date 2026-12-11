# shellcheck shell=sh
# outage.sh - helpers shared by the delivery guard (esetlog-watchdog) and the tools that must respect it
#   . /usr/local/lib/esetlog/outage.sh    (POSIX sh)
# While the manager does not answer, or the agent's send buffer fills up, the guard feeds the agent nothing and the
# events wait in their hourly files (delivery.sh).
ESETLOG_PAUSE_FLAG=/run/esetlog/feed-paused             # exists while feeding is held back (holds since when)
ESETLOG_PAUSE_REASON=/run/esetlog/pause-reason          # outage: manager not answering; buffer: send buffer filling up

outage_in_progress(){ # true while the guard holds the events back because the manager does not answer
  [ -f "$ESETLOG_PAUSE_FLAG" ] && [ "$(cat "$ESETLOG_PAUSE_REASON" 2>/dev/null)" = outage ]
}
event_store_mb(){ # size of the event store in MB: the hourly event files only (ESET's own products, when installed
  # on the appliance, log to subdirectories of /var/log/eset, which are not events; the feed is a copy)
  find /var/log/eset -maxdepth 1 -type f -name 'eset-*.json*' -printf '%s\n' 2>/dev/null | awk '{s += $1} END {printf "%d\n", s / 1048576}'
}
pause_note(){ # one line for the status tools while feeding is held back, nothing otherwise
  [ -f "$ESETLOG_PAUSE_FLAG" ] || return 0
  if [ "$(cat "$ESETLOG_PAUSE_REASON" 2>/dev/null)" = buffer ]; then
    echo "event feeding held back since $(cat "$ESETLOG_PAUSE_FLAG") (the agent is sending a backlog; feeding goes on when its buffer has emptied)"
  else
    echo "event feeding PAUSED since $(cat "$ESETLOG_PAUSE_FLAG") (the agent has no manager that answers, esetlog doctor tells why): events wait in /var/log/eset and are fed once the manager answers again"
  fi
}
