# shellcheck shell=sh
# shellcheck disable=SC2034  # several names set here are used only by the scripts that source delivery.sh
# delivery/store.sh - the event store and the positions in it: what has been fed since the last rewind and
# what the manager has confirmed (delivered.json)
# Part of delivery.sh, which sets the ESETLOG_ constants and sources this file (POSIX sh).

# --- positions: fed (since the last rewind) and confirmed (delivered.json) --------------------------------------------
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
event_file_hour(){ # event_file_hour <path>: the UTC hour its events were written in (eset-YYYYMMDD-HH.json), as
  # YYYY-MM-DDTHH:00:00Z
  printf '%s\n' "${1##*/}" | sed -n 's/^eset-\([0-9]\{4\}\)\([0-9]\{2\}\)\([0-9]\{2\}\)-\([0-9]\{2\}\)\.json$/\1-\2-\3T\4:00:00Z/p'
}
oldest_unconfirmed(){ # the path of the oldest event file with bytes the manager has not confirmed, nothing when none
  { delivered_lines; echo "--"; event_files; } | awk '
    $0 == "--" { e = 1; next } !e { f[$3] = $1; fi[$3] = $2; next }
    { o = ($3 in f && (fi[$3] == 0 || fi[$3] == $2)) ? f[$3] : 0; if ($1 > o) { print $3; exit } }'
}
