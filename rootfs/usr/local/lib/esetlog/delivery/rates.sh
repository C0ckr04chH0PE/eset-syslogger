# shellcheck shell=sh
# shellcheck disable=SC2034  # the RP_ names are read by the scripts that source delivery.sh
# delivery/rates.sh - how fast events are written, fed and confirmed, and what follows from it for what waits: when it
# is fed, whether it is fed at all while events keep coming, when the event store reaches its limit
# Part of delivery.sh, which sets the ESETLOG_ constants and sources this file (POSIX sh).
#
# The guard takes a sample once a minute (rates_sample): the bytes written to the event files, fed to the agent and
# confirmed by the manager since the last sample, and what waits to be fed. A minute in which the feed had a backlog
# all along (more than a dose's bytes waiting at its start and at its end, feeding not held back) shows how fast the
# feed goes, whatever comes in: the fastest such minute of the last hour is kept as the feed's speed
# (ESETLOG_FEED_CAP), also across restarts. esetlog status and the state report read them (rates_report).

rates_sample(){ # rates_sample <held 0|1> [<epoch>]: a sample once ESETLOG_RATE_GAP s have passed since the last one (the
  # guard asks every 10 s; held: feeding is held back now). The first sample, and one after more than three gaps (the
  # guard did not run), only notes the positions. Writes ESETLOG_RATES_LAST, ESETLOG_RATES and ESETLOG_FEED_CAP.
  _rn=${2:-$(date +%s)}; _rt=0; _ru0=0; _rh0=1
  [ ! -s "$ESETLOG_RATES_LAST" ] || read -r _ _rt _ru0 _rh0 < "$ESETLOG_RATES_LAST"
  case "$_rt" in ''|*[!0-9]*) _rt=0 ;; esac
  case "$_ru0" in ''|*[!0-9]*) _ru0=0 ;; esac
  [ $(( _rn - _rt )) -ge "$ESETLOG_RATE_GAP" ] || return 0
  _ru=$(unfed); _ru=${_ru%% *}; case "$_ru" in ''|*[!0-9]*) _ru=0 ;; esac
  mkdir -p "$(dirname "$ESETLOG_RATES")" 2>/dev/null
  { echo "t $_rn $_ru $1"; event_files | sed 's/^/w /'; sed 's/^/f /' "$ESETLOG_FED" 2>/dev/null; delivered_lines | sed 's/^/c /'; } \
    > "$ESETLOG_RATES_LAST.new" || return 1
  _rs=$(( _rn - _rt ))
  if [ "$_rt" -gt 0 ] && [ "$_rs" -le $(( 3 * ESETLOG_RATE_GAP )) ]; then
    # per kind, the bytes each file (path and inode) grew by since the last sample; a file new since then counts whole,
    # a position that went back (fed again from the confirmed positions) counts nothing
    _rd=$({ sed 's/^/P /' "$ESETLOG_RATES_LAST"; sed 's/^/N /' "$ESETLOG_RATES_LAST.new"; } | awk '
      $2 == "t" { next }
      $1 == "P" { p[$2 " " $4 " " $5] = $3; next }
      { k = $2 " " $4 " " $5; d = (k in p) ? $3 - p[k] : $3; if (d > 0) s[$2] += d }
      END { printf "%.0f %.0f %.0f\n", s["w"], s["f"], s["c"] }')
    # busy: the feed had a backlog all along (more than a dose's bytes at the start and at the end, nothing held back)
    _rb=0
    if [ "$_rh0" = 0 ] && [ "$1" = 0 ] && [ "$_ru0" -ge "$ESETLOG_DOSE_BYTES" ] && [ "$_ru" -ge "$ESETLOG_DOSE_BYTES" ]; then _rb=1; fi
    { tail -n 59 "$ESETLOG_RATES" 2>/dev/null; echo "$_rn $_rs $_rd $_ru $1 $_rb"; } > "$ESETLOG_RATES.new" &&
      mv -f "$ESETLOG_RATES.new" "$ESETLOG_RATES"
    # the feed's speed: the fastest busy minute among the samples kept (kept as it is when there is none)
    _rc=$(awk 'NF >= 8 && $8 == 1 && $2 > 0 { r = int($4 / $2); if (r > m) { m = r; t = $1 } } END { if (m > 0) print m, t }' \
      "$ESETLOG_RATES" 2>/dev/null)
    if [ -n "$_rc" ]; then
      mkdir -p "$(dirname "$ESETLOG_FEED_CAP")" 2>/dev/null
      echo "$_rc" > "$ESETLOG_FEED_CAP.new" && mv -f "$ESETLOG_FEED_CAP.new" "$ESETLOG_FEED_CAP"
    fi
  fi
  mv -f "$ESETLOG_RATES_LAST.new" "$ESETLOG_RATES_LAST"
}

rates_now(){ # rates_now [<samples>] [<epoch>]: "<written> <fed> <confirmed>" in bytes a second over the last <samples>
  # samples (5: about five minutes); "-1 -1 -1" when there is none, or the newest is older than three gaps (the guard
  # takes none)
  tail -n "${1:-5}" "$ESETLOG_RATES" 2>/dev/null | awk -v now="${2:-$(date +%s)}" -v old=$(( 3 * ESETLOG_RATE_GAP )) '
    NF >= 8 { s += $2; w += $3; f += $4; c += $5; last = $1 }
    END { if (s > 0 && now - last <= old) printf "%.0f %.0f %.0f\n", w / s, f / s, c / s; else print "-1 -1 -1" }'
}

rates_cap(){ # "<bytes a second> <epoch>": the feed's speed as last measured (ESETLOG_FEED_CAP), "-1 0" when not yet
  awk 'NR == 1 && NF == 2 && $1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ && $1 > 0 { print $1, $2; f = 1 } END { if (!f) print "-1 0" }' \
    "$ESETLOG_FEED_CAP" 2>/dev/null || echo "-1 0"
}

rates_room(){ # rates_room <store limit MB> <disk high-water %>: bytes the event files may still grow by before the
  # retention deletes the oldest of them early (esetlog-cleanup): below the store's limit and below the high-water
  # mark of the root file system, whichever comes first
  _rm=$(find "$ESETLOG_EVENTS" -maxdepth 1 -type f -name 'eset-*.json*' -printf '%s\n' 2>/dev/null | awk '{ s += $1 } END { printf "%.0f\n", s }')
  _rf=$(df -P -B1 / 2>/dev/null | awk 'NR == 2 { print $2, $3 }')
  awk -v cap="$1" -v hw="$2" -v used="${_rm:-0}" -v disk="${_rf:-0 0}" 'BEGIN {
    r = cap * 1048576 - used; split(disk, d, " ")
    if (d[1] > 0) { h = d[1] * hw / 100 - d[2]; if (h < r) r = h }
    if (r < 0) r = 0; printf "%.0f\n", r }'
}

rates_predict(){ # rates_predict <bytes not fed> <written/s> <fed/s> <feed speed/s> <held 0|1> <room bytes>: prints
  # "<s until what waits is fed> <s until the event store is full> <word>" (-1: not known, or not to be expected);
  # reads no file. The feed goes at its measured speed, else (feeding on) at what it fed lately. Less than 1 MiB waiting
  # counts as nothing (it is fed within seconds). The words:
  #   yes      nothing waits, or the feed carries more than is written: the first number says when all is fed
  #   no       as much is written as the feed carries, or more: what waits grows (the second number: until when)
  #   held     feeding is held back (the manager does not answer): the first number is the time it takes once the
  #            manager answers again, the second until when the store holds what comes in meanwhile
  #   unknown  the feed's speed has not been measured yet
  awk -v u="$1" -v w="$2" -v f="$3" -v k="$4" -v h="$5" -v room="$6" 'BEGIN {
    sp = (k > 0) ? k : ((h == 0 && f > 0) ? f : -1)
    if (u < 1048576) { c = 0; word = (h == 1) ? "held" : "yes" }
    else if (sp <= 0 || w < 0) { c = -1; word = (h == 1) ? "held" : "unknown" }
    else if (sp > w) { c = int(u / (sp - w)) + 1; word = (h == 1) ? "held" : "yes" }
    else { c = -1; word = (h == 1) ? "held" : "no" }
    l = -1; if ((word == "no" || word == "held") && w > 0) l = int(room / w)
    printf "%.0f %.0f %s\n", c, l, word }'
}

rates_report(){ # rates_report <held 0|1> <store limit MB> <disk high-water %>: sets RP_written, RP_fed and
  # RP_confirmed (bytes a second over about the last five minutes), RP_speed and RP_speed_at (the feed's speed and
  # when it was measured), RP_unfed (bytes), RP_catch and RP_limit (s) and RP_word, as rates_now, rates_cap and
  # rates_predict give them (-1: not known). RP_limit is earlier when the oldest file that waits for the manager's
  # confirmation reaches RETENTION_DAYS first: the retention deletes it then, confirmed or not (esetlog-cleanup)
  _rr=$(rates_now 5); RP_written=${_rr%% *}; _rr=${_rr#* }; RP_fed=${_rr%% *}; RP_confirmed=${_rr#* }
  _rr=$(rates_cap); RP_speed=${_rr% *}; RP_speed_at=${_rr#* }
  _rr=$(unfed); RP_unfed=${_rr%% *}; case "$RP_unfed" in ''|*[!0-9]*) RP_unfed=0 ;; esac
  _rr=$(rates_predict "$RP_unfed" "$RP_written" "$RP_fed" "$RP_speed" "$1" "$(rates_room "$2" "$3")")
  RP_catch=${_rr%% *}; _rr=${_rr#* }; RP_limit=${_rr%% *}; RP_word=${_rr#* }
  _ro=$(oldest_unconfirmed); _rd=${RETENTION_DAYS:-7}; case "$_rd" in ''|*[!0-9]*|0*) _rd=7 ;; esac
  if [ -n "$_ro" ] && [ "$RP_limit" != -1 ]; then
    _ra=$(( _rd * 86400 - $(date +%s) + $(stat -c %Y "$_ro" 2>/dev/null || date +%s) )); [ "$_ra" -gt 0 ] || _ra=0
    [ "$_ra" -ge "$RP_limit" ] || RP_limit=$_ra
  fi
}
