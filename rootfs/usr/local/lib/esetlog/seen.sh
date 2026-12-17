# shellcheck shell=sh
# seen.sh - what ESET sends, by sender and by event type: when it last came, how much of it in the last full hour, and
# whether it came every day (the self-check warns when such a sender or type falls silent)
#   . /usr/local/lib/esetlog/seen.sh    (POSIX sh; reads the source lists of the configuration, which the caller has
#                                        read: ESET_SYSLOG_SOURCES, ECOS_SOURCES, TEST_SOURCES)
# Built from the receiver's own records: eset-audit.log, a line for each message other than a heartbeat (its sender's
# address and its type), and heartbeat.log, a line for each heartbeat. The sender is the ESET service whose source
# addresses hold the address: protect (ESET PROTECT), ecos (ESET Cloud Office Security), test (the test sources), or
# other; the appliance's own objects (the local socket) do not count. The summary (ESETLOG_SEEN) keeps, for each
# sender and for each type of a sender, its last time, on how many days in a row it came up to the day of that time,
# and its count in the hour of that time and in the hour with lines before it; and how far each log was read.
# The self-check brings it up to date every 10 minutes (seen_update); esetlog status and the state report read it
# with what the logs gained since (seen_view), without writing.
#   seen_update                          read what the logs gained, keep the summary
#   seen_view                            the summary with what the logs gained since it was kept (stdout)
#   seen_report [<view file>] [<now>]    sets SN_protect_event, SN_protect_beat, SN_ecos_event, SN_ecos_beat (the
#                                        last time, epoch, -1: none), SN_senders_hour, SN_types_hour,
#                                        SN_types_last, SN_types_daily (the strings of the state report)
#   seen_silent <now> <since> <limit s> [<view file>]   what came every day and has been silent for longer than the
#                                        limit, counted from since at the earliest: lines "<sender> <type> <last>"
#                                        (type -: nothing at all came from that sender); the types of a silent
#                                        sender are not listed
#   seen_last <hb|ev> <sender> [<type>] [<view file>]   the last time of one entry (epoch; nothing: never)
ESETLOG_SEEN=/var/lib/esetlog/seen
ESETLOG_SEEN_AUDIT=/var/log/esetlog/eset-audit.log
ESETLOG_SEEN_BEAT=/var/log/esetlog/heartbeat.log
ESETLOG_SEEN_DAYS=7                     # came on each of so many days in a row: watched for silence, for so many days

# the summary's lines: "pos <audit|beat> <inode> <offset>": how far a log was read; "<hb|ev> <sender> <type> <last>
# <days in a row> <hour> <count> <hour before> <count>": type - stands for the sender as a whole, hours are counted
# from the epoch (-1: none). An entry not seen for 35 days is dropped; a sender keeps at most 64 types, more are
# counted as (more)
_SEEN_AWK='
function epoch(s,   y, m, d) {
  y = substr(s, 1, 4) + 0; m = substr(s, 6, 2) + 0; d = substr(s, 9, 2) + 0
  if (m <= 2) { y--; m += 12 }
  return (365 * y + int(y / 4) - int(y / 100) + int(y / 400) + int((153 * (m - 3) + 2) / 5) + d - 719469) * 86400 \
    + substr(s, 12, 2) * 3600 + substr(s, 15, 2) * 60 + substr(s, 18, 2)
}
function ipnum(a,   p) { split(a, p, "."); return ((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4] }
function nets(list, tag,   e, n, i, x, b) {
  n = split(list, e, " ")
  for (i = 1; i <= n; i++) {
    x = e[i]; b = 32
    if (index(x, "/")) { b = substr(x, index(x, "/") + 1) + 0; x = substr(x, 1, index(x, "/") - 1) }
    nn++; NET[nn] = ipnum(x); DIV[nn] = 2 ^ (32 - b); TAG[nn] = tag
  }
}
function sender(ip,   n, i) {
  if (ip == "127.0.0.1") return ""
  if (ip !~ /^[0-9]+[.][0-9]+[.][0-9]+[.][0-9]+$/) return "other"
  n = ipnum(ip)
  for (i = 1; i <= nn; i++) if (int(n / DIV[i]) == int(NET[i] / DIV[i])) return TAG[i]
  return "other"
}
function note(k, t,   d, ld, h, kp) {
  h = int(t / 3600)
  if (!(k in LAST)) {
    LAST[k] = t; RUN[k] = 1; HOUR[k] = h; CNT[k] = 1; PHOUR[k] = -1; PCNT[k] = 0
    split(k, kp, " "); if (kp[3] != "-") NT[kp[2]]++
    return
  }
  d = int(t / 86400); ld = int(LAST[k] / 86400)
  if (d == ld + 1) RUN[k]++; else if (d > ld + 1) RUN[k] = 1
  if (h == HOUR[k]) CNT[k]++
  else if (h > HOUR[k]) { PHOUR[k] = HOUR[k]; PCNT[k] = CNT[k]; HOUR[k] = h; CNT[k] = 1 }
  else if (h == PHOUR[k]) PCNT[k]++
  if (t > LAST[k]) LAST[k] = t
}
function line(s,   f, t, snd, p, ty) {
  if (s !~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]/) return
  split(s, f, " "); if (substr(f[2], 1, 5) != "peer=") return
  snd = sender(substr(f[2], 6)); if (snd == "") return
  t = epoch(s)
  if (index(s, " status=") == 0) { if (s ~ / HEARTBEAT$/) note("hb " snd " -", t); return }
  note("ev " snd " -", t)
  p = substr(s, index(s, " status="))
  if (match(p, / type=[^ ]+/)) {
    ty = substr(p, RSTART + 6, RLENGTH - 6)
    if (ty !~ /^[A-Za-z0-9_.-]+$/ || length(ty) > 64) ty = "(other)"
    if (!(("ev " snd " " ty) in LAST) && NT[snd] >= 64) ty = "(more)"
    note("ev " snd " " ty, t)
  }
}
BEGIN {
  nets(prot, "protect"); nets(ecos, "ecos"); nets(test, "test")
  while ((getline r < tab) > 0) {
    if (split(r, f, " ") != 9 || f[1] == "pos" || f[4] < now - 35 * 86400) continue
    k = f[1] " " f[2] " " f[3]
    LAST[k] = f[4] + 0; RUN[k] = f[5] + 0; HOUR[k] = f[6] + 0; CNT[k] = f[7] + 0; PHOUR[k] = f[8] + 0; PCNT[k] = f[9] + 0
    if (f[3] != "-") NT[f[2]]++
  }
  close(tab); split(ap, A, " "); split(hp, H, " ")
}
# a line \001<tag> ends a part of the stream: a its audit log part, h its heartbeat part (r: a rotated copy). Its
# bytes are counted to where its last complete line ends: a line still being written, glued to the tag, is read again
# next time
{
  if (index($0, "\001")) {
    g = substr($0, index($0, "\001") + 1)
    if (g == "a") ause = used; else if (g == "h") huse = used
    used = 0; next
  }
  used += length($0) + 1
  line($0)
}
END {
  printf "pos audit %s %.0f\n", A[1], A[2] + ause
  printf "pos beat %s %.0f\n", H[1], H[2] + huse
  for (k in LAST) printf "%s %.0f %d %.0f %d %.0f %d\n", k, LAST[k], RUN[k], HOUR[k], CNT[k], PHOUR[k], PCNT[k]
}'

_seen_read(){ # _seen_read <command...>: runs it with the receiver's rights (its logs), as root; else as it is
  if [ "$(id -u)" = 0 ] && id esetlog >/dev/null 2>&1; then setpriv --reuid=esetlog --regid=esetlog --clear-groups -- "$@"
  else "$@"; fi
}
_seen_pos(){ # _seen_pos <audit|beat>: how far the summary read that log, "<inode> <offset>" ("- 0": not yet)
  _sp_p=""; [ ! -s "$ESETLOG_SEEN" ] || _sp_p=$(awk -v n="$1" '$1 == "pos" && $2 == n { print $3, $4; exit }' "$ESETLOG_SEEN" 2>/dev/null)
  case "$_sp_p" in *[!0-9\ ]*|'') echo "- 0" ;; *' '*) echo "$_sp_p" ;; *) echo "- 0" ;; esac
}
_seen_plan(){ # _seen_plan <log> <inode> <offset>: how to read what the log gained since that position: "<inode> <from>
  # <size> <how>", how: new (from the position on), rotated (the rest of <log>.1 first), first (no position yet: the
  # rotated copies first, oldest first), lost (the file of the position is gone: what it gained is not read), none (no log)
  _sp_i=$(stat -c %i "$1" 2>/dev/null) && _sp_s=$(stat -c %s "$1" 2>/dev/null) || { echo "- 0 0 none"; return 0; }
  if [ "$2" = "$_sp_i" ] && [ "$3" -le "$_sp_s" ]; then echo "$_sp_i $3 $_sp_s new"
  elif [ "$2" = - ]; then echo "$_sp_i 0 $_sp_s first"
  elif [ "$(stat -c %i "$1.1" 2>/dev/null)" = "$2" ]; then echo "$_sp_i 0 $_sp_s rotated"
  else echo "$_sp_i 0 $_sp_s lost"; fi
}
_seen_part(){ # _seen_part <file> <from> <to>: the bytes from..to of the file
  [ "$3" -gt "$2" ] 2>/dev/null || return 0
  _seen_read tail -c +"$(( $2 + 1 ))" "$1" | head -c "$(( $3 - $2 ))"
}
_seen_emit(){ # _seen_emit <log> <tag> <offset of the summary> <plan>: what the plan reads, then the line \001<tag>
  # shellcheck disable=SC2086  # the plan's four fields
  set -- "$1" "$2" "$3" $4
  case "$7" in
    first) for _se_n in 7 6 5 4 3 2; do [ ! -f "$1.$_se_n.gz" ] || _seen_read gzip -dc "$1.$_se_n.gz" 2>/dev/null; done
      [ ! -f "$1.1" ] || _seen_read cat "$1.1" 2>/dev/null; printf '\n\001r\n' ;;
    rotated) _seen_part "$1.1" "$3" "$(stat -c %s "$1.1" 2>/dev/null || echo 0)"; printf '\n\001r\n' ;;
  esac
  [ "$7" = none ] || _seen_part "$1" "$5" "$6"
  printf '\001%s\n' "$2"
}

seen_view(){ # seen_view: the summary with what the logs gained since it was kept (stdout), sorted; writes nothing
  _sv_a=$(_seen_pos audit); _sv_h=$(_seen_pos beat)
  _sv_ap=$(_seen_plan "$ESETLOG_SEEN_AUDIT" "${_sv_a% *}" "${_sv_a#* }")
  _sv_hp=$(_seen_plan "$ESETLOG_SEEN_BEAT" "${_sv_h% *}" "${_sv_h#* }")
  { _seen_emit "$ESETLOG_SEEN_AUDIT" a "${_sv_a#* }" "$_sv_ap"; _seen_emit "$ESETLOG_SEEN_BEAT" h "${_sv_h#* }" "$_sv_hp"; } |
    LC_ALL=C awk -v now="$(date +%s)" -v tab="$ESETLOG_SEEN" -v ap="$_sv_ap" -v hp="$_sv_hp" \
      -v prot="${ESET_SYSLOG_SOURCES:-}" -v ecos="${ECOS_SOURCES:-}" -v test="${TEST_SOURCES:-}" "$_SEEN_AWK" | LC_ALL=C sort
}
seen_update(){ # seen_update: the summary brought up to date and kept (ESETLOG_SEEN); false when it could not be
  _su_t="$ESETLOG_SEEN.new"
  ( umask 022; seen_view > "$_su_t" ) && grep -q '^pos audit ' "$_su_t" && grep -q '^pos beat ' "$_su_t" &&
    mv -f "$_su_t" "$ESETLOG_SEEN" && return 0
  rm -f "$_su_t"; return 1
}
_seen_table(){ # _seen_table [<view file>]: that file, else the kept summary
  cat "${1:-$ESETLOG_SEEN}" 2>/dev/null
}
seen_last(){ # seen_last <hb|ev> <sender> [<type>] [<view file>]: the last time of that entry (epoch; nothing: never)
  _seen_table "${4:-}" | awk -v k="$1 $2 ${3:--}" '$1 " " $2 " " $3 == k { print $4; exit }'
}
seen_silent(){ # seen_silent <now> <since> <limit s> [<view file>]: what came every day and is silent (see the header)
  _seen_table "${4:-}" | awk -v now="$1" -v since="$2" -v limit="$3" -v days="$ESETLOG_SEEN_DAYS" \
    -v prot="${ESET_SYSLOG_SOURCES:-}" -v ecos="${ECOS_SOURCES:-}" '
    $1 == "ev" && (($2 == "protect" && prot != "") || ($2 == "ecos" && ecos != "")) && $3 !~ /^[(]/ && $5 >= days &&
    now - $4 < days * 86400 {
      from = ($4 > since) ? $4 : since
      if (now - from > limit) { if ($3 == "-") S[$2] = $4; else T[$2 " " $3] = $4 }
    }
    END { for (s in S) print s, "-", S[s]; for (k in T) { split(k, p, " "); if (!(p[1] in S)) print k, T[k] } }' | LC_ALL=C sort
}
seen_report(){ # seen_report [<view file>] [<now>]: sets the SN_ names (see the header) from that view, else from
  # seen_view, at that time, else now
  if [ -n "${1:-}" ]; then _sr_v=$(cat "$1" 2>/dev/null); else _sr_v=$(seen_view 2>/dev/null); fi
  _sr_o=$(printf '%s\n' "$_sr_v" | LC_ALL=C awk -v now="${2:-$(date +%s)}" -v days="$ESETLOG_SEEN_DAYS" '
    function iso(t,   z, s, era, doe, yoe, y, doy, mp, d, m) {
      z = int(t / 86400) + 719468; s = t - int(t / 86400) * 86400
      era = int(z / 146097); doe = z - era * 146097
      yoe = int((doe - int(doe / 1460) + int(doe / 36524) - int(doe / 146096)) / 365)
      y = yoe + era * 400; doy = doe - (365 * yoe + int(yoe / 4) - int(yoe / 100))
      mp = int((5 * doy + 2) / 153); d = doy - int((153 * mp + 2) / 5) + 1; m = (mp < 10) ? mp + 3 : mp - 9
      if (m <= 2) y++
      return sprintf("%04d-%02d-%02dT%02d:%02d:%02dZ", y, m, d, int(s / 3600), int(s % 3600 / 60), s % 60)
    }
    function joined(a, how,   k, n, i, j, x, o) {
      n = 0; for (k in a) { n++; x[n] = k }
      for (i = 2; i <= n; i++) { k = x[i]; for (j = i - 1; j >= 1 && x[j] > k; j--) x[j + 1] = x[j]; x[j + 1] = k }
      o = ""
      for (i = 1; i <= n; i++) o = o (i > 1 ? " " : "") x[i] (how == "n" ? ":" a[x[i]] : (how == "t" ? ":" iso(a[x[i]]) : ""))
      return o
    }
    $1 == "pos" || NF != 9 { next }
    {
      L = int(now / 3600) - 1; n = ($6 == L) ? $7 : (($8 == L) ? $9 : 0)
      if ($1 == "hb") { if ($3 == "-") HB[$2] = $4; next }
      if ($3 == "-") { EV[$2] = $4; if (n > 0) SH[$2] = n; next }
      if ($2 != "protect" && $2 != "ecos") next
      if (n > 0) TH[$3] += n
      if ($4 > TL[$3]) TL[$3] = $4
      if ($5 >= days && now - $4 < days * 86400 && $3 !~ /^[(]/) TD[$3] = 1
    }
    END {
      print (("protect" in EV) ? EV["protect"] : -1); print (("protect" in HB) ? HB["protect"] : -1)
      print (("ecos" in EV) ? EV["ecos"] : -1); print (("ecos" in HB) ? HB["ecos"] : -1)
      o = ""; split("protect ecos test other", s, " ")
      for (i = 1; i <= 4; i++) if (s[i] in SH) o = o (o == "" ? "" : " ") s[i] ":" SH[s[i]]
      print o; print joined(TH, "n"); print joined(TL, "t"); print joined(TD, "")
    }')
  # shellcheck disable=SC2034  # the SN_ names are read by the scripts that source seen.sh
  { read -r SN_protect_event; read -r SN_protect_beat; read -r SN_ecos_event; read -r SN_ecos_beat
    read -r SN_senders_hour; read -r SN_types_hour; read -r SN_types_last; read -r SN_types_daily; } <<EOF
$_sr_o
EOF
}
