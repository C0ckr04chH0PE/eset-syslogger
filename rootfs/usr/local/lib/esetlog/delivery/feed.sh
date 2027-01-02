# shellcheck shell=sh
# shellcheck disable=SC2034  # several names set here are used only by the scripts that source delivery.sh
# delivery/feed.sh - the feed: the feed file the agent reads, its doses and the reader holding it open
# Part of delivery.sh, which sets the ESETLOG_ constants and sources this file (POSIX sh).

# --- the feed --------------------------------------------------------------------------------------------------------
# feed_current: the name of the feed file the doses go to now (empty: none yet)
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

dose_append(){ # dose_append <event file> <offset> <inode> <feed file> [rest]: appends the complete lines of <event
  # file> from <offset>, at most ESETLOG_DOSE_LINES of them and ESETLOG_DOSE_BYTES (a longer single line whole), to
  # <feed file> in one write; with "rest" everything from <offset> to the end as one line, given a line end. Of these
  # only the lines that are one JSON object (from "{" to "}", as the receiver writes every line) go to the feed: the
  # agent forwards nothing else and would not count it, so a line cut by a writer that stopped, or one that a power
  # cut left with zero bytes, is passed over (the position still moves past it; a dose may write nothing). The event
  # file is read only while it is the regular file of that inode, the feed file written only while it exists, neither
  # through a symbolic link. Prints "<bytes taken> <lines written> <bytes written> <lines passed over>", nothing when
  # no complete line is there yet. perl is Essential in Debian.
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
    my @a = split(/(?<=\n)/, substr($buf, 0, $end) . $add);
    my @l = grep { /\A\{.*\}[ \t\r]*\n\z/s } @a;
    my $out_buf = join("", @l); $lines = scalar @l;
    sysopen(my $out, $dst, O_WRONLY | O_APPEND | O_NOFOLLOW) or exit 4; binmode($out);
    my $w = syswrite($out, $out_buf); exit 5 unless defined $w && $w == length($out_buf);
    close($out) or exit 6;
    print "$end $lines " . length($out_buf) . " " . (@a - @l) . "\n";' \
    "$1" "$2" "$3" "$ESETLOG_DOSE_BYTES" "$ESETLOG_DOSE_LINES" "$4" "${5:-}"
}
feed_once(){ # one dose from the oldest event file with complete lines not fed yet into the current feed file: 0 fed,
  # 1 nothing to feed, 2 the feed file is not as the guard left it or a dose could not be written whole (FO_WHY; a
  # rewind is due). A file whose rest is a line without its end is passed over while it may still grow; an older one
  # that has not grown for 2 minutes (its writer ended in the middle of a line) gives that rest as a line of its own,
  # which dose_append passes over (it is no JSON object) and the position moves to the end of the file.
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
      _ow="passed over"; [ "${_oa##* }" != 0 ] || _ow="fed as it is (it looks like a JSON object)"
      logger -t esetlog-watchdog "WARNING: $_op ends in a line without its end (its writer stopped there): $_ow"
    elif [ -n "$_oa" ] && [ "${_oa##* }" != 0 ]; then
      _ow="cut by a writer that stopped, or zero bytes after a power cut"
      logger -t esetlog-watchdog "WARNING: ${_oa##* } line(s) of $_op are not JSON objects ($_ow): passed over"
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
