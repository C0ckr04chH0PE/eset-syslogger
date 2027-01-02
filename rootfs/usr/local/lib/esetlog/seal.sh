# shellcheck shell=sh
# seal.sh - hourly seals of the event store: for each closed hourly event file, its count of lines and bytes, the
# SHA-256 of its uncompressed content, a few collector_id of its ESET events and the hash of the seal before (a
# chain). The seals stay on the appliance (ESETLOG_SEALS, one JSON object a line) and each goes to the Wazuh manager
# as an object of the appliance's own through the receiver's local socket, so the delivery guard feeds it like an
# event: the manager has a copy of the chain off the appliance (rule 100628).
#   . /usr/local/lib/esetlog/seal.sh    (POSIX sh; needs jq, sha256sum, gzip, logger)
# A seal proves that a file has not changed since it was sealed. Whoever is root on the appliance can write a file
# and its seals anew; the copy at the manager is what shows it.
#   seal_run [<now>]      seal every closed file that has none yet, oldest first, then send the seals not sent yet;
#                         prints a line per seal; 1 when a seal could not be made, 2 when the run stopped early with
#                         nothing lost: another sealing runs, or the receiver did not take a seal (it is sent with
#                         the next run)
#   seal_verify [<now>]   check every file against its seal and the chain from its start: a line per finding and a
#                         summary; false when a file's content changed or the chain is broken
#   seal_content <file>   "<lines> <bytes> <sha256> <samples>" of the uncompressed content (samples: up to three
#                         collector_id of ESET events, the first, the middle and the last, joined by commas)
# A file is closed 5 minutes after the end of its hour, when nothing wrote to it for 2 minutes. A seal's own hash is
# the SHA-256 of "eset-syslogger seal 1|<chain>|<file>|<lines>|<bytes>|<sha256>|<samples>|<prev>": it can be computed
# again from the fields as the manager stores them, without putting JSON into a canonical form.
ESETLOG_SEALS=/var/lib/esetlog/seals.log
ESETLOG_SEAL_CHAIN=/var/lib/esetlog/seal-chain      # the identifier of this appliance's chain, made with the first seal
ESETLOG_SEAL_SENT=/var/lib/esetlog/seal-sent        # the hash of the last seal handed to the receiver
ESETLOG_SEAL_STORE=/var/log/eset
ESETLOG_SEAL_SOCKET=/run/esetlog-inject/inject.sock
ESETLOG_SEAL_LOCK=/run/esetlog/seal.lock          # one sealing at a time: two would both follow the same seal

_seal_read(){ # _seal_read <command...>: runs it with the receiver's rights (the event store is its), as root; else as it is
  if [ "$(id -u)" = 0 ] && id esetlog >/dev/null 2>&1; then setpriv --reuid=esetlog --regid=esetlog --clear-groups -- "$@"
  else "$@"; fi
}
_seal_files(){ # _seal_files: "<name> <path>" of every hourly event file, plain or packed, oldest first (name: without .gz)
  find "$ESETLOG_SEAL_STORE" -maxdepth 1 -type f -regextype posix-extended -regex '.*/eset-[0-9]{8}-[0-9]{2}\.json(\.gz)?' \
    -printf '%f %p\n' 2>/dev/null | sed 's/^\([^ ]*\)\.gz /\1 /' | LC_ALL=C sort
}
_seal_closed(){ # _seal_closed <name> <path> <now>: true when the file's hour ended 5 minutes ago and it rests for 2 minutes
  _sz_h=$(printf '%s\n' "$1" | sed -n 's/^eset-\([0-9]\{4\}\)\([0-9]\{2\}\)\([0-9]\{2\}\)-\([0-9]\{2\}\)\.json$/\1-\2-\3 \4:00:00/p')
  [ -n "$_sz_h" ] || return 1
  _sz_e=$(date -u -d "$_sz_h" +%s 2>/dev/null) || return 1
  [ $(( _sz_e + 3600 + 300 )) -le "$3" ] || return 1
  _sz_m=$(stat -c %Y "$2" 2>/dev/null) || return 1
  [ $(( _sz_m + 120 )) -le "$3" ]
}
seal_content(){ # seal_content <file>: see the header. One pass over the content: the SHA-256 is taken from a FIFO
  # that tee fills while awk counts (a packed file is unpacked once)
  _sz_d=$(mktemp -d 2>/dev/null) || return 1
  mkfifo "$_sz_d/f" || { rm -rf "$_sz_d"; return 1; }
  sha256sum < "$_sz_d/f" > "$_sz_d/h" &
  # a file that cannot be read is no content: the failure is noted beside, as a pipeline tells only of its last part
  _sz_x=$({ _seal_read gzip -dcf "$1" || : > "$_sz_d/e"; } | tee "$_sz_d/f" | LC_ALL=C awk '
    { n++; b += length($0) + 1 }
    index($0, "{\"collector_event\":") == 1 { next }
    match($0, /,"collector_id":"-?[0-9]+"[}]$/) { k++; id[k] = substr($0, RSTART + 17, RLENGTH - 19) }
    END { s = "-"; if (k) { s = id[1]; if (k > 2) s = s "," id[int((k + 1) / 2)]; if (k > 1) s = s "," id[k] }
          printf "%d %d %s\n", n, b, s }')
  _sz_r=$?
  wait
  _sz_e=0; [ ! -e "$_sz_d/e" ] || _sz_e=1
  _sz_h=$(cut -d' ' -f1 "$_sz_d/h" 2>/dev/null); rm -rf "$_sz_d"
  [ "$_sz_r" = 0 ] && [ "$_sz_e" = 0 ] && [ -n "$_sz_h" ] && [ -n "$_sz_x" ] || return 1
  # shellcheck disable=SC2086  # the three fields of awk
  set -- $_sz_x
  printf '%s %s %s %s\n' "$1" "$2" "$_sz_h" "$3"
}
_seal_hash(){ # _seal_hash <chain> <file> <lines> <bytes> <sha256> <samples> <prev>: the seal's own hash
  printf 'eset-syslogger seal 1|%s|%s|%s|%s|%s|%s|%s' "$1" "$2" "$3" "$4" "$5" "$6" "$7" | sha256sum | cut -d' ' -f1
}
_seal_last(){ # _seal_last: the hash of the newest seal (none: no seal yet)
  _sz_l=$(tail -n 1 "$ESETLOG_SEALS" 2>/dev/null | jq -r '.seal // empty' 2>/dev/null)
  echo "${_sz_l:-none}"
}
_seal_send(){ # _seal_send <line>: hands one seal to the receiver's local socket
  logger -u "$ESETLOG_SEAL_SOCKET" -d --socket-errors=on --size 65000 -t esetlog-seal -- "$1" 2>/dev/null
}
seal_run(){ # seal_run [<now>]: see the header; one run at a time (the timer and a run by hand), the lock held by a
  # subshell and given up with it
  mkdir -p "$(dirname "$ESETLOG_SEAL_LOCK")" 2>/dev/null
  (
    if command -v flock >/dev/null 2>&1; then
      exec 9> "$ESETLOG_SEAL_LOCK" && flock -w 60 9 || { echo "another sealing runs: nothing done"; exit 2; }
    fi
    _seal_run_locked "$@"
  )
}
_seal_run_locked(){ # _seal_run_locked [<now>]: seal_run while the lock is held
  _sz_now=${1:-$(date +%s)}
  mkdir -p "$(dirname "$ESETLOG_SEALS")"
  if [ ! -s "$ESETLOG_SEAL_CHAIN" ]; then
    _sz_c=$(cat /proc/sys/kernel/random/uuid 2>/dev/null) || _sz_c=""
    [ -n "$_sz_c" ] || _sz_c=$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')
    printf '%s\n' "$_sz_c" > "$ESETLOG_SEAL_CHAIN" || return 1
  fi
  _sz_chain=$(cat "$ESETLOG_SEAL_CHAIN")
  # in this shell (not a pipeline's): a seal that could not be made is remembered for the exit status, after the
  # seals made are sent. A file that cannot be read is left for the next run; a seal that cannot be written ends the
  # sealing (the next would follow a seal that is not there)
  _sz_fail=""; _sz_list=$(_seal_files)
  while read -r _sz_n _sz_p; do
    [ -n "$_sz_n" ] || continue
    grep -qF "\"file\":\"$_sz_n\"" "$ESETLOG_SEALS" 2>/dev/null && continue
    _seal_closed "$_sz_n" "$_sz_p" "$_sz_now" || continue
    _sz_ct=$(seal_content "$_sz_p") || { echo "$_sz_n: could not be read, not sealed"; _sz_fail=1; continue; }
    # shellcheck disable=SC2086  # the four fields of seal_content
    set -- $_sz_ct
    _sz_prev=$(_seal_last); _sz_seal=$(_seal_hash "$_sz_chain" "$_sz_n" "$1" "$2" "$3" "$4" "$_sz_prev")
    _sz_hour=$(printf '%s\n' "$_sz_n" | sed 's/^eset-\([0-9]\{4\}\)\([0-9]\{2\}\)\([0-9]\{2\}\)-\([0-9]\{2\}\)\.json$/\1-\2-\3T\4:00:00Z/')
    jq -cn --arg chain "$_sz_chain" --arg file "$_sz_n" --arg hour "$_sz_hour" --argjson lines "$1" --argjson bytes "$2" \
      --arg sha256 "$3" --arg samples "$4" --arg prev "$_sz_prev" --arg seal "$_sz_seal" \
      --arg sealed "$(date -u -d "@$_sz_now" +%FT%TZ)" \
      '{collector_event: "seal", seal_version: 1, chain: $chain, file: $file, hour: $hour, lines: $lines, bytes: $bytes,
        sha256: $sha256, samples: $samples, prev: $prev, seal: $seal, sealed: $sealed}' >> "$ESETLOG_SEALS" ||
      { echo "$_sz_n: its seal could not be written to $ESETLOG_SEALS"; _sz_fail=1; break; }
    # on disk with its line: after a power cut the file would keep its new size with zero bytes in place of the line
    sync "$ESETLOG_SEALS" 2>/dev/null || true
    echo "$_sz_n: sealed ($1 lines, $2 bytes, sha256 $3)"
  done <<EOF
$_sz_list
EOF
  # what was not handed to the receiver yet, in order: after the seal named in ESETLOG_SEAL_SENT (all when none)
  _sz_sent=$(cat "$ESETLOG_SEAL_SENT" 2>/dev/null)
  if [ -n "$_sz_sent" ] && grep -qF "\"seal\":\"$_sz_sent\"" "$ESETLOG_SEALS" 2>/dev/null; then
    _sz_todo=$(awk -v s="\"seal\":\"$_sz_sent\"" 'f { print } index($0, s) { f = 1 }' "$ESETLOG_SEALS")
  else _sz_todo=$(cat "$ESETLOG_SEALS" 2>/dev/null); fi
  [ -n "$_sz_todo" ] || { [ -z "$_sz_fail" ] || return 1; return 0; }
  _sz_ok=0
  while IFS= read -r _sz_line; do
    [ -n "$_sz_line" ] || continue
    _seal_send "$_sz_line" || {
      echo "the receiver did not take the seal of $(printf '%s' "$_sz_line" | jq -r .file): sent with the next run"
      [ -z "$_sz_fail" ] || return 1; return 2; }
    printf '%s\n' "$_sz_line" | jq -r .seal > "$ESETLOG_SEAL_SENT.new" && mv -f "$ESETLOG_SEAL_SENT.new" "$ESETLOG_SEAL_SENT"
    _sz_ok=$((_sz_ok + 1))
  done <<EOF
$_sz_todo
EOF
  echo "seals sent to the receiver: $_sz_ok"
  [ -z "$_sz_fail" ] || return 1
}
seal_verify(){ # seal_verify [<now>]: see the header
  _sz_now=${1:-$(date +%s)}; _sz_ret=${RETENTION_DAYS:-7}
  case "$_sz_ret" in ''|*[!0-9]*) _sz_ret=7 ;; esac
  _sz_list=$(_seal_files)
  _sz_out=$(jq -r '[.chain, .file, (.lines|tostring), (.bytes|tostring), .sha256, .samples, .prev, .seal] | @tsv' \
    "$ESETLOG_SEALS" 2>/dev/null | {
    n=0; ok=0; changed=0; gone=0; early=0; broken=0; prev=none; chain=""
    while IFS="$(printf '\t')" read -r c f l b s x p h; do
      n=$((n + 1))
      [ -n "$chain" ] || chain=$c
      if [ "$p" != "$prev" ] || [ "$c" != "$chain" ] || [ "$(_seal_hash "$c" "$f" "$l" "$b" "$s" "$x" "$p")" != "$h" ]; then
        echo "BROKEN: the chain breaks at the seal of $f"; broken=$((broken + 1))
      fi
      prev=$h
      path=$(printf '%s\n' "$_sz_list" | awk -v n="$f" '$1 == n { print $2; exit }')
      if [ -z "$path" ]; then
        e=$(date -u -d "$(printf '%s\n' "$f" | sed 's/^eset-\([0-9]\{4\}\)\([0-9]\{2\}\)\([0-9]\{2\}\)-\([0-9]\{2\}\)\.json$/\1-\2-\3 \4:00:00/')" +%s 2>/dev/null)
        if [ -n "$e" ] && [ $(( _sz_now - e )) -ge $(( _sz_ret * 86400 )) ]; then gone=$((gone + 1))
        else early=$((early + 1)); echo "removed before the retention would have: $f (sealed, the file is gone)"; fi
        continue
      fi
      got=$(seal_content "$path")
      if [ "$got" = "$l $b $s $x" ]; then ok=$((ok + 1))
      else
        changed=$((changed + 1)); now="unreadable"
        [ -z "$got" ] || now=$(printf '%s\n' "$got" | awk '{ print $1 " lines, " $2 " bytes, sha256 " $3 }')
        echo "CHANGED: $f does not match its seal (sealed: $l lines, $b bytes, sha256 $s; now: $now)"
      fi
    done
    echo "summary $n $ok $changed $gone $early $broken"
  })
  _sz_unsealed=0
  while read -r _sz_n _sz_p; do
    [ -n "$_sz_n" ] || continue
    grep -qF "\"file\":\"$_sz_n\"" "$ESETLOG_SEALS" 2>/dev/null && continue
    _seal_closed "$_sz_n" "$_sz_p" "$_sz_now" && _sz_unsealed=$((_sz_unsealed + 1))
  done <<EOF
$_sz_list
EOF
  printf '%s\n' "$_sz_out" | grep -v '^summary '
  # shellcheck disable=SC2046  # the six numbers of the summary
  set -- $(printf '%s\n' "$_sz_out" | sed -n 's/^summary //p')
  [ $# = 6 ] || set -- 0 0 0 0 0 0
  _sz_state="intact"; [ "$6" = 0 ] || _sz_state="BROKEN"
  echo "$1 seals, chain $_sz_state: $2 files as sealed, $3 changed, $4 removed by the retention, $5 removed earlier, $_sz_unsealed closed files not sealed yet"
  [ "$3" = 0 ] && [ "$6" = 0 ]
}
