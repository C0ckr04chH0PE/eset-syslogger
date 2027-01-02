# shellcheck shell=sh
# cli/common.sh - esetlog: the tool's shared helpers: output, input checks, the configuration file and its undo
# Sourced by esetlog (rootfs/usr/local/sbin/esetlog), which sets CFG, TLS, PKI, LOGD, META, LIB, TASKD, TAUGHT
# and VERSION, reads the configuration and the libraries first and runs as root (POSIX sh).

# as_receiver <command...>: runs the command with the receiver's rights (esetlog, no other groups)
as_receiver(){ setpriv --reuid=esetlog --regid=esetlog --clear-groups -- "$@"; }
# c <text>: says what a command did, in bold
c(){ printf '\033[1m%s\033[0m\n' "$*"; }
NL='
'
re(){ # re <value> <ERE>: the value is a single line and matches (a value with a newline never does)
  case "$1" in *"$NL"*) return 1 ;; esac; printf '%s\n' "$1" | grep -Eq -- "$2"; }
OLDCFG=""                                       # the configuration before the first change of this command (undo)
# keep_old: the configuration as it was before the command's first change (OLDCFG, once), for undo
keep_old(){ [ -n "$OLDCFG" ] || OLDCFG=$(cat "$CFG") || exit 1; }
setcfg(){ # setcfg KEY "value" [file]: written single-quoted, so any character is safe when the file is sourced;
  # without [file] it changes the configuration and keeps the previous content for undo
  case "$2" in *"$NL"*) echo "ERROR: $1 takes one line only: nothing changed"; exit 1 ;; esac
  _f="${3:-$CFG}"; [ "$_f" != "$CFG" ] || keep_old
  _v=$(printf '%s' "$2" | sed "s/'/'\\\\''/g")
  # a file that cannot be written (full or read-only file system) is no success: undo and fail
  (umask 077; { grep -v "^$1=" "$_f"; printf "%s='%s'\n" "$1" "$_v"; } > "$_f.new") && cat "$_f.new" > "$_f" ||
    { rm -f "$_f.new"; undo "$1 could not be written to $_f (disk full or read-only?)"; }
  rm -f "$_f.new"
}
undo(){ # undo "what failed": writes the configuration back as it was before this command, renders it again, fails
  echo "ERROR: $1"
  [ -n "$OLDCFG" ] || exit 1
  printf '%s\n' "$OLDCFG" > "$CFG"
  if /usr/local/sbin/esetlog-render >/dev/null && nft -f /etc/nftables.conf; then echo "the previous configuration is restored and applied: nothing changed"
  else echo "ERROR: the previous configuration is restored but does not apply either (esetlog doctor)"; fi
  exit 1
}
stage(){ # stage: a private copy of the configuration ($N) for changes that are saved only once they worked. Removed at
  # the exit; the exit hook the dispatcher set before (EXIT_HOOK: the HA pair's push of a shared setting) runs after
  # that with the command's exit status, as it would without the copy
  N=$(mktemp) && cat "$CFG" > "$N" || exit 1
  # shellcheck disable=SC2154  # _sx is set by the trap itself
  trap '_sx=$?; rm -f "$N"; (exit "$_sx"); '"${EXIT_HOOK:-}" EXIT; }
# valid_ip <value>: a dotted IPv4 address other than 0.0.0.0
valid_ip(){ re "$1" '^((25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])$' && [ "$1" != "0.0.0.0" ]; }
# valid_net <value>: an IPv4 address, or a network as address/prefix with a prefix of 8 to 32
valid_net(){ case "$1" in */*) valid_ip "${1%/*}" && re "${1#*/}" '^([89]|[12][0-9]|3[0-2])$' ;; *) valid_ip "$1" ;; esac; }
# valid_list <list>: one or more addresses or networks (valid_net) separated by spaces
valid_list(){ re "$1" '^ *[0-9./]+( +[0-9./]+)* *$' || return 1; for _x in $1; do valid_net "$_x" || return 1; done; }
# valid_name <value>: a DNS name of at most 253 characters whose last label is not all digits
valid_name(){ [ "${#1}" -le 253 ] && re "$1" '^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$' && re "${1##*.}" '[^0-9]'; }
no_conflict(){ # no_conflict "<list>" "<what the list is>": false, naming the entry that lies inside another one,
  # when the list has one (the firewall keeps the list as one set and refuses such a set; addr.sh)
  _nc=$(addr_conflict "$1") || return 0
  echo "$_nc: $2, where no entry may lie inside another. Leave one of them out; nothing was changed."; return 1; }
read_secret(){ # read_secret VAR "prompt"
  printf '%s: ' "$2"; stty -echo 2>/dev/null; IFS= read -r _s; stty echo 2>/dev/null; echo; eval "$1=\$_s"; unset _s
}
name_ok(){ # a name typed on the command line: one line of printable characters, at most $2 long
  # (grep reads line by line and never sees a line break: that is looked for first)
  case "$1" in *"$NL"*) return 1 ;; esac
  [ -n "$1" ] && [ "${#1}" -le "$2" ] && ! printf '%s' "$1" | grep -q '[[:cntrl:]]'; }
# ip2int <IPv4 address>: the address as a 32-bit number
ip2int(){ printf '%s\n' "$1" | { IFS=. read -r _a _b _c _d; echo $(( (_a << 24) + (_b << 16) + (_c << 8) + _d )); }; }
# valid_tz <name>: a time zone of the tz database installed here (e.g. Europe/Warsaw)
valid_tz(){ re "$1" '^[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+){0,2}$' && [ -f "/usr/share/zoneinfo/$1" ]; }
valid_ip_list(){ # valid_ip_list <list> <min> <max>: IPv4 addresses separated by spaces
  case "$1" in *"$NL"*) return 1 ;; esac; _n=0; for _x in $1; do valid_ip "$_x" || return 1; _n=$((_n + 1)); done; [ "$_n" -ge "$2" ] && [ "$_n" -le "$3" ]; }
