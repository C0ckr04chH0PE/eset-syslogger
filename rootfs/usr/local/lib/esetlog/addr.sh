# shellcheck shell=sh
# addr.sh - lists of IPv4 addresses and networks (separated by spaces), as the firewall takes them: shared by esetlog
# and the installer wizard. The firewall keeps such a list as one set of intervals and refuses a set in which an
# entry lies inside another one; the same entry twice it takes.
# POSIX sh has no local variables: every variable a function here sets starts with _ad_.

addr_net(){ # addr_net <IPv4 address> <prefix 0-32>: the network the address lies in, as a number
  printf '%s\n' "$1" | { IFS=. read -r _ad_1 _ad_2 _ad_3 _ad_4
    echo $(( ((_ad_1 << 24) + (_ad_2 << 16) + (_ad_3 << 8) + _ad_4) & ((0xFFFFFFFF << (32 - $2)) & 0xFFFFFFFF) )); }; }

addr_conflict(){ # addr_conflict "<list>": the entries are IPv4 addresses or address/prefix, checked before. Prints
  # "<entry> lies in <entry>" for the first entry that lies inside another, wider one and returns 0; returns 1 when
  # there is none (the same address or network twice is none)
  for _ad_a in $1; do
    _ad_pa=32; case "$_ad_a" in */*) _ad_pa=${_ad_a#*/} ;; esac
    for _ad_b in $1; do
      _ad_pb=32; case "$_ad_b" in */*) _ad_pb=${_ad_b#*/} ;; esac
      [ "$_ad_pa" -gt "$_ad_pb" ] || continue
      [ "$(addr_net "${_ad_a%/*}" "$_ad_pb")" = "$(addr_net "${_ad_b%/*}" "$_ad_pb")" ] || continue
      printf '%s lies in %s' "$_ad_a" "$_ad_b"; return 0
    done
  done
  return 1
}
