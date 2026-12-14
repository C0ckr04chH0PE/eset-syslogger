#!/bin/sh
# count.sh - which numbered test events of tests/load/send.py are in the given lines: how many arrived, which are
# missing, which arrived more than once
#   count.sh <marker> <first> <last> [file ...]        (standard input without a file)
# On a Wazuh manager the events are in /var/ossec/logs/alerts/alerts.json (rule 100508, level 3) and, with
# <logall_json>yes</logall_json>, in /var/ossec/logs/archives/archives.json; on the appliance in the event files
# /var/log/eset/eset-*.json. A line counts once, however often it names its event.
# Exit status: 0 when every number from <first> to <last> is there, 1 when some are missing, 2 on wrong use.
[ $# -ge 3 ] || { echo "usage: $0 <marker> <first> <last> [file ...]"; exit 2; }
MARK=$1; FIRST=$2; LAST=$3; shift 3
case "$MARK" in ''|*[!0-9A-Za-z]*) echo "the marker: letters and digits only"; exit 2 ;; esac
case "$FIRST$LAST" in ''|*[!0-9]*) echo "first and last: numbers"; exit 2 ;; esac
awk -v mark="$MARK" -v first="$FIRST" -v last="$LAST" '
function close_run(k) { if (rs[k] == "") return
  if (runs[k] < 8) out[k] = out[k] (out[k] == "" ? "" : ", ") (rs[k] == re[k] ? rs[k] : rs[k] "-" re[k]); else more[k]++
  runs[k]++; rs[k] = "" }
function note(k, i) { if (rs[k] != "" && i == re[k] + 1) { re[k] = i; return }
  close_run(k); rs[k] = i; re[k] = i }
function list(k) { close_run(k); return (out[k] == "" ? "" : ": " out[k]) (more[k] ? " and " more[k] " more runs" : "") }
BEGIN { pat = mark "-[0-9][0-9][0-9][0-9][0-9][0-9][0-9]"; skip = length(mark) + 1 }
{ if (match($0, pat)) { n = substr($0, RSTART + skip, 7) + 0; if (n < first || n > last) other++; else { c[n]++; lines++ } } }
END {
  for (i = first; i <= last; i++) { if (!(i in c)) { miss++; note("m", i) } else { distinct++; if (c[i] > 1) { dup++; note("d", i) } } }
  printf "marker %s: %d events expected (%d to %d); lines with one of them: %d; distinct: %d\n", mark, last - first + 1, first, last, lines, distinct
  printf "  missing: %d%s\n", miss, list("m")
  printf "  more than once: %d%s\n", dup, list("d")
  if (other) printf "  other numbers of this marker: %d lines\n", other
  exit (miss > 0)
}' "$@"
