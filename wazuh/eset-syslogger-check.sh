#!/usr/bin/env bash
# eset-syslogger-check.sh - checks on the Wazuh side, run by hand by the administrator of the Wazuh manager (not a
# service): whether the rules are those of a release, how sample events are classified, and whether what the
# appliances sealed reached the indexer
#
#   usage: eset-syslogger-check.sh rules [SHA256SUMS] | logtest | index [days] | template install|status
#     rules     the installed rules file: the release it belongs to (its version line), its SHA-256 and, given the
#               SHA256SUMS of a release (verify it with gpg first, README "Verifying a download"), whether the
#               file is that release's
#     logtest   sample events of each kind the appliance delivers through wazuh-logtest: the rule and level each gets,
#               against the ones these rules give them (on a manager node)
#     index     the seals of the last days (default 2) as the indexer holds them (rule 100628): each seal's hash
#               computed again from its fields, the chain of each appliance without a gap and without a branch (a
#               seal followed by two, a file sealed twice: the event store written anew, or the appliance back from
#               an older copy of its disk), and the sample collector_id of each seal found among the alerts: the
#               events of the sealed files reached the index
#     template  install: an index template that maps the numbers of the state report (data.collector_state.*) as
#               numbers, for the alerts indices (ALERTS) made from then on (indices made before keep text); status:
#               whether it is there and how the newest alerts index maps those fields
#   environment: RULES (default /var/ossec/etc/rules/eset-syslogger-rules.xml); for index and template as for
#   eset-syslogger-dedup.sh: INDEXER_URL (default https://localhost:9200), INDEXER_USER (default admin),
#   INDEXER_PASSWORD (asked for when not set), INDEXER_CA (default: the CA in Filebeat's settings, if any),
#   INDEXER_INSECURE=1 (no certificate check), ALERTS (default wazuh-alerts-*)
#   needs bash, curl and python3 (on a manager node Wazuh's own python3 is used when there is no other)
#
# Exit status 0 when everything is as expected, 1 when not, 2 on a usage error or when something could not be asked.
# The credentials of the indexer stay on the side of the manager: the appliance never needs them. Details:
# wazuh/README.md, "Checks on the manager".
set -uo pipefail
ACTION="${1:-}"
usage(){ awk 'NR == 1 {next} !/^#/ {exit} {sub(/^# ?/, ""); print}' "$0"; exit 2; }
case "$ACTION" in rules|logtest|index|template) ;; *) usage ;; esac
RULES="${RULES:-/var/ossec/etc/rules/eset-syslogger-rules.xml}"
PY=$(command -v python3 || true); [ -n "$PY" ] || PY=/var/ossec/framework/python/bin/python3
NAME=eset-syslogger-state

# --- rules ------------------------------------------------------------------------------------------------------------
rules(){ # rules [SHA256SUMS]: version, hash and, with the sums of a release, whether the file is that release's
  [ -r "$RULES" ] || { echo "no rules file at $RULES (RULES names another)"; return 1; }
  local v h want
  v=$(sed -n 's/^.*eset-syslogger rules, version \([0-9][0-9.]*\).*$/\1/p' "$RULES" | head -n 1)
  h=$(sha256sum "$RULES" | cut -d' ' -f1)
  echo "rules file: $RULES"
  echo "  version: ${v:-not named (older than 1.4.0)}, $(grep -c '<rule id=' "$RULES") rules, sha256 $h"
  [ -n "${1:-}" ] || return 0
  [ -r "$1" ] || { echo "no such file: $1"; return 2; }
  want=$(awk '$2 == "eset-syslogger-rules.xml" { print $1 }' "$1")
  [ -n "$want" ] || { echo "  $1 names no eset-syslogger-rules.xml"; return 1; }
  if [ "$want" = "$h" ]; then echo "  the file of that release (as in $1)"; return 0; fi
  echo "  NOT the file of that release: $1 names sha256 $want"; return 1
}

# --- logtest ----------------------------------------------------------------------------------------------------------
# sample events as the appliance delivers them: <location> <rule> <level> <line>; the rules test of the repository
# (tests/rules/run.sh) runs this list too, so it stays in step with the rules
SAMPLES='/var/log/eset/feed/eset-check.json	100508	3	{"event_type":"Test","source":"ESET Connect","occurred":"01-Jan-2026 12:00:00","severity":"Information","message":"ESET Syslog connection test","collector_id":"1","eset_collector":"eset-syslogger"}
/var/log/eset/feed/eset-check.json	100632	3	{"From":"sender@example.com","To":"recipient@example.com","Subject":"ESET Cloud Office Security test message","MailboxOwner":"Test Username","Sender":"realsender@example.com","TimeStamp":"2026-01-01T12:00:00.000Z","LogType":"scanResultLog","collector_id":"2","eset_collector":"eset-syslogger"}
/var/log/eset/feed/eset-check.json	100581	7	{"event_type":"Audit_Event","ipv4":"192.0.2.10","hostname":"ESET-CONSOLE","tenant_uuid":"00000000-0000-4000-8000-000000000005","occured":"01-Jan-2026 12:00:00","severity":"Information","domain":"Native user","action":"Login attempt","target":"test.operator","detail":"Login from 203.0.113.9 using the web console","user":"test.operator","result":"Failed","collector_id":"3","eset_collector":"eset-syslogger"}
/var/log/eset/feed/eset-check.json	100602	3	{"srcip":"192.0.2.5","collector_event":"heartbeat","received":"2026-01-01T12:00:00Z","message":"HEARTBEAT","eset_collector":"eset-syslogger"}
/var/log/eset/feed/eset-check.json	100628	3	{"collector_event":"seal","seal_version":1,"chain":"0","file":"eset-20260101-00.json","hour":"2026-01-01T00:00:00Z","lines":0,"bytes":0,"sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","samples":"-","prev":"none","seal":"0","sealed":"2026-01-01T01:07:00Z","collector_id":"4","eset_collector":"eset-syslogger"}
/var/log/esetlog/state.log	100627	3	{"collector_event":"state","collector_state":{"time":"2026-01-01T12:00:00Z","version":"1.4.0","agent_status":"connected","guard":"on","feeding":"on","unfed_bytes":0,"warnings":0}}
/var/log/syslog	100598	12	2026-01-01T12:00:00.000000+00:00 eset-syslogger esetlog-selfcheck: WARNING: no ESET heartbeat for more than 30 minutes (last: 2026-01-01T11:20:00Z); check the ESET console, the certificate and the ESET source addresses'
# a state report in which the receiver did not listen: 100688 (100689 needs a second such report in the same session,
# and every sample has a session of its own)
nolisten='{"collector_event":"state","collector_state":{"time":"2026-01-01T12:00:00Z","version":"1.5.2",'
nolisten+='"agent_status":"connected","guard":"on","feeding":"on","unfed_bytes":0,"receiver_listens":"no",'
nolisten+='"warnings":0}}'
SAMPLES+=$'\n/var/log/esetlog/state.log\t100688\t5\t'"$nolisten"
logtest(){ # logtest: each sample through wazuh-logtest, its rule and level against the expected ones
  local lt=/var/ossec/bin/wazuh-logtest bad=0 n=0 loc rule lvl line out id lv
  [ -x "$lt" ] || { echo "wazuh-logtest is not here: run this on a Wazuh manager node"; return 2; }
  while IFS=$'\t' read -r loc rule lvl line; do
    [ -n "$loc" ] || continue
    n=$((n + 1))
    out=$(printf '%s\n' "$line" | "$lt" -l "$loc" 2>&1)
    id=$(printf '%s\n' "$out" | sed -n "s/^[[:space:]]*id: '\([0-9]*\)'.*/\1/p" | tail -n 1)
    lv=$(printf '%s\n' "$out" | sed -n "s/^[[:space:]]*level: '\([0-9]*\)'.*/\1/p" | tail -n 1)
    if [ "$id" = "$rule" ] && [ "$lv" = "$lvl" ]; then echo "  ok        rule $id, level $lv: ${line:0:70}"
    else echo "  DIFFERENT rule ${id:-none}, level ${lv:-none} (these rules give $rule, level $lvl): ${line:0:70}"; bad=$((bad + 1)); fi
  done <<< "$SAMPLES"
  echo "logtest: $n samples, $((n - bad)) as expected"
  [ "$bad" = 0 ]
}

# --- the indexer ------------------------------------------------------------------------------------------------------
indexer_setup(){ # the URL, the certificate check and the credentials of the indexer (as eset-syslogger-dedup.sh)
  [ -x "$PY" ] || { echo "python3 is needed (or run this on a Wazuh manager node)"; return 2; }
  command -v curl >/dev/null || { echo "curl is needed"; return 2; }
  URL="${INDEXER_URL:-https://localhost:9200}"; URL="${URL%/}"; USR="${INDEXER_USER:-admin}"; ALERTS="${ALERTS:-wazuh-alerts-*}"
  if [ -z "${INDEXER_PASSWORD:-}" ]; then read -r -s -p "password of $USR at $URL: " INDEXER_PASSWORD; echo; fi
  if [ -z "${INDEXER_CA:-}" ]; then
    local c
    c=$(awk '/^[[:space:]]*ssl\.certificate_authorities:/ { sub(/^[^:]*:/, ""); if ($0 ~ /[^[:space:]]/) { print; exit } n = 1; next }
             n { sub(/^[[:space:]]*-/, ""); print; exit }' /etc/filebeat/filebeat.yml 2>/dev/null | sed "s/[][\"' ]//g; s/,.*//")
    for c in "$c" /etc/filebeat/certs/root-ca.pem; do if [ -n "$c" ] && [ -r "$c" ]; then INDEXER_CA=$c; break; fi; done
  fi
  if [ -n "${INDEXER_CA:-}" ]; then TLS=(--cacert "$INDEXER_CA")
  elif [ "${INDEXER_INSECURE:-}" = 1 ]; then TLS=(-k); echo "warning: the indexer's certificate is not verified (INDEXER_INSECURE=1)" >&2
  else echo "set INDEXER_CA to the indexer's CA file (or INDEXER_INSECURE=1 to skip the check)"; return 2; fi
  CRED="$USR:$INDEXER_PASSWORD"; CRED="${CRED//\\/\\\\}"; CRED="${CRED//\"/\\\"}"
}
api(){ # api <method> <path> [body]: the indexer's answer on stdout; false on an HTTP error
  printf 'user = "%s"\n' "$CRED" | curl -sS -f "${TLS[@]}" -K - -X "$1" -H 'Content-Type: application/json' \
    ${3:+--data-binary "$3"} "$URL$2"
}

index(){ # index [days]: the seals of those days in the indexer and the sample events they name
  local days="${1:-2}" q tmp rc=0 part
  [[ "$days" =~ ^[0-9]{1,3}$ ]] || { echo "usage: $0 index [days]"; return 2; }
  indexer_setup || return $?
  tmp=$(mktemp -d) || return 2
  q=$(printf '{"size":10000,"sort":[{"timestamp":"asc"}],"_source":["agent.name","data","timestamp"],"query":{"bool":{"filter":[{"term":{"rule.id":"100628"}},{"range":{"timestamp":{"gte":"now-%sd"}}}]}}}' "$days")
  api POST "/$ALERTS/_search" "$q" > "$tmp/seals.json" || { echo "the indexer did not answer the search ($URL)"; rm -rf "$tmp"; return 2; }
  # the seals: their hashes again, the chains, and the sample collector_id they name (to ids, "<id> <file>")
  "$PY" - "$days" "$tmp/seals.json" "$tmp/ids" <<'PYEOF' || rc=1
import hashlib, json, sys
days, src, out = sys.argv[1:4]
hits = json.load(open(src)).get("hits", {}).get("hits", [])
chains = {}
for h in hits:
    d = h["_source"].get("data", {})
    if "seal" not in d:
        continue
    c = chains.setdefault(d.get("chain", "?"), {"agents": set(), "seals": {}, "order": []})
    c["agents"].add(h["_source"].get("agent", {}).get("name", "?"))
    if d["seal"] not in c["seals"]:
        c["seals"][d["seal"]] = d
        c["order"].append(d["seal"])
open(out, "w").close()
if len(hits) >= 10000:
    print("note: the indexer gave the oldest 10000 seals of these days only, the newer ones are not checked: ask for fewer days")
if not chains:
    print(f"no seals in the indexer in the last {days} days (rule 100628): appliances of 1.4.0 and later seal every hour")
    sys.exit(1)
bad = 0
with open(out, "w") as f:
    for chain, c in sorted(chains.items()):
        seals = c["seals"]
        wrong = [s for s, d in seals.items()
                 if hashlib.sha256("eset-syslogger seal 1|{}|{}|{}|{}|{}|{}|{}".format(chain, d.get("file"), d.get("lines"),
                     d.get("bytes"), d.get("sha256"), d.get("samples"), d.get("prev")).encode()).hexdigest() != s]
        starts = [s for s in c["order"] if seals[s].get("prev") not in seals]
        files = sorted(seals[s].get("file", "") for s in seals)
        print(f"chain {chain} (agent {', '.join(sorted(c['agents']))}): {len(seals)} seals, {files[0]} to {files[-1]}")
        print(f"  hashes computed again from the fields: {len(seals) - len(wrong)} as stored" + (f", {len(wrong)} NOT" if wrong else ""))
        for s in wrong[:5]:
            print(f"    NOT as stored: the seal of {seals[s].get('file')}")
        if len(starts) <= 1:
            first = seals[starts[0]].get("prev") == "none" if starts else False
            print("  no gap in these days" + (" (from the appliance's first seal)" if first else " (it goes on from a seal before these days)"))
        else:
            print(f"  GAPS: {len(starts) - 1} seal(s) whose seal before is not in the indexer:")
            for s in starts[1:6]:
                print(f"    before the seal of {seals[s].get('file')}")
        # a chain has one line: sealing on an appliance takes a lock, so two seals after the same one, or two seals of
        # the same file, mean that the event store was written anew or the appliance came back from an older copy
        after, sealed = {}, {}
        for s in c["order"]:
            after.setdefault(seals[s].get("prev"), []).append(s)
            sealed.setdefault(seals[s].get("file"), []).append(s)
        forks = [p for p in after if len(after[p]) > 1]
        twice = [n for n in sealed if len(sealed[n]) > 1]
        if forks or twice:
            print(f"  BRANCH: {len(forks)} seal(s) followed by more than one, {len(twice)} file(s) sealed more than once: the"
                  " event store was written anew, or the appliance came back from an older copy of its disk")
            for p in forks[:5]:
                where = ("the start of the chain" if p == "none" else
                         f"the seal of {seals[p].get('file')}" if p in seals else "a seal before these days")
                print(f"    after {where}: " + ", ".join(
                    f"{seals[s].get('file')} ({seals[s].get('lines')} lines, sha256 {str(seals[s].get('sha256'))[:12]})"
                    for s in after[p]))
            for n in twice[:5]:
                print(f"    {n}: sealed {len(sealed[n])} times, with " + ", ".join(f"{seals[s].get('lines')} lines" for s in sealed[n]))
        bad += len(wrong) + max(0, len(starts) - 1) + len(forks) + len(twice)
        for s, d in seals.items():
            for i in str(d.get("samples", "-")).split(","):
                if i and i != "-":
                    f.write(f"{i} {d.get('file')}\n")
# one chain per appliance: a second one under the same agent name is an appliance installed again, or seals that were
# started anew (not counted as wrong: a reinstalled appliance keeps its agent name)
per_agent = {}
for chain, c in chains.items():
    for a in c["agents"]:
        per_agent.setdefault(a, []).append(chain)
for a, cs in sorted(per_agent.items()):
    if len(cs) > 1:
        print(f"note: agent {a} sealed in {len(cs)} chains: the appliance was installed again, or its seals were started anew")
sys.exit(1 if bad else 0)
PYEOF
  # the sample events among the alerts, 500 at a time
  : > "$tmp/found"
  sort -u -k1,1 "$tmp/ids" -o "$tmp/ids"
  cut -d' ' -f1 "$tmp/ids" | split -l 500 - "$tmp/part."
  for part in "$tmp"/part.*; do
    [ -s "$part" ] || continue
    q=$("$PY" -c 'import json, sys
ids = [l.strip() for l in open(sys.argv[1]) if l.strip()]
print(json.dumps({"size": 0, "query": {"terms": {"data.collector_id": ids}}, "aggs": {"ids": {"terms": {"field": "data.collector_id", "size": len(ids)}}}}))' "$part")
    api POST "/$ALERTS/_search" "$q" | "$PY" -c 'import json, sys
for b in json.load(sys.stdin).get("aggregations", {}).get("ids", {}).get("buckets", []): print(b["key"])' >> "$tmp/found" ||
      { echo "the indexer did not answer the search of the sample events"; rm -rf "$tmp"; return 2; }
  done
  "$PY" - "$tmp/ids" "$tmp/found" <<'PYEOF' || rc=1
import sys
ids = dict(l.split(" ", 1) for l in open(sys.argv[1]).read().split("\n") if l)
found = set(l for l in open(sys.argv[2]).read().split("\n") if l)
missing = [i for i in sorted(ids) if i not in found]
print(f"sample events named by the seals: {len(ids)}, found among the alerts: {len(ids) - len(missing)}" + (f", MISSING {len(missing)}:" if missing else ""))
for i in missing[:10]:
    print(f"  collector_id {i} (in {ids[i]})")
sys.exit(1 if missing else 0)
PYEOF
  rm -rf "$tmp"
  return "$rc"
}

# --- the template of the state report ---------------------------------------------------------------------------------
STATE_NUMBERS="uptime_s unfed_bytes unfed_files unconfirmed_bytes unconfirmed_files confirmed_age_s heartbeat_age_s
protect_heartbeat_age_s ecos_heartbeat_age_s protect_event_age_s ecos_event_age_s events_last_hour heartbeats_last_hour
truncated_last_hour unparsed_last_hour oldest_unconfirmed_age_s written_bytes_per_s fed_bytes_per_s confirmed_bytes_per_s
feed_speed_bytes_per_s catch_up_s store_limit_s store_mb store_cap_mb store_files disk_pct ha_peer_age_s warnings"
template(){ # template install|status
  local what="${1:-}" body
  case "$what" in install|status) ;; *) echo "usage: $0 template install|status"; return 2 ;; esac
  indexer_setup || return $?
  # an indexer that does not answer (address, certificate, credentials) has neither refused the template nor lost it
  api GET / >/dev/null 2>&1 ||
    { echo "the indexer did not answer at $URL (address, certificate or credentials)"; return 2; }
  if [ "$what" = install ]; then
    body=$("$PY" -c 'import json, sys
props = {k: {"type": "long"} for k in sys.argv[2].split()}
print(json.dumps({"index_patterns": [sys.argv[1]], "order": 10,
                  "mappings": {"properties": {"data": {"properties": {"collector_state": {"properties": props}}}}}}))' \
      "$ALERTS" "$STATE_NUMBERS")
    api PUT "/_template/$NAME" "$body" >/dev/null || { echo "the indexer refused the template"; return 1; }
    echo "index template $NAME stored: data.collector_state.* numbers as numbers in the alerts indices made from now on"
    return 0
  fi
  if api GET "/_template/$NAME" >/dev/null 2>&1; then echo "index template $NAME: there"; else echo "index template $NAME: not there ($0 template install)"; fi
  api GET "/$ALERTS/_mapping/field/data.collector_state.unfed_bytes" 2>/dev/null | "$PY" -c 'import json, sys
m = json.load(sys.stdin)
newest = sorted(m)[-1] if m else None
t = None
if newest:
    f = m[newest].get("mappings", {}).get("data.collector_state.unfed_bytes", {}).get("mapping", {})
    t = next(iter(f.values()), {}).get("type") if f else None
print(f"newest alerts index {newest or chr(45)}: data.collector_state.unfed_bytes mapped as {t or chr(45)}")'
}

case "$ACTION" in
  rules) rules "${2:-}" ;;
  logtest) logtest ;;
  index) index "${2:-}" ;;
  template) template "${2:-}" ;;
esac
