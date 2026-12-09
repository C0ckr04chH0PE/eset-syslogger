#!/usr/bin/env bash
# eset-syslogger-dedup.sh - one document per ESET event in the Wazuh indexer (optional)
#
#   usage: eset-syslogger-dedup.sh install|status|repair|watch|unwatch|remove
#     install   store the pipeline (again) and add its call to the Wazuh alerts pipeline
#     status    whether both are in place
#     repair    put back what is missing, change nothing else (what the timer runs)
#     watch     as root: run repair every 10 minutes (systemd timer, else cron) with an indexer account of its
#               own that may only read and store ingest pipelines (/etc/eset-syslogger-dedup.env)
#     unwatch   remove the timer and that account
#     remove    remove the account of a timer, the call and the pipeline (and the timer, when it runs here)
#   environment: INDEXER_URL (default https://localhost:9200), INDEXER_USER (default admin), INDEXER_PASSWORD
#   (asked for when not set), INDEXER_CA (the indexer's CA file; default: the one in Filebeat's settings, if any),
#   INDEXER_INSECURE=1 (no certificate check; not for watch), ALERTS_PIPELINE (default: the pipeline named
#   filebeat-*-wazuh-alerts-pipeline)
#   run on a Wazuh manager node or anywhere the indexer's REST API answers; needs curl and python3 (on a manager
#   node Wazuh's own python3 is used when there is no other)
#
# Each ESET event gets a document id derived from the event as ESET sent it, so a copy delivered again replaces the
# first document; other documents and the manager's own mail and integrations are not affected. The call is the
# last processor of the Wazuh alerts pipeline because a final pipeline set by an index template would not run (the
# Wazuh pipeline moves every alert to the index of its day). A Wazuh upgrade that reloads the alerts pipeline
# (filebeat setup --pipelines) removes the call: watch puts it back within 10 minutes, else run repair after an
# upgrade (status tells). Without the call nothing is lost; the copies are stored again, as before.
# Details: wazuh/README.md, section 6.
set -euo pipefail
ACTION="${1:-}"
case "$ACTION" in install|status|repair|watch|unwatch|remove) ;; *) awk 'NR == 1 {next} !/^#/ {exit} {sub(/^# ?/, ""); print}' "$0"; exit 1 ;; esac
LIB=/usr/local/lib/eset-syslogger-dedup; ENVF=/etc/eset-syslogger-dedup.env; UNIT=eset-syslogger-dedup
WUSER=eset-syslogger-dedup; WROLE=eset_syslogger_dedup
HERE="$(cd "$(dirname "$0")" && pwd)"
URL="${INDEXER_URL:-https://localhost:9200}"; URL="${URL%/}"
USR="${INDEXER_USER:-admin}"
NAME=eset-syslogger-dedup
DEF="$HERE/eset-syslogger-dedup-pipeline.json"
PY=$(command -v python3 || true); [ -n "$PY" ] || PY=/var/ossec/framework/python/bin/python3
[ -x "$PY" ] || { echo "python3 is needed (or run this on a Wazuh manager node)"; exit 1; }
command -v curl >/dev/null || { echo "curl is needed"; exit 1; }
[ -f "$DEF" ] || { echo "$DEF is missing (keep this script next to it)"; exit 1; }
if [ -z "${INDEXER_PASSWORD:-}" ]; then read -r -s -p "password of $USR at $URL: " INDEXER_PASSWORD; echo; fi
# the indexer's certificate is checked against INDEXER_CA, else the CA Filebeat uses on a manager node; without a CA
# only with INDEXER_INSECURE=1 (never for the watch timer)
fb_ca(){ # first CA file of Filebeat's output (inline list or one item per line)
  awk '/^[[:space:]]*ssl\.certificate_authorities:/ { sub(/^[^:]*:/, ""); if ($0 ~ /[^[:space:]]/) { print; exit } n = 1; next }
       n { sub(/^[[:space:]]*-/, ""); print; exit }' /etc/filebeat/filebeat.yml 2>/dev/null | sed "s/[][\"' ]//g; s/,.*//" || true
}
if [ -z "${INDEXER_CA:-}" ]; then
  for _c in "$(fb_ca)" /etc/filebeat/certs/root-ca.pem; do
    if [ -n "$_c" ] && [ -r "$_c" ]; then INDEXER_CA=$_c; break; fi
  done
fi
if [ -n "${INDEXER_CA:-}" ]; then TLS=(--cacert "$INDEXER_CA")
elif [ "${INDEXER_INSECURE:-}" = 1 ]; then TLS=(-k); echo "warning: the indexer's certificate is not verified (INDEXER_INSECURE=1)" >&2
else echo "set INDEXER_CA to the indexer's CA file (or INDEXER_INSECURE=1 to skip the check)"; exit 1; fi
# credentials go to curl on stdin, not on its command line (curl config syntax: escape backslash and quote)
CRED="$USR:$INDEXER_PASSWORD"; CRED="${CRED//\\/\\\\}"; CRED="${CRED//\"/\\\"}"
api(){ # api <method> <path> [file with the body]
  local m="$1" p="$2" f="${3:-}"
  printf 'user = "%s"\n' "$CRED" | curl -sS "${TLS[@]}" -K - -X "$m" \
    -H 'Content-Type: application/json' ${f:+--data-binary "@$f"} "$URL$p"
}
acked(){ case "$1" in *'"acknowledged":true'*) return 0 ;; *) return 1 ;; esac; }
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
GIVEN_PIPELINE="${ALERTS_PIPELINE:-}"
[ -z "${INDEXER_CA:-}" ] || INDEXER_CA="$(cd "$(dirname "$INDEXER_CA")" && pwd)/$(basename "$INDEXER_CA")"
find_alerts(){ # name of the Wazuh alerts pipeline into ALERTS_PIPELINE, its definition into $TMP/alerts.json
if [ -z "${ALERTS_PIPELINE:-}" ]; then
  api GET "/_ingest/pipeline/filebeat-*-wazuh-alerts-pipeline" > "$TMP/found.json" || true
  ALERTS_PIPELINE=$("$PY" -c 'import json, sys
try:
    d = json.load(open(sys.argv[1]))
except ValueError:
    d = {}
n = [k for k in d if isinstance(d[k], dict) and "processors" in d[k]] if isinstance(d, dict) else []
print(n[0] if len(n) == 1 else "")' "$TMP/found.json")
  if [ -z "$ALERTS_PIPELINE" ]; then
    echo "no single Wazuh alerts pipeline (filebeat-*-wazuh-alerts-pipeline) at $URL; set ALERTS_PIPELINE. Answer:"
    head -c 400 "$TMP/found.json"; echo; exit 1
  fi
fi
api GET "/_ingest/pipeline/$ALERTS_PIPELINE" > "$TMP/alerts.json"
}
# edit add|remove|check: writes alerts.new.json with the call added or removed, or prints present or absent
edit(){ "$PY" - "$1" "$ALERTS_PIPELINE" "$NAME" "$TMP/alerts.json" "$TMP/alerts.new.json" <<'EOF'
import json, sys
mode, pname, name, src, dst = sys.argv[1:6]
p = json.load(open(src))[pname]
procs = p.get("processors", [])
calls = [x for x in procs if isinstance(x, dict) and isinstance(x.get("pipeline"), dict) and x["pipeline"].get("name") == name]
if mode == "check":
    print("present" if calls else "absent")
    sys.exit(0)
if mode == "add" and not calls:
    procs.append({"pipeline": {"name": name, "ignore_failure": True}})
if mode == "remove":
    procs = [x for x in procs if x not in calls]
p["processors"] = procs
json.dump(p, open(dst, "w"))
EOF
}
has_pipeline(){ case "$(api GET "/_ingest/pipeline/$NAME" || true)" in *"\"$NAME\""*) return 0 ;; *) return 1 ;; esac; }
store_pipeline(){ acked "$(api PUT "/_ingest/pipeline/$NAME" "$DEF")" || { echo "the pipeline $NAME could not be stored"; exit 1; }; }
add_call(){ # keeps a copy of the unchanged alerts pipeline in the current directory
  local b; b="./$ALERTS_PIPELINE.before-$NAME.$(date +%Y%m%d%H%M%S).json"
  cp "$TMP/alerts.json" "$b"
  edit add
  acked "$(api PUT "/_ingest/pipeline/$ALERTS_PIPELINE" "$TMP/alerts.new.json")" \
    || { echo "the call could not be added to $ALERTS_PIPELINE (unchanged; copy before: $b)"; exit 1; }
  echo "call added as the last processor of $ALERTS_PIPELINE (copy before: $b)"
}
sec(){ # sec <method> <path> [body]: the indexer's security API; true on 200 or 201 (a DELETE also on 404)
  local f="$TMP/sec.json" c
  printf '%s' "${3:-}" > "$f"
  c=$(printf 'user = "%s"\n' "$CRED" | curl -sS "${TLS[@]}" -K - -X "$1" -H 'Content-Type: application/json' \
    ${3:+--data-binary "@$f"} -o "$TMP/sec.out" -w '%{http_code}' "$URL/_plugins/_security/api/$2") || c=000
  case "$c" in 200|201) return 0 ;; 404) [ "$1" = DELETE ] && return 0 ;; esac
  echo "security API, $1 $2: HTTP $c $(head -c 200 "$TMP/sec.out" 2>/dev/null)" >&2; return 1
}
drop_account(){ # the account of watch, wherever its timer runs: deleted first, so a timer elsewhere stops too
  local ok=yes
  sec DELETE "internalusers/$WUSER" || ok=no
  sec DELETE "rolesmapping/$WROLE" || ok=no
  sec DELETE "roles/$WROLE" || ok=no
  if [ "$ok" = yes ]; then echo "indexer account $WUSER and its role deleted (or not there)"
  else echo "warning: the account $WUSER or its role could not be deleted with the account $USR: delete them with an account that may use the security API"; fi
}
unwatch(){
  [ "$(id -u)" -eq 0 ] || { echo "unwatch needs root"; exit 1; }
  drop_account
  if [ -f "/etc/systemd/system/$UNIT.timer" ]; then
    systemctl disable --now "$UNIT.timer" >/dev/null 2>&1 || true
    rm -f "/etc/systemd/system/$UNIT.timer" "/etc/systemd/system/$UNIT.service"
    systemctl daemon-reload
    echo "timer removed"
  fi
  [ ! -f "/etc/cron.d/$UNIT" ] || { rm -f "/etc/cron.d/$UNIT"; echo "cron entry removed"; }
  rm -rf "$LIB" "$ENVF"
}
watch(){
  [ "$(id -u)" -eq 0 ] || { echo "watch needs root"; exit 1; }
  [ -n "${INDEXER_CA:-}" ] || { echo "watch stores a password: it needs INDEXER_CA, the indexer's certificate is verified"; exit 1; }
  { has_pipeline && [ "$(edit check)" = present ]; } || { echo "run install first"; exit 1; }
  # an account that may only read and store ingest pipelines; its password is random and stays in $ENVF
  local pw; pw="$(head -c 18 /dev/urandom | base64 | tr -d '/+=')Aa1."
  sec PUT "roles/$WROLE" '{"description":"eset-syslogger: read and store ingest pipelines","cluster_permissions":["cluster:admin/ingest/pipeline/get","cluster:admin/ingest/pipeline/put"]}' \
    || { echo "the role $WROLE could not be stored: the account $USR needs access to the security API"; exit 1; }
  sec PUT "internalusers/$WUSER" "{\"password\":\"$pw\",\"description\":\"eset-syslogger: keeps the dedup call in the Wazuh alerts pipeline\"}" \
    || { echo "the account $WUSER could not be stored"; exit 1; }
  sec PUT "rolesmapping/$WROLE" "{\"users\":[\"$WUSER\"]}" || { echo "the role could not be given to $WUSER"; exit 1; }
  install -d -m 0755 "$LIB"
  install -m 0755 "$0" "$LIB/eset-syslogger-dedup.sh"
  install -m 0644 "$DEF" "$LIB/eset-syslogger-dedup-pipeline.json"
  install -m 0644 "$INDEXER_CA" "$LIB/indexer-ca.pem"
  ( umask 077
    { echo "INDEXER_URL=$URL"; echo "INDEXER_USER=$WUSER"; echo "INDEXER_PASSWORD=$pw"
      echo "INDEXER_CA=$LIB/indexer-ca.pem"
      [ -z "$GIVEN_PIPELINE" ] || echo "ALERTS_PIPELINE=$GIVEN_PIPELINE"; } > "$ENVF" )
  # the account must work before anything relies on it
  # shellcheck source=/dev/null
  ( set -a; . "$ENVF"; cd "$TMP" && "$LIB/eset-syslogger-dedup.sh" repair ) \
    || { echo "the account $WUSER does not work yet (see above); nothing scheduled"; exit 1; }
  if command -v systemctl >/dev/null && [ -d /run/systemd/system ]; then
    cat > "/etc/systemd/system/$UNIT.service" <<EOF
[Unit]
Description=eset-syslogger: keep the dedup call in the Wazuh alerts pipeline
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
EnvironmentFile=$ENVF
StateDirectory=$UNIT
WorkingDirectory=/var/lib/$UNIT
ExecStart=$LIB/eset-syslogger-dedup.sh repair
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
EOF
    cat > "/etc/systemd/system/$UNIT.timer" <<EOF
[Unit]
Description=eset-syslogger: check the dedup call every 10 minutes

[Timer]
OnBootSec=5min
OnUnitActiveSec=10min

[Install]
WantedBy=timers.target
EOF
    systemctl daemon-reload
    systemctl enable --now "$UNIT.timer" >/dev/null
    echo "timer $UNIT.timer runs repair every 10 minutes as $WUSER (journalctl -u $UNIT)"
  elif [ -d /etc/cron.d ]; then
    echo "*/10 * * * * root mkdir -p /var/lib/$UNIT && cd /var/lib/$UNIT && set -a && . $ENVF && $LIB/eset-syslogger-dedup.sh repair 2>&1 | logger -t $UNIT" > "/etc/cron.d/$UNIT"
    echo "no systemd here: /etc/cron.d/$UNIT runs repair every 10 minutes as $WUSER (needs a running cron)"
  else
    echo "no systemd and no cron here: run \"set -a; . $ENVF; $LIB/eset-syslogger-dedup.sh repair\" every 10 minutes"
  fi
}
[ "$ACTION" = unwatch ] || find_alerts
case "$ACTION" in
  status)
    if has_pipeline; then echo "pipeline $NAME: installed"; else echo "pipeline $NAME: NOT installed"; fi
    echo "call at the end of $ALERTS_PIPELINE: $(edit check)"
    if [ -f "/etc/systemd/system/$UNIT.timer" ]; then echo "timer: $(systemctl is-active "$UNIT.timer" 2>/dev/null || true)"
    elif [ -f "/etc/cron.d/$UNIT" ]; then echo "cron entry: /etc/cron.d/$UNIT"; fi ;;
  install)
    store_pipeline
    echo "pipeline $NAME stored"
    if [ "$(edit check)" = present ]; then echo "the call is already in $ALERTS_PIPELINE"; exit 0; fi
    add_call ;;
  repair)
    has_pipeline || { store_pipeline; echo "pipeline $NAME was missing: stored again"; }
    [ "$(edit check)" = present ] || add_call ;;
  watch) watch ;;
  unwatch) unwatch ;;
  remove)
    # the account of a timer first (here or on another machine), or the timer would store both again
    if [ -f "/etc/systemd/system/$UNIT.timer" ] || [ -f "/etc/cron.d/$UNIT" ] || [ -f "$ENVF" ]; then unwatch; else drop_account; fi
    if [ "$(edit check)" = present ]; then
      edit remove
      acked "$(api PUT "/_ingest/pipeline/$ALERTS_PIPELINE" "$TMP/alerts.new.json")" \
        || { echo "the call could not be removed from $ALERTS_PIPELINE"; exit 1; }
      echo "call removed from $ALERTS_PIPELINE"
    else echo "no call in $ALERTS_PIPELINE"; fi
    if acked "$(api DELETE "/_ingest/pipeline/$NAME" || true)"; then echo "pipeline $NAME deleted"; else echo "pipeline $NAME: not deleted (not there?)"; fi ;;
esac
