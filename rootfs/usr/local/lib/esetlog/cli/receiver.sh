# shellcheck shell=sh
# cli/receiver.sh - esetlog: the receiver of the ESET events: sources, tenants, retention, its files and the client task types
# Sourced by esetlog (rootfs/usr/local/sbin/esetlog), which sets CFG, TLS, PKI, LOGD, META, LIB, TASKD, TAUGHT
# and VERSION, reads the configuration and the libraries first and runs as root (POSIX sh).

# systemd's start limit (5 starts in 10 s) is meant for a crash loop and would leave the receiver stopped after a few
# configuration changes in a row: a deliberate restart resets the counter first
restart_receiver(){ systemctl reset-failed rsyslog 2>/dev/null; systemctl restart rsyslog; }
# the receiver restarts too: its own peer list changes with the sources
reload_receiver(){ reload_fw; restart_receiver || { echo "ERROR: rsyslog did not restart (esetlog doctor)"; exit 1; }; }
# what no_conflict says of the sources: the three lists are one set of the firewall (eset_src)
SRC_SET="the sources of ESET PROTECT, of ESET Cloud Office Security and of the tests are one list in the firewall"
tkey(){ printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g' | tr '"' "'"; }   # a task name as esetlog-tasks keys it
task_type_of(){ # the listed type (task-types.txt) matching a type entered by hand, ignoring case
  grep -v '^#' "$LIB/task-types.txt" | while IFS= read -r _t; do
    [ "$(printf '%s' "$_t" | tr 'A-Z' 'a-z')" = "$(printf '%s' "$1" | tr 'A-Z' 'a-z')" ] && { printf '%s' "$_t"; break; }
  done; }

cmd_tail(){ # esetlog tail
    # the file the receiver writes now: the current UTC hour's
             f="$LOGD/eset-$(date -u +%Y%m%d-%H).json"; c "following $f"; tail -f "$f"
}

cmd_nonjson(){ # esetlog nonjson
    tail -n "${2:-20}" $META/eset-nonjson.log 2>/dev/null
}

cmd_rejected(){ # esetlog rejected
    tail -n "${2:-20}" $META/eset-rejected.log 2>/dev/null
}

cmd_retention_now(){ # esetlog retention-now
    /usr/local/sbin/esetlog-cleanup -v
}

# --- configuration changes ------------------------------------------------------------------------
# a change the firewall render or load rejects is undone: the previous configuration is written back. ESET PROTECT
# and ESET Cloud Office Security are configured separately; at least one of them sends to this appliance.
cmd_set_region(){ # esetlog set-region
    r="${2:-}"; if [ -z "$r" ]; then c "ESET PROTECT regions:"; for x in ${REGIONS:-}; do eval "v=\$REGION_$x"; echo "  $x  ${v%%|*}"; done; echo "  none  ESET PROTECT not used"; echo "usage: esetlog set-region <code>|none"; exit 0; fi
    if [ "$r" = none ]; then
      [ -n "${ECOS_SOURCES:-}" ] || { echo "ESET Cloud Office Security is not configured either: one ESET cloud service at least (esetlog set-ecos-region <code>)"; exit 1; }
      setcfg ESET_REGION none; setcfg ESET_SYSLOG_SOURCES ""; reload_receiver && c "ESET PROTECT not used: its source addresses are closed"
    else
      v=""; for x in ${REGIONS:-}; do [ "$x" = "$r" ] && eval "v=\${REGION_$x:-}"; done    # eval only for a listed code
      [ -n "$v" ] || { echo "unknown region $r (one of: ${REGIONS:-} none)"; exit 1; }
      ips="${v##*|}"; no_conflict "$ips ${ECOS_SOURCES:-} ${TEST_SOURCES:-}" "$SRC_SET" || exit 1
      setcfg ESET_REGION "$r"; setcfg ESET_SYSLOG_SOURCES "$ips"; reload_receiver && c "ESET PROTECT sources set to: $ips"
    fi
}

cmd_set_ecos_region(){ # esetlog set-ecos-region
    r="${2:-}"; if [ -z "$r" ]; then c "ESET Cloud Office Security data centers (the ECOS console names its data center under About):"; for x in ${ECOS_REGIONS:-}; do eval "v=\$ECOS_REGION_$x"; echo "  $x  ${v%%|*}"; done; echo "  none  ESET Cloud Office Security not used"; echo "usage: esetlog set-ecos-region <code>|none"; exit 0; fi
    if [ "$r" = none ]; then
      [ -n "${ESET_SYSLOG_SOURCES:-}" ] || { echo "ESET PROTECT is not configured either: one ESET cloud service at least (esetlog set-region <code>)"; exit 1; }
      setcfg ECOS_REGION none; setcfg ECOS_SOURCES ""; reload_receiver && c "ESET Cloud Office Security not used: its source address is closed"
    else
      v=""; for x in ${ECOS_REGIONS:-}; do [ "$x" = "$r" ] && eval "v=\${ECOS_REGION_$x:-}"; done
      [ -n "$v" ] || { echo "unknown ECOS region $r (one of: ${ECOS_REGIONS:-} none)"; exit 1; }
      ips="${v##*|}"; no_conflict "${ESET_SYSLOG_SOURCES:-} $ips ${TEST_SOURCES:-}" "$SRC_SET" || exit 1
      setcfg ECOS_REGION "$r"; setcfg ECOS_SOURCES "$ips"; reload_receiver && c "ESET Cloud Office Security sources set to: $ips (the certificate chain for its console: esetlog show-chain)"
    fi
}

cmd_set_sources(){ # esetlog set-sources
    valid_list "${2:-}" || { echo "usage: esetlog set-sources \"ip ip ...\"   (addresses or networks /8 to /32)"; exit 1; }
    no_conflict "$2 ${ECOS_SOURCES:-} ${TEST_SOURCES:-}" "$SRC_SET" || exit 1
    setcfg ESET_REGION custom; setcfg ESET_SYSLOG_SOURCES "$2"; reload_receiver && c "ESET PROTECT sources set"
}

cmd_set_test_sources(){ # esetlog set-test-sources
    # no argument is no "" (none): the usage, nothing changed
    [ $# -ge 2 ] && { [ -z "$2" ] || valid_list "$2"; } || { echo "usage: esetlog set-test-sources \"ip ...\"   (\"\" = none; addresses or networks /8 to /32)"; exit 1; }
    no_conflict "${ESET_SYSLOG_SOURCES:-} ${ECOS_SOURCES:-} ${2:-}" "$SRC_SET" || exit 1
    setcfg TEST_SOURCES "${2:-}"; reload_receiver && c "test sources: ${2:-none}"
}

cmd_set_tenant(){ # esetlog set-tenant
    # one tenant or several, separated by spaces (a console with several companies: the company's tenant for the
    # endpoint events, the one above it for the console's audit log)
    t=$(printf '%s' "${2:-}" | tr -s ' ' | sed 's/^ //; s/ $//')   # no argument is no "": the usage, nothing changed
    [ $# -ge 2 ] && re "$t" '^([A-Za-z0-9._:-]{1,64}( [A-Za-z0-9._:-]{1,64}){0,7})?$' || { echo "usage: esetlog set-tenant \"<identifier> [<identifier> ...]\"   (\"\" = accept any tenant; at most 8); the values are shown as tenant= in $META/eset-audit.log"; exit 1; }
    setcfg ESET_TENANT_ID "$t"; reload_receiver && c "ESET PROTECT tenant filter: ${t:-none (any tenant accepted)}"
}

cmd_set_retention(){ # esetlog set-retention
    case "${2:-}" in [7-9]|1[0-4]) ;; *) echo "usage: esetlog set-retention <days 7-14>"; exit 1 ;; esac; setcfg RETENTION_DAYS "$2"; c "retention: $2 days"
}

cmd_task_types(){ # esetlog task-types
    # what the appliance knows of the client tasks: the type of a run is looked up by the task's name
    c "Task types set by hand (esetlog set-task-type), they take precedence:"
    if [ -s $TAUGHT ]; then awk -F'"' -v q="'" '{n = $1; gsub("\\\\" q, "\"", n); gsub(/\\\\/, "\\", n); printf "  %-46s %s\n", $2, n}' $TAUGHT; else echo "  none"; fi
    c "Task types learned from the console's audit entries that created the tasks (newest 30):"
    if [ -s $TASKD/learned ]; then as_receiver cat $TASKD/learned | awk -F'"' -v q="'" '{t[$1]=$2; d[$1]=$3} END {for (k in t) {n = k; gsub("\\\\" q, "\"", n); gsub(/\\\\/, "\\", n); printf "%s  %-40s %s\n", d[k], t[k], n}}' | sort -r | head -n 30
    else echo "  none yet"; fi
    c "Runs written without a type (the appliance never saw the task created; newest 20):"
    if [ -s $TASKD/unknown ]; then as_receiver cat $TASKD/unknown | awk -F'"' -v q="'" '{c[$1]++; l[$1]=$2} END {for (k in c) {n = k; gsub("\\\\" q, "\"", n); gsub(/\\\\/, "\\", n); printf "%s  x%-4d %s\n", l[k], c[k], n}}' | sort -r | head -n 20
      echo "set their type: esetlog set-task-type \"<task name>\" \"<type>\" (types: esetlog set-task-type)"
    else echo "  none"; fi
}

cmd_set_task_type(){ # esetlog set-task-type
    if [ -z "${2:-}" ] || [ -z "${3:-}" ]; then
      echo "usage: esetlog set-task-type \"<task name as in the console>\" \"<type>\"   (the type of its runs; types:)"
      grep -v '^#' "$LIB/task-types.txt" | sed 's/^/  /'; exit 1; fi
    name_ok "$2" 250 || { echo "the task name must be one line of at most 250 characters"; exit 1; }
    t=$(task_type_of "$3"); [ -n "$t" ] || { echo "unknown type \"$3\" (esetlog set-task-type: list)"; exit 1; }
    K=$(tkey "$2"); export K
    { [ -f $TAUGHT ] && awk -F'"' '$1 != ENVIRON["K"]' $TAUGHT; printf '%s"%s"%s\n' "$K" "$t" "$(date -u +%F)"; } > $TAUGHT.new &&
      chown root:esetlog $TAUGHT.new && chmod 0640 $TAUGHT.new && mv -f $TAUGHT.new $TAUGHT &&
      c "runs of \"$2\" are written with the type $t"
}

cmd_del_task_type(){ # esetlog del-task-type
    [ -n "${2:-}" ] || { echo "usage: esetlog del-task-type \"<task name>\""; exit 1; }
    K=$(tkey "$2"); export K
    awk -F'"' '$1 == ENVIRON["K"] {f = 1} END {exit !f}' $TAUGHT 2>/dev/null || { echo "no type set by hand for \"$2\""; exit 1; }
    awk -F'"' '$1 != ENVIRON["K"]' $TAUGHT > $TAUGHT.new && chown root:esetlog $TAUGHT.new && chmod 0640 $TAUGHT.new &&
      mv -f $TAUGHT.new $TAUGHT && c "the type set by hand for \"$2\" is removed (a learned type applies again)"
}
