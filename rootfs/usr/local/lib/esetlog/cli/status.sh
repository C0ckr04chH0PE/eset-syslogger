# shellcheck shell=sh
# cli/status.sh - esetlog: looking at the appliance: status, doctor, the configuration, the TLS listener, the self-check
# Sourced by esetlog (rootfs/usr/local/sbin/esetlog), which sets CFG, TLS, PKI, LOGD, META, LIB, TASKD, TAUGHT
# and VERSION, reads the configuration and the libraries first and runs as root (POSIX sh).

cmd_status(){ # esetlog status
    # --json: the state as one JSON object, for scripts and monitoring (esetlog-state; docs/OPERATIONS.md)
    if [ "${2:-}" = --json ]; then /usr/local/sbin/esetlog-state; exit $?; fi
    c "== eset-syslogger $VERSION =="; hostname -f; uptime
    [ -f /etc/esetlog/state/firstboot.failed ] && c "FIRST BOOT FAILED at $(cat /etc/esetlog/state/firstboot.failed): see $META/firstboot.log"
    ha_units=""; [ -z "${HA_MODE:-}" ] || ha_units="keepalived esetlog-ha esetlog-peer-sshd"
    c "-- services"; for s in rsyslog wazuh-agent nftables chrony ssh esetlog-fwlog esetlog-watchdog esetlog-cleanup.timer esetlog-update.timer esetlog-precreate.timer esetlog-rotate.timer esetlog-selfcheck.timer $ha_units; do
      st=$(systemctl is-active "$s" 2>/dev/null)
      # chrony and ssh may be off on purpose: say so
      case "$s:$st:$(systemctl is-enabled "$s" 2>/dev/null)" in
        chrony:inactive:disabled|chrony:inactive:masked) st="off (no NTP server set: the clock follows the hypervisor)" ;;
        ssh:inactive:disabled|ssh:inactive:masked) st="off (administrative SSH is not enabled: esetlog ssh-enable)" ;;
      esac
      printf '%-26s %s\n' "$s" "$st"; done
    c "-- Wazuh agent"; guard_version_note
    grep -E "^(status|last_keepalive|last_ack|msg_count|msg_sent|msg_buffer)=" "$(agent_state_file)" 2>/dev/null || echo "no state file yet (agent not connected)"
    act=$(agent_active_node 2>/dev/null); echo "server nodes, in the configured order: ${WAZUH_MANAGER:-?}${LAN_GW:+ (LAN-side gateway $LAN_GW)}"
    ord=$(agent_conf_nodes); [ -z "$ord" ] || [ "$ord" = "${WAZUH_MANAGER:-}" ] || echo "order since the last start of the agent (the nodes that answered then go first): $ord"
    echo "connected to: ${act:-no node}"
    c "-- delivery of the ESET events (docs/OPERATIONS.md, \"Delivery to the manager\")"
    pause_note
    if [ "$(guard_mode)" = off ]; then
      c "delivery guard: OFF (set by the administrator)"
      echo "  the guard only feeds the agent: what it holds when a connection breaks, a process ends or a queue overflows is lost (esetlog set-delivery-guard auto)"
    else
      echo "delivery guard: on; it goes by $(guard_views_note)"
    fi
    feed_dose; ff=$(feed_current); feed_reader || true
    if [ -n "$FR_pid" ]; then rd="read by the agent (process $FR_pid)"; else rd="not opened by the agent yet"; fi
    # shellcheck disable=SC2154  # D_bytes and D_lines come from feed_dose (delivery.sh)
    echo "feed file: ${ff:-none yet} ($D_bytes bytes, $D_lines events fed into it; $rd)"
    u=$(unfed); [ "${u%% *}" = 0 ] && echo "not fed yet: nothing" || echo "not fed yet: ${u%% *} bytes in ${u##* } event file(s)"
    dt=$(delivered_time); da=$(delivered_age); u=$(unconfirmed)
    ou=$(oldest_unconfirmed); [ -z "$ou" ] || ou=", the oldest written in the hour from $(event_file_hour "$ou")"
    if [ -n "$dt" ]; then echo "confirmed by the manager: what was fed up to $dt (${da:-?} s ago); not confirmed yet: ${u%% *} bytes in ${u##* } event file(s)$ou, fed again after a failure"
    else echo "confirmed by the manager: nothing yet (the first confirmation follows within a minute of the agent's connection)"; fi
    nt=$(guard_agent_note); [ -z "$nt" ] || echo "note: $nt"
    if [ -n "${HA_MODE:-}" ]; then c "-- HA pair (esetlog ha status)"; /usr/local/sbin/esetlog-ha status 2>/dev/null | head -n 9; fi
    c "-- ESET on this appliance (esetlog edr-status)"; edr_status_lines 2>/dev/null || echo "unknown"
    c "-- TLS certificate"; openssl x509 -in $TLS/server.crt -noout -subject -enddate -ext subjectAltName 2>/dev/null
    [ -f $PKI/ca.key.enc ] && echo "root CA key: stored encrypted on this appliance ($PKI/ca.key.enc)" || echo "root CA key: not on this appliance"
    c "-- listener 6514"; ss -tln | grep -E ':6514 ' || echo "NOT LISTENING"
    reg="${ESET_REGION:-}"; ereg="${ECOS_REGION:-}"
    # shellcheck disable=SC2154  # v is set by the eval
    if [ -z "$reg" ]; then    # the build-host workflow configures the addresses only: the region is read off them
      reg=custom; for x in ${REGIONS:-}; do eval "v=\${REGION_$x:-}"; [ "${v##*|}" != "${ESET_SYSLOG_SOURCES:-}" ] || reg=$x; done
    fi
    # shellcheck disable=SC2154  # v is set by the eval
    if [ -z "$ereg" ]; then
      ereg=custom; for x in ${ECOS_REGIONS:-}; do eval "v=\${ECOS_REGION_$x:-}"; [ "${v##*|}" != "${ECOS_SOURCES:-}" ] || ereg=$x; done
    fi
    if [ -n "${ESET_SYSLOG_SOURCES:-}" ]; then echo "ESET PROTECT sources: $ESET_SYSLOG_SOURCES (region $reg)"
    else echo "ESET PROTECT: not used (esetlog set-region <code>)"; fi
    if [ -n "${ECOS_SOURCES:-}" ]; then echo "ESET Cloud Office Security sources: $ECOS_SOURCES (region $ereg)"
    else echo "ESET Cloud Office Security: not used (esetlog set-ecos-region <code>)"; fi
    [ -n "${TEST_SOURCES:-}" ] && echo "TEST SOURCES STILL ALLOWED: $TEST_SOURCES (esetlog set-test-sources \"\")"
    [ -n "${ESET_SYSLOG_SOURCES:-}" ] && echo "ESET PROTECT tenant pinned: ${ESET_TENANT_ID:-none (any tenant behind the ESET addresses is accepted; esetlog set-tenant <id>)}"
    # the tenants ESET PROTECT sent (what came from the ESET Cloud Office Security addresses names its sending host)
    ex=$(printf '%s' "${ECOS_SOURCES:-}" | sed 's/\./\\./g; s/ \{1,\}/|/g')
    t=$(grep -a 'tenant=' $META/eset-audit.log 2>/dev/null | { if [ -n "$ex" ]; then grep -avE "peer=($ex) "; else cat; fi; } | grep -ao 'tenant=[^ ]*' | sort | uniq -c | sort -rn | head -n 3 | awk '{printf "%s (%s msgs) ", substr($2,8), $1}')
    [ -n "$t" ] && echo "ESET PROTECT tenants seen in the audit log: $t"
    c "-- last HEARTBEAT from ESET"; tail -1 $META/heartbeat.log 2>/dev/null || echo "none yet"
    # not in a support bundle: these lines name the computers of single events
    [ -n "${ESETLOG_BUNDLE:-}" ] || { c "-- last events (audit)"; tail -3 $META/eset-audit.log 2>/dev/null || echo "none yet"; }
    c "-- client task types (esetlog task-types)"
    n1=$(as_receiver cut -d'"' -f1 $TASKD/learned 2>/dev/null | sort -u | wc -l); n2=$(grep -c . $TAUGHT 2>/dev/null); n3=$(as_receiver grep -c . $TASKD/unknown 2>/dev/null)
    echo "learned from the console: ${n1:-0}, set by hand: ${n2:-0}, runs written without a type: ${n3:-0}"
    c "-- last self-check warnings"; tail -3 $META/selfcheck.log 2>/dev/null || echo "none"
    c "-- event files ($LOGD), retention ${RETENTION_DAYS:-7} days"; ls -lh $LOGD/eset-*.json* 2>/dev/null | tail -5 || echo "none"; du -sh $LOGD 2>/dev/null
    c "-- firewall counters"; nft list chain inet filter input 2>/dev/null | grep -E 'counter' | sed 's/^ *//'
    c "-- disk"; df -h / | tail -1
}

cmd_doctor(){ # esetlog doctor
    /usr/local/sbin/esetlog-smoke
}

cmd_show_config(){ # esetlog show-config
    c "$CFG (secrets removed):"; grep -vE '^(WAZUH_ENROLL_PASSWORD|SSH_ADMIN_PUBKEY|HA_PAIR_PASSWORD|EDR_MOK_PASSWORD|EDR_INSTALL_LINK)=' $CFG
}

cmd_test_tls(){ # esetlog test-tls
    c "Local TLS handshake test on 127.0.0.1:6514:"
             sni=""; echo "${FQDN:-}" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$' || sni="-servername ${FQDN:-localhost}"
             # shellcheck disable=SC2086
             echo | openssl s_client -connect 127.0.0.1:6514 $sni -CAfile $TLS/ca.pem 2>&1 | grep -E 'Verify return|Protocol|Cipher|subject=|issuer='
}

cmd_selfcheck_now(){ # esetlog selfcheck-now
    /usr/local/sbin/esetlog-selfcheck; tail -n 5 $META/selfcheck.log 2>/dev/null || echo "no warnings"
}

cmd_version(){ # esetlog version
    echo "$VERSION"
}
