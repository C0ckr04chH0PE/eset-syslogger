# shellcheck shell=sh
# cli/status.sh - esetlog: looking at the appliance: status, doctor, the configuration, the TLS listener, the self-check
# Sourced by esetlog (rootfs/usr/local/sbin/esetlog), which sets CFG, TLS, PKI, LOGD, META, LIB, TASKD, TAUGHT
# and VERSION, reads the configuration and the libraries first and runs as root (POSIX sh).

cmd_status(){ # esetlog status
    # --json: the state as one JSON object, for scripts and monitoring (esetlog-state; docs/OPERATIONS.md)
    if [ "${2:-}" = --json ]; then /usr/local/sbin/esetlog-state; exit $?; fi
    c "== eset-syslogger $VERSION =="; hostname -f; uptime
    [ -f /etc/esetlog/state/firstboot.failed ] && c "FIRST BOOT FAILED at $(cat /etc/esetlog/state/firstboot.failed): see $META/firstboot.log; fix the cause, then: esetlog firstboot-retry"
    pm=$(pkg_missing); [ -z "$pm" ] || c "PACKAGES MISSING: $pm ($(pkg_hint "$pm"))"
    ha_units=""; [ -z "${HA_MODE:-}" ] || ha_units="keepalived esetlog-ha esetlog-peer-sshd"
    c "-- services"; for s in rsyslog wazuh-agent nftables chrony ssh esetlog-fwlog esetlog-watchdog esetlog-cleanup.timer esetlog-update.timer esetlog-precreate.timer esetlog-rotate.timer esetlog-selfcheck.timer esetlog-seal.timer $ha_units; do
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
    held01=0; [ ! -f "$ESETLOG_PAUSE_FLAG" ] || held01=1
    rates_report "$held01" "${EVENTS_MAX_MB:-4096}" "${DISK_HIGHWATER:-80}"; rates_lines
    nt=$(guard_agent_note); [ -z "$nt" ] || echo "note: $nt"
    if [ -n "${HA_MODE:-}" ]; then c "-- HA pair (esetlog ha status)"; /usr/local/sbin/esetlog-ha status 2>/dev/null | head -n 9; fi
    c "-- ESET on this appliance (esetlog edr-status)"; edr_status_lines 2>/dev/null || echo "unknown"
    c "-- TLS certificate"; openssl x509 -in $TLS/server.crt -noout -subject -enddate -ext subjectAltName 2>/dev/null
    if [ ! -f $PKI/ca.key.enc ]; then echo "root CA key: not on this appliance"
    elif ca_key_presented; then echo "root CA key: stored encrypted on this appliance ($PKI/ca.key.enc)"
    else printf '%s %s\n' "root CA key: stored encrypted on this appliance ($PKI/ca.key.enc), but of another root CA" \
      "than the one it presents ($TLS/ca.pem, which ESET trusts): import that CA's key (esetlog cert-import-ca)"; fi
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
    # the tenants ESET PROTECT sent (what came from the ESET Cloud Office Security addresses names its sending host;
    # the appliance's own objects, such as the hourly seals, have an empty tenant)
    ex=$(printf '%s' "${ECOS_SOURCES:-}" | sed 's/\./\\./g; s/ \{1,\}/|/g')
    t=$(grep -a 'tenant=' $META/eset-audit.log 2>/dev/null | { if [ -n "$ex" ]; then grep -avE "peer=($ex) "; else cat; fi; } | grep -ao 'tenant=[^ ][^ ]*' | sort | uniq -c | sort -rn | head -n 3 | awk '{printf "%s (%s msgs) ", substr($2,8), $1}')
    [ -n "$t" ] && echo "ESET PROTECT tenants seen in the audit log: $t"
    # the last real lines: a power cut can leave the lines written last as NUL bytes, and an empty file (new, or
    # rotated) holds none yet
    c "-- last HEARTBEAT from ESET"
    tail -c 8192 $META/heartbeat.log 2>/dev/null | tr -d '\000' | tail -n 1 | grep -a . || echo "none yet"
    c "-- by sender and event type (the receiver's audit log and heartbeat log)"; seen_lines
    # not in a support bundle: these lines name the computers of single events
    [ -n "${ESETLOG_BUNDLE:-}" ] || { c "-- last events (audit)"
      tail -c 8192 $META/eset-audit.log 2>/dev/null | tr -d '\000' | tail -n 3 | grep -a . || echo "none yet"; }
    c "-- client task types (esetlog task-types)"
    n1=$(as_receiver cut -d'"' -f1 $TASKD/learned 2>/dev/null | sort -u | wc -l); n2=$(grep -c . $TAUGHT 2>/dev/null); n3=$(as_receiver grep -c . $TASKD/unknown 2>/dev/null)
    echo "learned from the console: ${n1:-0}, set by hand: ${n2:-0}, runs written without a type: ${n3:-0}"
    c "-- last self-check warnings"; tail -3 $META/selfcheck.log 2>/dev/null || echo "none"
    c "-- event files ($LOGD), retention ${RETENTION_DAYS:-7} days"; ls -lh $LOGD/eset-*.json* 2>/dev/null | tail -5 || echo "none"; du -sh $LOGD 2>/dev/null
    seal_lines
    c "-- firewall counters"; nft list chain inet filter input 2>/dev/null | grep -E 'counter' | sed 's/^ *//'
    c "-- disk"; df -h / | tail -1
}

human_rate(){ awk -v b="$1" 'BEGIN { if (b >= 1048576) printf "%.1f MB/s", b / 1048576; else printf "%d KB/s", (b + 512) / 1024 }'; }   # human_rate <bytes a second>
human_size(){ # human_size <bytes>: in KB, MB or GB
  awk -v b="$1" 'BEGIN { if (b >= 1073741824) printf "%.1f GB", b / 1073741824; else if (b >= 1048576) printf "%.1f MB", b / 1048576; else printf "%d KB", (b + 512) / 1024 }'
}
human_time(){ # human_time <s>: about how many minutes, hours or days
  awk -v s="$1" 'BEGIN { if (s < 90) printf "about a minute"; else if (s < 5400) printf "about %d minutes", (s + 30) / 60
    else if (s < 172800) printf "about %d hours", (s + 1800) / 3600; else printf "about %d days", (s + 43200) / 86400 }'
}
# shellcheck disable=SC2154  # the RP_ names come from rates_report (delivery/rates.sh)
rates_lines(){ # the rates and what follows for what waits, in two lines (rates_report has set the RP_ names)
  if [ "$RP_written" = -1 ]; then echo "rates: not measured yet (the delivery guard takes a sample every minute)"
  else
    _rs="the feed's speed is not measured yet (it is while a backlog is fed)"
    [ "$RP_speed" = -1 ] || _rs="the feed carries $(human_rate "$RP_speed") (measured $(date -u -d "@$RP_speed_at" '+%F %H:%M UTC' 2>/dev/null))"
    echo "rates over the last 5 minutes: written $(human_rate "$RP_written"), fed $(human_rate "$RP_fed"), confirmed $(human_rate "$RP_confirmed"); $_rs"
  fi
  # when the oldest files go at this rate (RP_limit): the event store at its limit, or earlier the oldest file that
  # waits at the end of the retention, which deletes it confirmed or not
  _rl=""
  if [ "$RP_limit" != -1 ]; then
    _rl="; at this rate the oldest files go in $(human_time "$RP_limit") (the event store reaches its limit, or the"
    _rl="$_rl oldest file that waits reaches RETENTION_DAYS)"
  fi
  case "$RP_word" in
    yes) if [ "$RP_catch" = 0 ]; then echo "backlog: none"; else echo "backlog: $(human_size "$RP_unfed") not fed yet, fed in $(human_time "$RP_catch")"; fi ;;
    no) echo "backlog: $(human_size "$RP_unfed") not fed yet and growing: as much is written as the feed carries, or more$_rl" ;;
    held) _rc=""; [ "$RP_catch" -le 0 ] || _rc=", fed in $(human_time "$RP_catch") once the manager answers"
      echo "backlog: $(human_size "$RP_unfed") waits while feeding is held back$_rc$_rl" ;;
    *) echo "backlog: $(human_size "$RP_unfed") not fed yet; how soon it is fed is not known yet (the feed's speed is measured while a backlog is fed)" ;;
  esac
}

# shellcheck disable=SC2154  # the SN_ names come from seen_report (seen.sh)
seen_lines(){ # what ESET sends, by sender and by event type (seen.sh): a line per configured ESET service, the other
  # senders of the last full hour, then a line per event type of the last 35 days
  seen_report
  _sl_at(){ if [ "$1" -ge 0 ] 2>/dev/null; then date -u -d "@$1" '+%F %H:%M UTC'; else echo none; fi; }   # _sl_at <epoch, -1: none>
  for _sl_s in protect ecos; do
    case $_sl_s in
      protect) [ -n "${ESET_SYSLOG_SOURCES:-}" ] || continue; _sl_n="ESET PROTECT"; _sl_e=$SN_protect_event; _sl_b=$SN_protect_beat ;;
      *) [ -n "${ECOS_SOURCES:-}" ] || continue; _sl_n="ESET Cloud Office Security"; _sl_e=$SN_ecos_event; _sl_b=$SN_ecos_beat ;;
    esac
    _sl_h=$(printf '%s\n' "$SN_senders_hour" | tr ' ' '\n' | sed -n "s/^$_sl_s://p")
    echo "$_sl_n: last heartbeat $(_sl_at "$_sl_b"), last event $(_sl_at "$_sl_e"), events in the last full hour: ${_sl_h:-0}"
  done
  _sl_o=$(printf '%s\n' "$SN_senders_hour" | tr ' ' '\n' | grep -E '^(test|other):' | tr '\n' ' ' | sed 's/ $//')
  [ -z "$_sl_o" ] || echo "other senders in the last full hour: $_sl_o (test: the test sources; other: an address in none of the source lists)"
  if [ -z "$SN_types_last" ]; then echo "event types: none in the last 35 days"; return 0; fi
  echo "event types: events in the last full hour, the last event, daily: came on each of the last $ESETLOG_SEEN_DAYS days (the self-check warns when it falls silent)"
  printf '%s\n%s\n%s\n' "$SN_types_hour" "$SN_types_last" "$SN_types_daily" | awk '
    NR == 1 { n = split($0, a, " "); for (i = 1; i <= n; i++) { p = index(a[i], ":"); H[substr(a[i], 1, p - 1)] = substr(a[i], p + 1) } }
    NR == 2 { nt = split($0, a, " "); for (i = 1; i <= nt; i++) { p = index(a[i], ":"); T[i] = substr(a[i], 1, p - 1); L[T[i]] = substr(a[i], p + 1) } }
    NR == 3 { n = split($0, a, " "); for (i = 1; i <= n; i++) D[a[i]] = 1 }
    END { for (i = 1; i <= nt; i++) printf "  %-32s %7d  %s %s UTC%s\n", T[i], H[T[i]] + 0, substr(L[T[i]], 1, 10), substr(L[T[i]], 12, 5), (T[i] in D) ? "  daily" : "" }'
}

seal_lines(){ # the seals of the event store in one line: how many, the newest, how many the receiver has not taken yet
  _sk_n=$(grep -c . "$ESETLOG_SEALS" 2>/dev/null); _sk_n=${_sk_n:-0}
  if [ "$_sk_n" = 0 ]; then echo "seals: none yet (the first one at 7 minutes past the hour after the first event file closed)"; return 0; fi
  _sk_l=$(tail -n 1 "$ESETLOG_SEALS" | jq -r '"\(.file), sealed \(.sealed)"' 2>/dev/null)
  _sk_s=$(cat "$ESETLOG_SEAL_SENT" 2>/dev/null)
  _sk_w=$(awk -v s="\"seal\":\"$_sk_s\"" 'f { n++ } index($0, s) { f = 1; n = 0 } END { print (f ? n + 0 : NR) }' "$ESETLOG_SEALS" 2>/dev/null)
  echo "seals: $_sk_n, the newest of $_sk_l; not taken by the receiver yet: ${_sk_w:-?} (esetlog verify-store checks the files)"
}

cmd_doctor(){ # esetlog doctor
    /usr/local/sbin/esetlog-smoke
}

cmd_show_config(){ # esetlog show-config
    c "$CFG (secrets removed):"; grep -vE '^(WAZUH_ENROLL_PASSWORD|SSH_ADMIN_PUBKEY|HA_PAIR_PASSWORD|EDR_MOK_PASSWORD|EDR_INSTALL_LINK)=' $CFG
}

cmd_config_export(){ # esetlog config-export
    # the settings as an answers file of the installer (docs/INSTALLER.md, "Unattended installation"): a new
    # installation from the ISO takes them over (docs/OPERATIONS.md, "Restoring an appliance"). No password, key or
    # certificate: the passwords are left empty to be filled in, and what the installer does not take follows as the
    # esetlog commands that set it on the new appliance. Nothing on the appliance changes
    xq(){ printf "%s='%s'\n" "$1" "$(printf '%s' "$2" | sed "s/'/'\\\\''/g")"; }        # KEY='value' for the shell
    xsq(){ printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"; }                   # a quoted argument
    xdisk=$(lsblk -dno PKNAME "$(findmnt -no SOURCE / 2>/dev/null)" 2>/dev/null | head -n 1)
    # the mirror tag of the installer (regions.env) whose hosts are APT_MIRRORS
    xmirror=$(sed -n 's/^MIRROR_\([a-z]*\)="[^|]*|\(.*\)"$/\1 \2/p' "$LIB/regions.env" |
      awk -v a="${APT_MIRRORS:-deb.debian.org security.debian.org}" '{t = $1; $1 = ""; sub(/^ /, ""); if ($0 == a) {print t; exit}}')
    # the validity of the root CA and of the server certificate in years, as the installer asks for them
    xs=$(date -d "$(openssl x509 -in $TLS/ca.pem -noout -startdate 2>/dev/null | cut -d= -f2)" +%s 2>/dev/null)
    xe=$(date -d "$(openssl x509 -in $TLS/ca.pem -noout -enddate 2>/dev/null | cut -d= -f2)" +%s 2>/dev/null)
    xca=10; [ -z "$xs" ] || [ -z "$xe" ] || xca=$(( (xe - xs + 15552000) / 31536000 )); case "$xca" in 5|10|15) ;; *) xca=10 ;; esac
    xcy=$(( ${CERT_DAYS:-730} / 365 )); case "$xcy" in 1|2|3) ;; *) xcy=2 ;; esac
    # the administrator's key as the installer takes it (one key, of a type it knows): from the account's
    # authorized_keys, where it is once installed (the configuration then holds a note instead)
    xkre='^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256|sk-ssh-ed25519@openssh\.com) [A-Za-z0-9+/=]+'
    xhome=$(getent passwd "${ADMIN_USER:-admin}" | cut -d: -f6)
    xkey=$(grep -m 1 -E "$xkre" "$xhome/.ssh/authorized_keys" 2>/dev/null)
    [ -n "$xkey" ] || ! printf '%s\n' "${SSH_ADMIN_PUBKEY:-}" | grep -qE "$xkre" || xkey=$SSH_ADMIN_PUBKEY
    xkeys=$(grep -cE '^[^#]' "$xhome/.ssh/authorized_keys" 2>/dev/null)
    echo "# eset-syslogger $VERSION: the settings of $(hostname -f) as an answers file of the installer, $(date -u +%FT%TZ)"
    echo "# A new installation from the ISO takes them over (docs/OPERATIONS.md, \"Restoring an appliance\"). Before using it:"
    echo "#   fill in the passwords left empty below (the appliance keeps none of them);"
    echo "#   check TARGET_DISK, WAN_IF and LAN_IF: the disk and the MAC addresses of the machine this file comes from;"
    echo "#   the Wazuh manager still knows the agent $WAZUH_AGENT_NAME: remove it there first, or change WAZUH_AGENT_NAME;"
    echo "#   WAZUH_AGENT_VERSION is the agent this appliance runs: empty takes the agent of the installer medium;"
    echo "#   the new appliance has a new certificate: paste it into ESET PROTECT (esetlog show-ca) and ESET Cloud Office"
    echo "#   Security (esetlog show-chain); node B of an HA pair takes the certificate of the pair from node A instead."
    echo "# It holds addresses and tenant identifiers but no secret: keep it like an inventory record."
    xq TARGET_DISK "${xdisk:-sda}"; xq WAN_IF "${WAN_MAC:-}"; xq LAN_IF "${LAN_MAC:-}"
    xq WAN_ADDR "${WAN_ADDR:-}"; xq WAN_GW "${WAN_GW:-}"; xq LAN_ADDR "${LAN_ADDR:-}"; [ -z "${LAN_GW:-}" ] || xq LAN_GW "$LAN_GW"
    xq WAZUH_MANAGER "${WAZUH_MANAGER:-}"; xq WAZUH_AGENT_NAME "${WAZUH_AGENT_NAME:-}"; xq WAZUH_AGENT_GROUP "${WAZUH_AGENT_GROUP:-}"
    # the agent this appliance runs (agent-upgrade included): a medium with another agent downloads this version
    xav=$(agent_version); [ -z "$xav" ] || xq WAZUH_AGENT_VERSION "$xav"
    xq DNS_SERVERS "${DNS_SERVERS:-}"; [ -z "${NTP_SERVERS:-}" ] || xq NTP_SERVERS "$NTP_SERVERS"
    xq FQDN "${FQDN:-}"; [ -z "${CERT_IP_SAN:-}" ] || xq CERT_IP_SAN "$CERT_IP_SAN"; xq TIMEZONE "${TIMEZONE:-UTC}"
    # ESET PROTECT by region, or the list of sources itself when it was set by hand
    case "${ESET_REGION:-}" in ""|custom) xq ESET_SYSLOG_SOURCES "${ESET_SYSLOG_SOURCES:-}" ;; *) xq ESET_REGION "$ESET_REGION" ;; esac
    # ESET Cloud Office Security by data center, the only way the installer takes it: the build-host workflow
    # configures the address only, the data center is read off it (as esetlog status does)
    xer=${ECOS_REGION:-}
    if [ -z "$xer" ] && [ -n "${ECOS_SOURCES:-}" ]; then
      # shellcheck disable=SC2154  # v is set by the eval
      for x in ${ECOS_REGIONS:-}; do eval "v=\${ECOS_REGION_$x:-}"; [ "${v##*|}" != "$ECOS_SOURCES" ] || xer=$x; done
      [ -n "$xer" ] || echo "# ECOS_SOURCES $ECOS_SOURCES is no data center of the installer: set ESET Cloud Office" \
        "Security after the installation (esetlog set-ecos-region <code>)"
    fi
    xq ECOS_REGION "${xer:-none}"; [ -z "${TEST_SOURCES:-}" ] || xq TEST_SOURCES "$TEST_SOURCES"
    [ -z "${ESET_TENANT_ID:-}" ] || xq ESET_TENANT_ID "$ESET_TENANT_ID"
    xq DEBIAN_MIRROR "${xmirror:-cdn}"
    [ -n "$xmirror" ] || echo "# the mirrors of this appliance ($APT_MIRRORS) are none the installer offers: the Debian CDN above"
    xq UPDATE_HOUR "${UPDATE_HOUR:-4}"; xq AUTO_REBOOT "${AUTO_REBOOT:-yes}"; xq RETENTION_DAYS "${RETENTION_DAYS:-7}"
    xq EVENTS_MAX_MB "${EVENTS_MAX_MB:-4096}"; xq DISK_HIGHWATER "${DISK_HIGHWATER:-80}"
    xq ADMIN_USER "${ADMIN_USER:-admin}"
    if [ -n "${SSH_ALLOWED_FROM:-}" ]; then
      xq SSH_ALLOWED_FROM "$SSH_ALLOWED_FROM"
      if [ -n "$xkey" ]; then xq SSH_ADMIN_PUBKEY "$xkey"
      else echo "# no key of a type the installer takes: SSH with the account's password until a key is added (ssh-copy-id)"; fi
      [ "${xkeys:-0}" -le 1 ] || echo "# $(( xkeys - 1 )) more line(s) in $xhome/.ssh/authorized_keys: add those keys after the installation (ssh-copy-id)"
    fi
    xq CA_YEARS "$xca"; xq CERT_YEARS "$xcy"; xq EDR_RECOMMEND "${EDR_RECOMMEND:-yes}"
    if [ -n "${HA_MODE:-}" ]; then
      xq HA_MODE "$HA_MODE"; xq HA_PEER "${HA_PEER:-}"; xq HA_VIP "${HA_VIP:-}"; xq HA_PORT "${HA_PORT:-6515}"; xq HA_VRID "${HA_VRID:-65}"
      [ -z "${HA_PREFER:-}" ] || xq HA_PREFER "$HA_PREFER"
      echo "# the pairing password (16+ characters): then esetlog ha pair with the same password on the other node"
      xq HA_PAIR_PASSWORD ""
    fi
    echo "# the passwords: the administrator's (14+ characters with a lower-case and an upper-case letter, a digit and"
    echo "# another character), the Wazuh manager's enrollment password, a passphrase for the new root CA (16+)"
    [ "${HA_MODE:-}" != b ] || echo "# (node B takes the last two from node A: they may stay empty)"
    xq ADMIN_PASSWORD ""; xq WAZUH_ENROLL_PASSWORD ""; xq CA_PASSPHRASE ""
    echo "# After the installation, on the new appliance, what the installer does not take:"
    xn=0
    if [ "$(guard_mode)" = off ]; then echo "#   esetlog set-delivery-guard off"; xn=1; fi
    if [ "${STATE_REPORT:-yes}" = no ]; then echo "#   esetlog set-state-report off"; xn=1; fi
    if [ -s $TAUGHT ]; then
      awk -F'"' -v q="'" '{n = $1; gsub("\\\\" q, "\"", n); gsub(/\\\\/, "\\", n); print n "\t" $2}' $TAUGHT | while IFS='	' read -r xt_n xt_t; do
        echo "#   esetlog set-task-type $(xsq "$xt_n") $(xsq "$xt_t")"; done; xn=1
    fi
    if [ -s /var/ossec/etc/manager-ca.pem ]; then
      echo "#   esetlog set-manager-ca   (paste this certificate of the manager's CA)"; sed 's/^/#   /' /var/ossec/etc/manager-ca.pem; xn=1; fi
    if [ "$(edr_agent_state)" != none ] || [ "$(edr_protect_state)" != none ]; then
      echo "#   esetlog edr-install <download link of a Linux installer from ESET PROTECT>   (ESET's products run on this appliance)"; xn=1; fi
    [ "$xn" = 1 ] || echo "#   nothing"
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
