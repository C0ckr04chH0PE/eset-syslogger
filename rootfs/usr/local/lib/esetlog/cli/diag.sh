# shellcheck shell=sh
# cli/diag.sh - esetlog: finding out what happens: where an event is on its way, a bundle for whoever helps with the
# appliance, the state report for the manager
# Sourced by esetlog (rootfs/usr/local/sbin/esetlog), which sets CFG, TLS, PKI, LOGD, META, LIB, TASKD, TAUGHT
# and VERSION, reads the configuration and the libraries first and runs as root (POSIX sh).

cmd_verify_store(){ # esetlog verify-store: every event file against its seal and the chain of the seals (seal.sh)
    [ $# -le 1 ] || { echo "usage: esetlog verify-store"; exit 1; }
    seal_verify || exit 1
}

cmd_trace_event(){ # esetlog trace-event
    # where an event is on its way to the manager: the hourly file the receiver wrote it to, and whether it was fed
    # to the agent and confirmed by the manager (the positions of delivery/store.sh). The event files are read with
    # the receiver's rights; a packed file holds only what the manager has confirmed, or with the delivery guard off
    # what was fed (esetlog-cleanup notes such a file in ESETLOG_PACKED_FED). Confirmed means received by the
    # manager: whether its rules made an alert of it shows the indexer (data.collector_id)
    t="${2:-}"
    name_ok "$t" 200 || { echo "usage: esetlog trace-event \"<text>\"   (text the event holds, on one line: a file name, a hash, a user, the uuid of a detection)"; exit 1; }
    max=20; n=0; dt=$(delivered_time); ids=""
    hits=$(mktemp) || exit 1; trap 'rm -f "$hits"' EXIT
    for f in $(find "$LOGD" -maxdepth 1 -type f -regextype posix-extended -regex '.*/eset-[0-9]{8}-[0-9]{2}\.json(\.gz)?' 2>/dev/null | sort); do
      [ "$n" -le "$max" ] || break
      # no more hits of a file than are still shown, and one to tell that there are more (/tmp is small)
      m=$(( max + 1 - n ))
      case "$f" in
        *.gz) as_receiver zcat -- "$f" 2>/dev/null | grep -F -m "$m" -- "$t" | sed 's/^/-:/' > "$hits" ;;
        *) as_receiver grep -F -b -m "$m" -- "$t" "$f" > "$hits" 2>/dev/null ;;
      esac
      [ -s "$hits" ] || continue
      co=$(delivered_offset "$f"); fo=$(fed_offset "$f")
      while IFS= read -r l; do
        n=$((n + 1)); [ "$n" -le "$max" ] || break
        o=${l%%:*}; ev=${l#*:}
        if [ "$o" = - ]; then
          if grep -qxF -- "${f##*/}" "$ESETLOG_PACKED_FED" 2>/dev/null; then
            st="fed to the agent, not confirmed (a file packed with the delivery guard off)"
          else st="confirmed by the manager (a packed file)"; fi
          o="(packed)"
        elif [ -n "$co" ] && [ "$o" -lt "$co" ]; then st="confirmed by the manager"; o="byte $o"
        elif [ -n "$fo" ] && [ "$o" -lt "$fo" ]; then st="fed to the agent, not confirmed yet"; o="byte $o"
        else st="written by the receiver, not fed to the agent yet"; o="byte $o"; fi
        id=$(printf '%s' "$ev" | sed -n 's/.*"collector_id":"\([^"]*\)".*/\1/p')
        c "${f##*/}  $o  collector_id ${id:-none}: $st"
        printf '    %s\n' "$(printf '%s' "$ev" | cut -c1-200)"
        [ -z "$id" ] || ids="$id"
      done < "$hits"
    done
    if [ "$n" = 0 ]; then echo "no event in $LOGD holds this text (the receiver keeps ${RETENTION_DAYS:-7} days)"; exit 1; fi
    [ "$n" -le "$max" ] || echo "more than $max events hold this text: the first $max are shown"
    if [ "$(guard_mode)" = off ]; then echo "delivery guard off: nothing is confirmed, what was fed counts as sent"
    else echo "confirmed positions as of ${dt:-(nothing confirmed yet)}; a confirmation follows about ten seconds after the agent has read an event"; fi
    # confirmed is received by the manager; the alert its rules made of it is found in the indexer by this field
    [ -z "${ids:-}" ] || echo "the alert of an event that reached the manager is found in the Wazuh dashboard by data.collector_id:<its collector_id>, for example data.collector_id:$ids"
}

cmd_replay(){ # esetlog replay
    # the events of a span of hours sent into the receiver once more (esetlog-replay, in the transient unit
    # esetlog-replay), at a rate that leaves room for the events that come in meanwhile: the delivery guard feeds them
    # like new ones, and the manager's rules alert on them without mail (the mark collector_replay, 100850-100889).
    # docs/OPERATIONS.md, "Replaying events"
    u="usage: esetlog replay --from <time> --to <time> [--type <event_type>] [--tenant <tenant uuid>] [--id <collector_id>] [--rate <1-200 a second>] [--dry-run] | status | stop   (times in UTC, as date takes them, e.g. \"2026-12-16 08:00\": the hours of the event files from the one of --from to the one of --to)"
    case "${2:-}" in
      status)
        if [ -s /run/esetlog/replay ]; then
          read -r r s n st rt < /run/esetlog/replay
          case "$(systemctl is-active esetlog-replay 2>/dev/null)" in active|activating) w=running ;; *) w=ended ;; esac
          echo "replay $r: $s of $n events sent, at most $rt a second, started $(date -u -d "@$st" '+%F %T UTC' 2>/dev/null); $w"
        else echo "no replay since the appliance started"; fi
        return 0 ;;
      stop)
        if [ "$(systemctl is-active esetlog-replay 2>/dev/null)" = active ]; then
          systemctl stop esetlog-replay
          r=""; s=""; n=""; [ ! -s /run/esetlog/replay ] || read -r r s n _ < /run/esetlog/replay
          logger -t esetlog "replay ${r:-?}: stopped by ${SUDO_USER:-root} after ${s:-?} of ${n:-?} events"
          echo "replay ${r:-?} stopped after ${s:-?} of ${n:-?} events"
        else echo "no replay runs"; fi
        return 0 ;;
    esac
    shift
    from=""; to=""; typ=-; ten=-; id=-; rate=100; dry=no
    while [ $# -gt 0 ]; do
      case "$1" in
        --dry-run) dry=yes; shift; continue ;;
        --from|--to|--type|--tenant|--id|--rate) [ $# -ge 2 ] || { echo "$u"; exit 1; } ;;
        *) echo "$u"; exit 1 ;;
      esac
      case "$1" in
        --from) from=$2 ;; --to) to=$2 ;; --type) typ=$2 ;; --tenant) ten=$2 ;; --id) id=$2 ;; --rate) rate=$2 ;;
      esac
      shift 2
    done
    { name_ok "$from" 40 && name_ok "$to" 40; } || { echo "$u"; exit 1; }
    fh=$(date -u -d "$from" +%Y%m%d%H 2>/dev/null) && th=$(date -u -d "$to" +%Y%m%d%H 2>/dev/null) ||
      { echo "the time \"$from\" or \"$to\" is not one date understands"; exit 1; }
    [ "$fh" -le "$th" ] || { echo "--from lies after --to"; exit 1; }
    re "$typ" '^(-|[A-Za-z_]{1,64})$' || { echo "--type: an event_type such as Threat_Event, or task_run"; exit 1; }
    re "$ten" '^(-|[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})$' || { echo "--tenant: a tenant uuid"; exit 1; }
    re "$id" '^(-|-?[0-9]{1,20})$' || { echo "--id: a collector_id (a number)"; exit 1; }
    { re "$rate" '^[0-9]{1,3}$' && [ "$rate" -ge 1 ] && [ "$rate" -le 200 ]; } || { echo "--rate: 1 to 200 events a second"; exit 1; }
    span="the hours $(date -u -d "$from" '+%F %H:00') to $(date -u -d "$to" '+%F %H:00') UTC"
    what="type $typ, tenant $ten, id $id"
    counts=$(/usr/local/sbin/esetlog-replay count "$fh" "$th" "$typ" "$ten" "$id")
    n=$(printf '%s\n' "$counts" | awk '{ s += $1 } END { print s + 0 }')
    if [ "$dry" = yes ]; then
      echo "replay of $span ($what), nothing sent: the events it would send, by type"
      if [ "$n" = 0 ]; then echo "in all: none"
      else printf '%s\n' "$counts" | sed 's/^ */  /'; echo "in all: $n, about $(( n / rate + 1 )) s at $rate a second"; fi
      return 0
    fi
    [ "$n" -gt 0 ] || { echo "no event to replay in $span ($what)"; exit 1; }
    if [ "$(systemctl is-active esetlog-replay 2>/dev/null)" = active ]; then echo "a replay runs already (esetlog replay status, esetlog replay stop)"; exit 1; fi
    run=$(date +%s)
    systemctl reset-failed esetlog-replay >/dev/null 2>&1
    systemd-run --quiet --unit=esetlog-replay --description="esetlog replay $run" --collect \
      -p ProtectSystem=strict -p "ReadWritePaths=/run/esetlog /run/esetlog-inject" -p PrivateTmp=yes -p NoNewPrivileges=yes \
      -p ProtectHome=yes /usr/local/sbin/esetlog-replay send "$run" "$rate" "$fh" "$th" "$typ" "$ten" "$id" ||
      { echo "ERROR: the replay could not be started (systemd-run)"; exit 1; }
    logger -t esetlog "replay $run: started by ${SUDO_USER:-root}: $n events of $span ($what), at most $rate a second"
    echo "replay $run started: $n to send, of $span, at most $rate a second (about $(( n / rate + 1 )) s). The delivery guard feeds them like new events; the manager's rules alert on them without mail. esetlog replay status, esetlog replay stop"
}

cmd_support_bundle(){ # esetlog support-bundle
    # an archive for whoever helps with this appliance (docs/OPERATIONS.md, "Support bundle"): what the tools show,
    # the end of the logs of the appliance's own tools, the positions and flags of the delivery, the firewall, the
    # versions. Left out on purpose: the events and what tells of single events, keys and passwords, and every
    # directory that may hold them (/etc/esetlog/tls, pki and ha, the requests of the other node, the agent's keys)
    D=/var/lib/esetlog/support; u="${ADMIN_USER:-admin}"; esc=$(printf '\033')
    W=$(mktemp -d) || exit 1; trap 'rm -rf "$W"' EXIT
    B="eset-syslogger-support-$(hostname -s)-$(date -u +%Y%m%dT%H%M%SZ)"; O="$W/$B"; mkdir -p "$O/logs" "$O/state"
    plain(){ sed "s/$esc\[[0-9;]*m//g"; }                    # the tools' output without its bold marks
    # shellcheck disable=SC2034  # read by cmd_status (cli/status.sh): it leaves out the lines that name single events
    ( ESETLOG_BUNDLE=1; cmd_status status ) 2>&1 | plain > "$O/status.txt"
    /usr/local/sbin/esetlog-state > "$O/state.json" 2>&1
    /usr/local/sbin/esetlog-smoke > "$O/doctor.txt" 2>&1
    /usr/local/sbin/esetlog-upgrade status > "$O/upgrade.txt" 2>&1
    ( cmd_show_config show-config ) 2>&1 | plain > "$O/config.txt"
    ( cmd_edr_status edr-status ) > "$O/edr.txt" 2>&1
    [ -z "${HA_MODE:-}" ] || /usr/local/sbin/esetlog-ha status > "$O/ha.txt" 2>&1
    # the logs of the appliance's own tools, the receiver's counters and the agent's log: their end. Not the
    # receiver's records of single messages (eset-audit.log names the computer of each event, eset-nonjson.log holds
    # messages as received)
    for l in selfcheck update upgrade firstboot ha harden trim edr rsyslogd rsyslog-stats eset-rejected firewall kernel; do
      [ -f "$META/$l.log" ] && [ ! -L "$META/$l.log" ] && tail -n 300 "$META/$l.log" > "$O/logs/$l.log" 2>/dev/null; done
    [ -L "$META/heartbeat.log" ] || tail -n 5 "$META/heartbeat.log" > "$O/logs/heartbeat.log" 2>/dev/null
    tail -n 500 /var/ossec/logs/ossec.log > "$O/logs/agent.log" 2>/dev/null
    journalctl --no-pager -o short-iso --since "-48h" -t esetlog-watchdog -t esetlog-agent -t esetlog-ha \
      -t esetlog-selfcheck -t esetlog-update -t esetlog-upgrade -t esetlog-cleanup -t esetlog-precreate -t esetlog-edr \
      -t esetlog-harden -t esetlog-trim 2>/dev/null | tail -n 4000 > "$O/logs/journal-tools.log"
    for a in ossec.conf local_internal_options.conf; do cat "/var/ossec/etc/$a" > "$O/agent-$a" 2>/dev/null; done
    nft list ruleset > "$O/firewall.txt" 2>&1
    { ip -br link; echo; ip -br addr; echo; ip route; echo; resolvectl dns; echo; ss -Htlnp; echo; chronyc -n tracking; } > "$O/network.txt" 2>&1
    { systemctl --no-pager --plain --all list-units 'esetlog-*' rsyslog.service wazuh-agent.service nftables.service keepalived.service chrony.service ssh.service
      echo; systemctl --no-pager --all list-timers 'esetlog-*'; echo; systemctl --no-pager --failed; } > "$O/units.txt" 2>&1
    { df -h; echo; ls -l --time-style=long-iso "$LOGD" "$LOGD/feed"; echo; du -sh "$LOGD" "$META"; } > "$O/storage.txt" 2>&1
    # positions and flags: the files right in these directories, never what lies below them (requests of the other
    # node, an upgrade's copy of the configuration, ESET's installer data) and never a request being worked on
    for d in /run/esetlog /run/esetlog/ha /var/lib/esetlog /var/lib/esetlog/ha /etc/esetlog/state; do
      [ -d "$d" ] || continue
      s="$O/state/$(printf '%s' "${d#/}" | tr '/' '_')"; mkdir -p "$s"
      find "$d" -maxdepth 1 -type f ! -name 'work.*' ! -name '.*' -size -256k -exec cp -p -- {} "$s/" \; 2>/dev/null
    done
    # the installed packages only: dpkg also lists the removed ones whose configuration files are left
    # shellcheck disable=SC2016  # dpkg-query's own format
    { echo "eset-syslogger $VERSION"; uname -a; cat /etc/os-release; echo
      dpkg-query -W -f '${db:Status-Status}\t${Package}\t${Version}\n' | sed -n 's/^installed\t//p'
    } > "$O/packages.txt" 2>&1
    find /usr/local/sbin /usr/local/lib/esetlog -type f 2>/dev/null | sort | xargs sha256sum > "$O/files.sha256" 2>/dev/null
    # a second line of defence: whatever a tool printed (the status shows the one-time password of ESET's signing key
    # while it waits), no secret's value stays in what was collected
    redact(){ # redact <value>: wherever the value stands in the collected files, (removed) takes its place
      [ "${#1}" -ge 4 ] || return 0
      grep -rlF -- "$1" "$O" 2>/dev/null | while IFS= read -r rf; do
        SECRET="$1" awk 'BEGIN { s = ENVIRON["SECRET"]; n = length(s) }
          { o = ""; while ((i = index($0, s)) > 0) { o = o substr($0, 1, i - 1) "(removed)"; $0 = substr($0, i + n) } print o $0 }' "$rf" > "$rf.red" &&
          mv -f "$rf.red" "$rf"
      done; }
    cfg_last(){ # cfg_last <key>: the value of the key's last line in the configuration file, read as the shell reads
      # it: in single quotes ('\'' for a quote, as setcfg writes it), in double quotes (config.env, a sed of the first
      # boot), or bare up to a blank; blanks before the key too; a quote left open takes the rest of the line
      sed -n "s/^[[:blank:]]*$1=//p" "$CFG" 2>/dev/null | tail -n 1 | awk '{
        v = ""; q = ""; n = length($0)
        for (i = 1; i <= n; i++) {
          ch = substr($0, i, 1)
          if (q == "\047") { if (ch == "\047") q = ""; else v = v ch; continue }
          if (q == "\"") {
            if (ch == "\"") q = ""
            else if (ch == "\\" && i < n && index("$`\"\\", substr($0, i + 1, 1))) { i++; v = v substr($0, i, 1) }
            else v = v ch
            continue
          }
          if (ch == "\047" || ch == "\"") { q = ch; continue }
          if (ch == "\\" && i < n) { i++; v = v substr($0, i, 1); continue }
          if (ch == " " || ch == "\t" || ch == ";") break
          v = v ch
        }
        print v }'
    }
    # the secrets of the configuration as the shell read it, and from the file itself: esetlog does not read a
    # configuration that does not parse, and a support bundle is made all the same
    for k in WAZUH_ENROLL_PASSWORD HA_PAIR_PASSWORD EDR_MOK_PASSWORD EDR_INSTALL_LINK; do
      eval "redact \"\${$k:-}\""; redact "$(cfg_last "$k")"; done
    redact "$(head -n 1 /var/ossec/etc/authd.pass 2>/dev/null)"
    redact "$(awk 'NR == 1 { print $4 }' /var/ossec/etc/client.keys 2>/dev/null)"
    redact "$(sed -n 's/^MOK password //p' /var/lib/esetlog/edr/mok-pending 2>/dev/null)"
    # the administrator's account (the bundle's group) and the LAN address of the hint: from the file itself too,
    # while the configuration does not parse
    [ -n "${ADMIN_USER:-}" ] || u=$(cfg_last ADMIN_USER); u=${u:-admin}
    la=${LAN_ADDR:-$(cfg_last LAN_ADDR)}; la=${la%/*}
    cat > "$O/README.txt" <<R
eset-syslogger $VERSION: support bundle of $(hostname -f), made $(date -u +%FT%TZ) with "esetlog support-bundle".

In it: the output of esetlog status, doctor, upgrade status, show-config (without its secrets), the state as JSON,
the end of the logs of the appliance's tools and of the Wazuh agent, the agent's configuration, the firewall ruleset
with its counters, interfaces and routes, units and timers, the list of the event files (names and sizes), the
positions and flags of the delivery, package versions and the checksums of the appliance's own files.

Not in it: the events and the records of single messages, certificates' keys, the CA key, the keys of an HA pair,
the enrollment password and the agent's key, SSH keys.

It names addresses, host names, the agent's name and ESET tenants: read it before you pass it on.
R
    mkdir -p "$D" && chown root:root "$D" && chmod 0711 "$D" || { echo "ERROR: $D could not be made"; exit 1; }
    find "$D" -maxdepth 1 -type f -name 'eset-syslogger-support-*.tar.gz' -delete 2>/dev/null     # one bundle at a time
    tar -C "$W" -czf "$D/$B.tar.gz" "$B" || { echo "ERROR: the bundle could not be written to $D"; exit 1; }
    chgrp "$(id -gn "$u" 2>/dev/null || echo root)" "$D/$B.tar.gz"; chmod 0640 "$D/$B.tar.gz"
    c "support bundle: $D/$B.tar.gz ($(du -h "$D/$B.tar.gz" | cut -f1), $(find "$O" -type f | wc -l) files)"
    echo "  not in it: events, keys, passwords. It names addresses, host names and ESET tenants: read it before you pass it on"
    echo "  fetch it over the administrative SSH: scp $u@${la:-<its LAN address>}:$D/$B.tar.gz ."
    echo "  the next bundle replaces it; to remove it now: sudo rm $D/$B.tar.gz"
}

cmd_set_state_report(){ # esetlog set-state-report
    case "${2:-}" in on) v=yes ;; off) v=no ;;
      *) echo "usage: esetlog set-state-report on|off   (now: $([ "${STATE_REPORT:-yes}" = no ] && echo off || echo on); every 15 minutes the state of the appliance for the Wazuh manager, rules 100627, 100688 and 100689)"; exit 1 ;; esac
    setcfg STATE_REPORT "$v"
    if [ "$v" = yes ]; then c "state report on: every 15 minutes the appliance writes its state for the Wazuh manager (esetlog status --json shows it)"
    else c "state report off: nothing is written for the Wazuh manager (esetlog status --json still shows the state)"; fi
}
