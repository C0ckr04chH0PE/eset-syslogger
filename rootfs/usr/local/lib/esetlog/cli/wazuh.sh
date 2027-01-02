# shellcheck shell=sh
# cli/wazuh.sh - esetlog: the Wazuh side: manager nodes, agent name and enrollment, the delivery guard, the agent's version
# Sourced by esetlog (rootfs/usr/local/sbin/esetlog), which sets CFG, TLS, PKI, LOGD, META, LIB, TASKD, TAUGHT
# and VERSION, reads the configuration and the libraries first and runs as root (POSIX sh).

delivery_guard_apply(){ # delivery_guard_apply auto|off: the guard follows the setting at its next look (no restart)
  if [ "$1" = off ]; then
    logger -t esetlog-watchdog "WARNING: delivery guard OFF: set off by the administrator. The guard only feeds the agent from now on, it neither holds the events back nor feeds again: what the agent holds when a connection breaks, a process ends or a queue overflows is lost"
  else
    logger -t esetlog-watchdog "delivery guard on (set by the administrator): the events are held back while the manager does not answer and fed again from the confirmed positions after a failure"
  fi
}

cmd_wazuh_log(){ # esetlog wazuh-log
    tail -n "${2:-40}" /var/ossec/logs/ossec.log
}

# the agent's stop waits up to 45 s for the manager's confirmation (esetlog-agent-prestop): every restart below is
# queued, not waited for
cmd_wazuh_restart(){ # esetlog wazuh-restart
    systemctl restart --no-block wazuh-agent && c "agent restart queued: its stop waits up to 45 s for the manager's confirmation of what was fed; esetlog status shows it"
}

cmd_set_wazuh(){ # esetlog set-wazuh
    u="usage: esetlog set-wazuh <ip>[,<ip>...] [agent-group]   (one Wazuh manager, or the nodes of one cluster in the order the agent tries them)"
    nodes=$(printf '%s' "${2:-}" | tr ',' ' ' | tr -s ' ' | sed 's/^ //; s/ $//')
    [ -n "$nodes" ] || { echo "$u"; exit 1; }
    for n in $nodes; do valid_ip "$n" || { echo "not an IPv4 address: $n"; echo "$u"; exit 1; }; done
    why=$(nodes_check "$nodes" "$LAN_ADDR" "${WAN_ADDR:-}") || { echo "$why"; exit 1; }   # same rules as the installer
    [ -z "${3:-}" ] || re "$3" '^[A-Za-z0-9._-]{1,64}$' || { echo "invalid group name"; exit 1; }
    off=$(nodes_off_lan "$nodes" "$LAN_ADDR" | sed 's/ $//')
    if [ -n "$off" ] && [ -z "${LAN_GW:-}" ]; then
      echo "outside the LAN subnet $(lan_net): $off"
      echo "such nodes are reached through a router on the LAN subnet: set it first with: esetlog set-lan-gw <address>"; exit 1
    fi
    setcfg WAZUH_MANAGER "$nodes"; [ -z "${3:-}" ] || setcfg WAZUH_AGENT_GROUP "$3"
    reload_fw                                                          # rendered with the new nodes, undone on failure
    agent_set_servers /var/ossec/etc/ossec.conf "$nodes" || undo "/var/ossec/etc/ossec.conf could not be updated"
    # the agent asks the listed nodes for its key: drop a fixed enrollment address of an earlier configuration
    g=""; [ -z "${3:-}" ] || g="; s|<groups>[^<]*</groups>|<groups>$3</groups>|"
    sed -i "/<manager_address>[^<]*<\/manager_address>/d$g" /var/ossec/etc/ossec.conf || undo "/var/ossec/etc/ossec.conf could not be updated"
    rc=0; lan_routes || rc=1; systemctl restart --no-block wazuh-agent
    c "Wazuh server node(s) set to: $nodes (a manager outside the previous cluster needs a new enrollment: remove the old agent there); the agent restarts now, and while no node answers the events wait on disk; esetlog status shows it"
    # the group is what the agent asks for when it enrolls: an agent that holds its key keeps the group it has
    if [ -n "${3:-}" ]; then
      echo "note: the agent asks for the group $3 when it enrolls next (another manager, a new agent name); an agent"
      echo "enrolled already keeps the groups it has: add it on the manager (agent_groups -a -i <agent id> -g $3)"
    fi
    exit $rc
}

cmd_set_agent_name(){ # esetlog set-agent-name
    n="${2:-}"; re "$n" '^[A-Za-z0-9._-]{1,128}$' || { echo "usage: esetlog set-agent-name <name>   (letters, digits, dots, hyphens, underscores; unique on the manager)"; exit 1; }
    setcfg WAZUH_AGENT_NAME "$n"
    sed -i "s|<agent_name>[^<]*</agent_name>|<agent_name>$n</agent_name>|; s|<label key=\"eset_collector\">[^<]*</label>|<label key=\"eset_collector\">$n</label>|" /var/ossec/etc/ossec.conf || undo "/var/ossec/etc/ossec.conf could not be updated"
    : > /var/ossec/etc/client.keys                                   # the agent enrolls again under the new name
    systemctl restart --no-block wazuh-agent && c "agent name set to $n; the agent enrolls under the new name once the manager answers (esetlog status shows it); an entry under the old name stays on the manager until removed there"
}

cmd_set_enroll_password(){ # esetlog set-enroll-password
    read_secret P "enrollment password of the manager (authd.pass)"; [ ${#P} -ge 8 ] || { echo "too short (minimum 8 characters)"; exit 1; }
    printf '%s' "$P" > /var/ossec/etc/authd.pass.new; unset P; chown "root:$(agent_group)" /var/ossec/etc/authd.pass.new; chmod 0640 /var/ossec/etc/authd.pass.new
    mv /var/ossec/etc/authd.pass.new /var/ossec/etc/authd.pass; systemctl restart --no-block wazuh-agent && c "enrollment password set; the agent enrolls with it when it needs a new key (esetlog status shows it)"
}

cmd_set_manager_ca(){ # esetlog set-manager-ca
    c "Paste the manager's CA certificate (PEM), finish with an empty line (or pipe the file in):"
    t=$(mktemp) || exit 1; trap 'rm -f "$t"' EXIT
    while IFS= read -r l; do [ -z "$l" ] && break; printf '%s\n' "$l" >> "$t" || { echo "cannot write $t"; exit 1; }; done
    openssl x509 -in "$t" -noout >/dev/null 2>&1 || { echo "not a valid PEM certificate"; exit 1; }
    install -m 0640 -o root -g "$(agent_group)" "$t" /var/ossec/etc/manager-ca.pem || { echo "cannot install /var/ossec/etc/manager-ca.pem"; exit 1; }
    if grep -q '<server_ca_path>' /var/ossec/etc/ossec.conf; then sed -i 's|<server_ca_path>[^<]*</server_ca_path>|<server_ca_path>/var/ossec/etc/manager-ca.pem</server_ca_path>|' /var/ossec/etc/ossec.conf
    else sed -i 's|</enrollment>|  <server_ca_path>/var/ossec/etc/manager-ca.pem</server_ca_path>\n    </enrollment>|' /var/ossec/etc/ossec.conf; fi || { echo "cannot update /var/ossec/etc/ossec.conf"; exit 1; }
    systemctl restart --no-block wazuh-agent && c "manager CA installed: enrollment now verifies the manager's identity (esetlog status shows it)"
}

cmd_set_delivery_guard(){ # esetlog set-delivery-guard
    v="${2:-}"
    case "$v" in auto|off) ;; *) echo "usage: esetlog set-delivery-guard auto|off   (now: $(guard_setting); docs/OPERATIONS.md, \"Delivery guard\")"; exit 1 ;; esac
    setcfg DELIVERY_GUARD "$v"; delivery_guard_apply "$v"
    if [ "$v" = off ]; then
      c "delivery guard OFF: the guard only feeds the agent from now on (within seconds)"
      echo "events the agent holds when a connection breaks, a process ends or a queue overflows are lost; the banner, esetlog status and doctor and a daily self-check warning say so"
    else
      c "delivery guard on (within seconds): events are held back while the manager does not answer and fed again from the confirmed positions after a failure"
    fi
}

cmd_agent_upgrade(){ # esetlog agent-upgrade
    v="${2:-}"; agent_version_ok "$v" || { echo "usage: esetlog agent-upgrade <version>   (a Wazuh 4 agent from ${ESETLOG_AGENT_TESTED%% *} on, e.g. 4.14.12 or 4.14.12-1; never newer than the manager, an older one for an older manager)"; exit 1; }
    case "$v" in *-*) ;; *) v="$v-1" ;; esac
    # dpkg's journal left by an apt run that a cut ended (files named by a number in /var/lib/dpkg/updates; apt
    # refuses to go on with it, "dpkg was interrupted"): nothing is changed. The update window finishes that run and
    # counts what it finishes (a kernel: the restart, ESET's kernel modules); a dpkg --configure -a by hand would not,
    # nor would the apt runs below (apt-mark's dpkg --set-selections takes the journal into dpkg's status, and apt-get
    # then configures what the cut left). A dpkg that runs now (an update window) keeps its journal there as well
    if [ -n "$(find /var/lib/dpkg/updates -maxdepth 1 -name '[0-9]*' ! -name '*[!0-9]*' 2>/dev/null)" ]; then
      if pgrep -x dpkg >/dev/null 2>&1; then
        echo "dpkg is running (an update window or another apt run): run this command again once it has ended"
      else
        echo "an apt run that a cut ended is not finished: the next update window finishes it" \
          "(sudo esetlog update-now runs one now), then run this command again"
      fi; exit 1
    fi
    export DEBIAN_FRONTEND=noninteractive
    # like the update window: the repositories are opened in the firewall for this run only and closed again on exit;
    # apt verifies packages.wazuh.com with the signing key shipped with the appliance (nothing is downloaded for it).
    # Every exit pins the agent again. dash runs no EXIT trap when a signal ends the shell: Ctrl-C or a TERM ends it
    # with exit 1, which runs it. A dropped SSH session (HUP) does not end it: apt finishes dpkg's run regardless, and
    # the steps after it (WAZUH_VERSION, the agent's configuration for that version) are needed then; their output to
    # the closed terminal is lost without ending them (no set -e). A HUP before dpkg runs ends apt-get: a failed install
    trap '/usr/local/sbin/esetlog-open-mirrors --close; rm -f /etc/apt/sources.list.d/wazuh.list
      apt-mark hold wazuh-agent >/dev/null 2>&1' EXIT
    trap 'exit 1' INT TERM; trap ':' HUP
    install -m 0644 "${WAZUH_GPG_KEY:-$LIB/wazuh.gpg}" /usr/share/keyrings/wazuh.gpg || { echo "the Wazuh repository key shipped with the appliance is missing"; exit 1; }
    # shellcheck disable=SC2086
    /usr/local/sbin/esetlog-open-mirrors 1 packages.wazuh.com ${APT_MIRRORS:-deb.debian.org security.debian.org} || { echo "cannot resolve the repositories (DNS)"; exit 1; }
    echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list
    # every apt warning counts as a failure: an unreachable or unverified repository never passes as up to date
    o=$(apt-get -q -o APT::Update::Error-Mode=any update 2>&1) && ! printf '%s\n' "$o" | grep -qE '^(W|E):' || { printf '%s\n' "$o"; echo "apt update failed or reported warnings"; exit 1; }
    apt-mark unhold wazuh-agent >/dev/null
    # --allow-downgrades: an older version for an older manager (an agent newer than its manager is refused there);
    # --reinstall: the version installed already is unpacked again too (an upgrade that a power cut ended leaves the
    # agent half-installed in the version it had, which apt otherwise keeps as it is: "already the newest version")
    if apt-get -y -q --allow-downgrades -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold \
         install --reinstall "wazuh-agent=$v"; then
      apt-mark hold wazuh-agent >/dev/null; setcfg WAZUH_VERSION "$v"
      # the agent's configuration for this version (an older agent refuses elements it does not know)
      agent_conf_write || echo "WARNING: the agent's configuration could not be written for this version (/var/ossec/etc/ossec.conf)"
      agent_enroll_old || echo "note: the agent $v enrolls with agent-auth, which failed for now: the delivery guard tries again"
      systemctl restart --no-block wazuh-agent
      c "Wazuh agent $v installed (pinned again); the delivery guard feeds it as any other version ($(guard_version_note)); esetlog status shows it"
    else apt-mark hold wazuh-agent >/dev/null; echo "upgrade failed; the installed version stays pinned"; exit 1; fi
}
