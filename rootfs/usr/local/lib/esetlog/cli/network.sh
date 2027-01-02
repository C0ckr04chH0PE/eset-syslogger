# shellcheck shell=sh
# cli/network.sh - esetlog: the network side: firewall, resolvers, time servers, time zone, LAN routes, administrative SSH
# Sourced by esetlog (rootfs/usr/local/sbin/esetlog), which sets CFG, TLS, PKI, LOGD, META, LIB, TASKD, TAUGHT
# and VERSION, reads the configuration and the libraries first and runs as root (POSIX sh).

ssh_setup(){ # esetlog-ssh-setup on the staged copy; the copy replaces the configuration only when the setup succeeded
  ESETLOG_CONFIG="$N" /usr/local/sbin/esetlog-ssh-setup || { echo "ERROR: the SSH setup failed: the configuration is unchanged"; exit 1; }
  keep_old; cat "$N" > "$CFG"; }
# reload_fw: renders the files of the configuration and loads the firewall; on a failure undo
reload_fw(){ /usr/local/sbin/esetlog-render && nft -f /etc/nftables.conf || undo "the firewall could not be rendered or loaded"; }
# adm_haskey: the administrator's account holds a public SSH key (read as that account)
adm_haskey(){ _u="${ADMIN_USER:-admin}"; runuser -u "$_u" -- grep -Eqs '^(ssh-|ecdsa-|sk-)' "/home/$_u/.ssh/authorized_keys" 2>/dev/null; }
lan_net(){ # the LAN subnet in the form network/prefix (default source of the administrative SSH)
  _p=${LAN_ADDR#*/}; _n=$(( $(ip2int "${LAN_ADDR%/*}") & ((0xFFFFFFFF << (32 - _p)) & 0xFFFFFFFF) ))
  echo "$(( _n >> 24 )).$(( (_n >> 16) & 255 )).$(( (_n >> 8) & 255 )).$(( _n & 255 ))/$_p"; }
lan_routes(){ # lan_routes [--no-reload]: rewrite the LAN interface's routes from the configuration (Wazuh nodes and
  # SSH sources outside the LAN prefix go through LAN_GW, when set) and let systemd-networkd apply them
  _f=/etc/systemd/network/10-eth1.network; [ -f "$_f" ] || { echo "ERROR: $_f missing"; return 1; }
  # shellcheck source=/dev/null
  . "$CFG"
  _rt=""
  if [ -n "${LAN_GW:-}" ]; then
    _lp=${LAN_ADDR#*/}; _lm=$(( (0xFFFFFFFF << (32 - _lp)) & 0xFFFFFFFF )); _ln=$(( $(ip2int "${LAN_ADDR%/*}") & _lm ))
    for _s in $(nodes_off_lan "$WAZUH_MANAGER" "$LAN_ADDR"); do _rt="$_rt $_s/32"; done   # LAN nodes: reached directly
    for _s in ${SSH_ALLOWED_FROM:-}; do
      _p=32; case "$_s" in */*) _p=${_s#*/} ;; esac
      _n=$(( $(ip2int "${_s%/*}") & ((0xFFFFFFFF << (32 - _p)) & 0xFFFFFFFF) ))
      [ "$_p" -ge "$_lp" ] && [ $(( _n & _lm )) -eq "$_ln" ] && continue        # in the LAN prefix: reached directly
      _rt="$_rt $(( _n >> 24 )).$(( (_n >> 16) & 255 )).$(( (_n >> 8) & 255 )).$(( _n & 255 ))/$_p"
    done
  fi
  { awk '/^\[Route\]/{exit} /^$/{b=b"\n"; next} {printf "%s%s\n", b, $0; b=""}' "$_f"
    for _d in $_rt; do printf '\n[Route]\nDestination=%s\nGateway=%s\n' "$_d" "$LAN_GW"; done; } > "$_f.new" &&
    chmod 0644 "$_f.new" && mv -f "$_f.new" "$_f" || { rm -f "$_f.new"; echo "ERROR: $_f could not be written"; return 1; }
  [ "${1:-}" = --no-reload ] || networkctl reload || { echo "ERROR: networkctl reload failed: the LAN routes apply at the next boot"; return 1; }
}
apply_dns(){ # the resolvers of eth0 (systemd-networkd), or of the local resolver while ESET's products use it
  if [ "${EDR_EGRESS:-no}" = yes ] && [ -x /usr/local/sbin/esetlog-edr ]; then
    /usr/local/sbin/esetlog-edr egress on >/dev/null 2>&1 || return 1
  else
    # shellcheck disable=SC2086
    ha_eth0_dns $DNS_SERVERS
  fi; }
apply_ntp(){ # chrony from NTP_SERVERS, as the first start writes it (none: the hypervisor's clock)
  if [ -n "${NTP_SERVERS:-}" ]; then
    { for _x in $NTP_SERVERS; do echo "server $_x iburst"; done
      echo "driftfile /var/lib/chrony/chrony.drift"; echo "rtcsync"; echo "makestep 1 3"
      # the leap seconds from tzdata's list (Debian 13 ships no right/ zones without tzdata-legacy)
      echo "leapseclist /usr/share/zoneinfo/leap-seconds.list"
      echo "user _chrony"; } > /etc/chrony/chrony.conf.new &&
      mv -f /etc/chrony/chrony.conf.new /etc/chrony/chrony.conf || return 1
    systemctl enable chrony >/dev/null 2>&1; systemctl restart chrony >/dev/null 2>&1 || return 1
  else systemctl disable --now chrony >/dev/null 2>&1 || true; fi; }
apply_tz(){ # the time zone (local times: the update window, the banner, the consoles' clocks)
  timedatectl set-timezone "$TIMEZONE" >/dev/null 2>&1 || { ln -sf "/usr/share/zoneinfo/$TIMEZONE" /etc/localtime && printf '%s\n' "$TIMEZONE" > /etc/timezone; } || return 1
  systemctl restart esetlog-update.timer >/dev/null 2>&1 || true; }

cmd_fw(){ # esetlog fw
    nft list ruleset
}

cmd_fw_reload(){ # esetlog fw-reload
    reload_fw && c "firewall reloaded"
}

cmd_fw_log(){ # esetlog fw-log
    tail -n "${2:-50}" $META/firewall.log 2>/dev/null
}

cmd_set_dns(){ # esetlog set-dns
    l=$(printf '%s %s' "${2:-}" "${3:-}" | tr -s ' ' | sed 's/^ //; s/ $//')
    valid_ip_list "$l" 1 2 || { echo "usage: esetlog set-dns <address> [address]   (one or two DNS resolvers, reached through the WAN side)"; exit 1; }
    setcfg DNS_SERVERS "$l"; DNS_SERVERS=$l; reload_fw; apply_dns || undo "the DNS resolvers could not be applied"
    c "DNS resolvers: $l"
}

cmd_set_ntp(){ # esetlog set-ntp
    l=$(printf '%s %s' "${2:-}" "${3:-}" | tr -s ' ' | sed 's/^ //; s/ $//'); [ "$l" = none ] && l=""
    # no argument is no none: the usage, nothing changed
    if [ $# -lt 2 ] || { [ -n "$l" ] && ! valid_ip_list "$l" 1 2; }; then echo "usage: esetlog set-ntp <address> [address] | none   (one or two time servers through the WAN side; none: the hypervisor's clock)"; exit 1; fi
    setcfg NTP_SERVERS "$l"; NTP_SERVERS=$l; reload_fw; apply_ntp || undo "the time servers could not be applied"
    if [ -n "$l" ]; then c "time servers: $l"; else c "no time server: the clock of the hypervisor"; fi
}

cmd_set_timezone(){ # esetlog set-timezone
    valid_tz "${2:-}" || { echo "usage: esetlog set-timezone <tz database name, e.g. UTC or Europe/Warsaw>"; exit 1; }
    setcfg TIMEZONE "$2"; TIMEZONE=$2; apply_tz || undo "the time zone could not be applied"
    c "time zone: $2 (the daily update window follows the local hour)"
}

cmd_set_lan_gw(){ # esetlog set-lan-gw
    g="${2:-}"
    if [ -n "$g" ] || [ $# -lt 2 ]; then                    # no argument is no "" (none): the usage, nothing changed
      valid_ip "$g" || { echo "usage: esetlog set-lan-gw <address>   (router on the LAN subnet towards Wazuh nodes or SSH sources outside it; \"\" = none)"; exit 1; }
      if ! node_on_lan "$g" "$LAN_ADDR" || [ "$g" = "${LAN_ADDR%/*}" ]; then echo "the gateway must be another address inside the LAN subnet $(lan_net)"; exit 1; fi
      # nor the network or broadcast address of the subnet, which the installer refuses too
      why=$(nodes_check "$g" "$LAN_ADDR") || { echo "$why"; exit 1; }
    else
      off=$(nodes_off_lan "${WAZUH_MANAGER:-}" "$LAN_ADDR" | sed 's/ $//')
      [ -z "$off" ] || { echo "the Wazuh node(s) $off lie outside the LAN subnet $(lan_net) and need the gateway: change the nodes first (esetlog set-wazuh)"; exit 1; }
    fi
    setcfg LAN_GW "$g"; lan_routes && c "LAN-side gateway: ${g:-none}"
}

cmd_ssh_enable(){ # esetlog ssh-enable
    key=""; from="${SSH_ALLOWED_FROM:-$(lan_net)}"
    for a in "${2:-}" "${3:-}"; do
      [ -n "$a" ] || continue
      if re "$a" '^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256|sk-ssh-ed25519@openssh.com) [A-Za-z0-9+/=]+( [^ ]*)?$'; then key="$a"
      elif valid_list "$a"; then from="$a"
      else echo "usage: esetlog ssh-enable [\"<public key line>\"] [allowed-from]   (without a key the administrator logs in with the account password until a key is added with ssh-copy-id; then: esetlog ssh-keys-only)"; exit 1; fi
    done
    no_conflict "$from" "the SSH sources are one list in the firewall" || exit 1
    # saved only after the SSH setup worked: a failed or interrupted setup leaves the configuration as it was
    stage; setcfg SSH_ALLOWED_FROM "$from" "$N"; setcfg SSH_ADMIN_USER "${ADMIN_USER:-admin}" "$N"
    if [ -n "$key" ]; then setcfg SSH_ADMIN_PUBKEY "$key" "$N"; setcfg SSH_PASSWORD_LOGIN no "$N"; else setcfg SSH_PASSWORD_LOGIN yes "$N"; fi
    ssh_setup; reload_fw && lan_routes && c "SSH enabled for ${ADMIN_USER:-admin} from $from"; rc=$?
    if [ -z "${LAN_GW:-}" ]; then
      for a in $from; do node_on_lan "${a%/*}" "$LAN_ADDR" || echo "note: $a is outside the LAN subnet $(lan_net): it is reached only through a router on the LAN side (esetlog set-lan-gw <address>)"; done
    fi
    exit $rc
}

cmd_ssh_keys_only(){ # esetlog ssh-keys-only
    adm_haskey || { echo "no public key installed for ${ADMIN_USER:-admin}: add one with ssh-copy-id first (the password login stays on)"; exit 1; }
    stage; setcfg SSH_PASSWORD_LOGIN no "$N"; ssh_setup; c "SSH accepts keys only from now on"
}

cmd_ssh_disable(){ # esetlog ssh-disable
    setcfg SSH_ALLOWED_FROM ""; setcfg SSH_ADMIN_PUBKEY ""; setcfg SSH_PASSWORD_LOGIN no
    # the server package stays installed (esetlog ssh-enable needs no download), disabled and masked
    systemctl disable ssh.service ssh.socket >/dev/null 2>&1; systemctl mask --now ssh.service ssh.socket >/dev/null 2>&1
    u="${ADMIN_USER:-admin}"; runuser -u "$u" -- rm -f "/home/$u/.ssh/authorized_keys" 2>/dev/null   # as the account
    reload_fw && lan_routes && c "SSH disabled (server stopped and masked; esetlog ssh-enable turns it on again) and the administrator's key removed"
}

cmd_lan_routes(){ # esetlog lan-routes
    lan_routes "${2:-}"  # internal: used by esetlog-firstboot
}
