# shellcheck shell=sh
# shellcheck disable=SC2034
# ha.sh - HA pair helpers: two appliances, one shared address on the WAN side held by the active node, so that ESET
# keeps one destination. Used by esetlog-ha, esetlog, the update window, the self-check and the banner; source it
# after the configuration: . /usr/local/lib/esetlog/ha.sh
# SC2034: some names here are used only by the scripts that source this file. POSIX sh has no local variables:
# every variable a function here sets starts with _ha_, so it cannot overwrite one of the caller's (a caller's
# payload file name once became the version file this way).
# Roles come from keepalived (unicast VRRP between the LAN addresses, shared address on eth0): MASTER active, BACKUP
# standby, FAULT not eligible (health check fails, or held); nopreempt: a node that comes back stays standby.
# The nodes talk over a dedicated sshd on HA_PORT of the LAN address (user and forced command esetlog-peer): each
# publishes its state every 2 s; changes go as requests into the other node's inbox, where its daemon (root) checks
# and applies them (docs/HA.md, "The channel and what the nodes keep in step").
ESETLOG_HA_ETC=/etc/esetlog/ha
ESETLOG_HA_VAR=/var/lib/esetlog/ha
ESETLOG_HA_RUN=/run/esetlog/ha
ESETLOG_HA_LOG=/var/log/esetlog/ha.log
# update.state: <state> <date> <epoch> [note]; state: running, rebooting, done-ok, failed or skipped
ESETLOG_HA_UPD="$ESETLOG_HA_VAR/update.state"
# settings that are the same on both nodes: sent to the other node after every change (esetlog set-..., ssh-...)
# and kept in step by version (the node that changed last wins); the administrator's SSH keys go along (__SSHKEYS).
# Per node: addresses, host name, administrator account, LAN gateway, Wazuh agent name.
ESETLOG_HA_SHARED="FQDN CERT_IP_SAN CERT_DAYS ESET_REGION ESET_SYSLOG_SOURCES ECOS_REGION ECOS_SOURCES TEST_SOURCES ESET_TENANT_ID WAZUH_MANAGER WAZUH_AGENT_GROUP RETENTION_DAYS EVENTS_MAX_MB DISK_HIGHWATER APT_MIRRORS UPDATE_HOUR AUTO_REBOOT HA_VIP HA_PREFER EDR_RECOMMEND TIMEZONE DNS_SERVERS NTP_SERVERS SSH_ALLOWED_FROM SSH_PASSWORD_LOGIN DELIVERY_GUARD STATE_REPORT"
# shared settings added in a later version: sent and compared only once set, so a node of an earlier version, which
# knows nothing of them, does not count as having other settings
ESETLOG_HA_SHARED_LATER="DELIVERY_GUARD STATE_REPORT"
# packages whose update restarts the receiver or needs a restart of the machine: the active node hands over first
ESETLOG_HA_CRITICAL="${ESETLOG_HA_CRITICAL:-^(linux-image-|libc6|libssl|openssl|rsyslog|nftables|systemd|udev|wazuh-agent|keepalived|openssh-server)}"

# ha_enabled: this appliance is a node of an HA pair (HA_MODE a or b)
ha_enabled(){ [ -n "${HA_MODE:-}" ]; }
# ha_other: the other node's letter (a or b)
ha_other(){ if [ "${HA_MODE:-}" = a ]; then echo b; else echo a; fi; }
# ha_paired: the pairing is done (the nodes trust each other's channel keys)
ha_paired(){ [ -f "$ESETLOG_HA_VAR/paired" ]; }
# ha_port: the TCP port of the channel between the nodes (HA_PORT, default 6515)
ha_port(){ echo "${HA_PORT:-6515}"; }
# ha_pair_port: the TCP port of the pairing (the channel's port plus one)
ha_pair_port(){ echo $(( ${HA_PORT:-6515} + 1 )); }
# ha_vip_ip: the shared address without its prefix
ha_vip_ip(){ printf '%s' "${HA_VIP%/*}"; }
ha_role(){ # MASTER, BACKUP, FAULT, STOP or UNKNOWN (keepalived not reporting)
  _ha_r=""; [ ! -r "$ESETLOG_HA_RUN/role" ] || read -r _ha_r < "$ESETLOG_HA_RUN/role"; printf '%s' "${_ha_r:-UNKNOWN}"; }
# ha_role_since: when keepalived last reported a role (epoch seconds; empty: never)
ha_role_since(){ cat "$ESETLOG_HA_RUN/role-since" 2>/dev/null; }
ha_role_word(){ # the role as the pair's log messages name it (the manager's rules match these messages)
  case "$1" in MASTER) echo ACTIVE ;; BACKUP) echo standby ;; FAULT) echo "not eligible" ;; STOP) echo stopped ;; *) echo unknown ;; esac; }
ha_role_show(){ # the role as the banner, the login message and "esetlog ha role" show it: keepalived's name first
  case "$1" in MASTER) echo "MASTER (active)" ;; BACKUP) echo "BACKUP (standby)" ;; FAULT) echo "FAULT (not eligible)" ;; STOP) echo STOPPED ;; *) echo UNKNOWN ;; esac; }
# ha_has_vip: this node holds the shared address on eth0 now
ha_has_vip(){ ip -4 -o addr show dev eth0 2>/dev/null | grep -q " $(ha_vip_ip)/"; }
# systemd-networkd drops every address it did not set when it reconfigures a link (also after a file was only
# rewritten): on the active node, the shared address. So the WAN resolvers apply at once through systemd-resolved;
# the .network file and networkd follow only where no shared address is held (single appliance, standby node), on
# the active node later through the pair daemon (eth0-dns, kept across a restart)
ha_eth0_dns(){ # ha_eth0_dns <server...>: the resolvers of the WAN interface
  resolvectl dns eth0 "$@" >/dev/null 2>&1 || true
  if ha_enabled && ha_has_vip; then
    { mkdir -p "$ESETLOG_HA_VAR" && printf '%s\n' "$*" > "$ESETLOG_HA_VAR/eth0-dns"; } 2>/dev/null; return 0; fi
  ha_eth0_dns_file "$@" && rm -f "$ESETLOG_HA_VAR/eth0-dns"; }
ha_eth0_dns_file(){ # ha_eth0_dns_file <server...>: DNS= lines of 10-eth0.network; networkd reloads only on a change
  _ha_n=/etc/systemd/network/10-eth0.network; [ -f "$_ha_n" ] && [ $# -gt 0 ] || return 1
  _ha_w=$(for _ha_d in "$@"; do printf 'DNS=%s\n' "$_ha_d"; done)
  [ "$(grep '^DNS=' "$_ha_n")" != "$_ha_w" ] || return 0
  { grep -v '^DNS=' "$_ha_n"; printf '%s\n' "$_ha_w"; } > "$_ha_n.new" && chmod 0644 "$_ha_n.new" && mv -f "$_ha_n.new" "$_ha_n" || return 1
  networkctl reload >/dev/null 2>&1 || true; }
ha_log(){ # ha_log <message>: the system log (Wazuh rules on esetlog-ha) and the local file (esetlog ha log)
  logger -t esetlog-ha -- "$*" 2>/dev/null
  { printf '%s %s\n' "$(date -Iseconds)" "$*" >> "$ESETLOG_HA_LOG"; } 2>/dev/null || true; }

# --- the channel ------------------------------------------------------------------------------------------
# one connection is kept open and reused (ControlMaster), so the state every 2 s costs no new handshake
ha_ssh(){ # ha_ssh <remote command>: as the channel user of the other node; stdin goes along
  ssh -F /dev/null -i "$ESETLOG_HA_ETC/peer_ed25519" -p "$(ha_port)" -l esetlog-peer \
    -o BatchMode=yes -o ConnectTimeout=4 -o ServerAliveInterval=5 -o ServerAliveCountMax=2 \
    -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$ESETLOG_HA_ETC/known_hosts" -o GlobalKnownHostsFile=/dev/null \
    -o ControlMaster=auto -o ControlPath="$ESETLOG_HA_RUN/cm-%C" -o ControlPersist=120 \
    -o IdentitiesOnly=yes -o LogLevel=ERROR -o ClearAllForwardings=yes \
    "${HA_PEER:?}" "$@"
}
# ha_peer_state [seconds]: the state the other node publishes (JSON), fetched over the channel
# now (default 8 s); nothing when it does not answer
ha_peer_state(){ timeout "${1:-8}" sh -c '. /usr/local/lib/esetlog/ha.sh; HA_PEER="$1" HA_PORT="$2" ha_ssh state' sh "${HA_PEER:?}" "$(ha_port)" < /dev/null 2>/dev/null; }
ha_request(){ # ha_request <verb> [payload file]: the other node's daemon's answer (its last line: OK ... or ERROR ...)
  _ha_in="${2:-/dev/null}"
  timeout 75 sh -c '. /usr/local/lib/esetlog/ha.sh; HA_PEER="$1" HA_PORT="$2" ha_ssh "request $3"' sh "${HA_PEER:?}" "$(ha_port)" "$1" < "$_ha_in" 2>&1; }
# the last state the other node published (written by the daemon after every successful poll)
ha_peer_age(){ _ha_t=$(stat -c %Y "$ESETLOG_HA_RUN/peer.json" 2>/dev/null) || { echo 999999; return; }; echo $(( $(date +%s) - _ha_t )); }
# ha_peer_fresh [seconds]: the other node's state was fetched within that time (default 10 s)
ha_peer_fresh(){ [ "$(ha_peer_age)" -le "${1:-10}" ]; }
# ha_peer <field>: a field of the other node's last state (peer.json); empty when it has none
ha_peer(){ jq -r --arg k "$1" '.[$k] // empty' "$ESETLOG_HA_RUN/peer.json" 2>/dev/null; }

# --- what the nodes compare --------------------------------------------------------------------------------
ha_ssh_keys(){ # the administrator's authorized SSH keys, read as that account (root follows no path in a home
  # directory the account controls)
  _ha_u="${ADMIN_USER:-admin}"; id "$_ha_u" >/dev/null 2>&1 || return 0
  runuser -u "$_ha_u" -- cat "/home/$_ha_u/.ssh/authorized_keys" 2>/dev/null | grep -E '^(ssh-|ecdsa-|sk-)' || true; }
ha_settings_dump(){ # the shared settings, one per line: <key><TAB><base64 of the value>; the enrollment password,
  # the task types set by hand and the administrator's SSH keys go along (they are not in the configuration file)
  for _ha_k in $ESETLOG_HA_SHARED; do
    _ha_v=""; eval "_ha_v=\${$_ha_k:-}"
    case " $ESETLOG_HA_SHARED_LATER " in *" $_ha_k "*) [ -n "$_ha_v" ] || continue ;; esac
    printf '%s\t%s\n' "$_ha_k" "$(printf '%s' "$_ha_v" | base64 -w0)"
  done
  printf '__AUTHD\t%s\n' "$(head -n 1 /var/ossec/etc/authd.pass 2>/dev/null | tr -d '\n' | base64 -w0)"
  printf '__TAUGHT\t%s\n' "$(cat /etc/esetlog/tasks-taught 2>/dev/null | base64 -w0)"
  printf '__SSHKEYS\t%s\n' "$(ha_ssh_keys | base64 -w0)"
}
# ha_settings_digest: a short digest of the shared settings (ha_settings_dump), equal on
# both nodes when they are in step
ha_settings_digest(){ ha_settings_dump | sha256sum | cut -c1-16; }
# ha_settings_version: when the shared settings last changed here or were taken over
# (epoch seconds; 0: the installer's)
ha_settings_version(){ cat "$ESETLOG_HA_VAR/settings.version" 2>/dev/null || echo 0; }
ha_settings_touch(){ # the shared settings change on this node now (esetlog set-..., by hand): the newer version wins.
  # The time now, but always above the version held: settings taken over from the other node carry its version, and a
  # change made here after them has to count as newer also when this node's clock is behind the other one's
  _ha_sv=$(ha_settings_version); case "$_ha_sv" in ''|*[!0-9]*) _ha_sv=0 ;; esac
  _ha_sn=$(date +%s); [ "$_ha_sn" -gt "$_ha_sv" ] || _ha_sn=$((_ha_sv + 1))
  { mkdir -p "$ESETLOG_HA_VAR" && echo "$_ha_sn" > "$ESETLOG_HA_VAR/settings.version.$$" && mv -f "$ESETLOG_HA_VAR/settings.version.$$" "$ESETLOG_HA_VAR/settings.version"; } 2>/dev/null; }
# ha_identity_fp: the server certificate's SHA-256 fingerprint, shortened to 32 hex digits
ha_identity_fp(){ openssl x509 -in /etc/esetlog/tls/server.crt -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2 | tr -d ':' | cut -c1-32; }
ha_identity_version(){ # when the certificate changed on this node (renewal, import, restore: the time of its file);
  # a certificate taken over from the other node keeps the sender's version (esetlog ha-apply-identity writes it)
  _ha_f="$ESETLOG_HA_VAR/identity.version"; _ha_h=$(sha256sum /etc/esetlog/tls/server.crt 2>/dev/null | cut -c1-64)
  _ha_iv=""; _ha_is=""; [ ! -r "$_ha_f" ] || read -r _ha_iv _ha_is < "$_ha_f"
  if [ -n "$_ha_h" ] && [ "$_ha_is" != "$_ha_h" ]; then
    _ha_iv=$(stat -c %Y /etc/esetlog/tls/server.crt 2>/dev/null || echo 0)
    { mkdir -p "$ESETLOG_HA_VAR" && printf '%s %s\n' "$_ha_iv" "$_ha_h" > "$_ha_f.$$" && mv -f "$_ha_f.$$" "$_ha_f"; } 2>/dev/null || true
  fi
  printf '%s\n' "${_ha_iv:-0}"; }
# ha_identity_placeholder: this node presents a throw-away certificate (node B until
# the pair's certificate came from node A)
ha_identity_placeholder(){ [ -f "$ESETLOG_HA_VAR/identity-placeholder" ]; }
# the receiver owns /var/lib/esetlog-tasks: root reads there with the receiver's rights only, so a link placed there
# cannot reach root's files
ha_receiver_cat(){ setpriv --reuid=esetlog --regid=esetlog --clear-groups -- cat -- "$@" 2>/dev/null; }
# ha_tasks_digest: a short digest of the client task types learned here
ha_tasks_digest(){ ha_receiver_cat /var/lib/esetlog-tasks/learned | sha256sum | cut -c1-16; }
# ha_upd: this node's update state, <state> <date> <epoch> [note] (nothing: no update window yet)
ha_upd(){ cat "$ESETLOG_HA_UPD" 2>/dev/null; }
ha_upd_set(){ # ha_upd_set <state> [note]
  mkdir -p "$ESETLOG_HA_VAR"; printf '%s %s %s %s\n' "$1" "$(date +%F)" "$(date +%s)" "${2:-}" > "$ESETLOG_HA_UPD.new" && mv -f "$ESETLOG_HA_UPD.new" "$ESETLOG_HA_UPD"; }

# --- the role and a short line for the banner, the login message and the status tools ---------------------
ha_fault_reason(){ # why this node is not eligible: its health check, else a link that is down (keepalived's fault)
  _ha_f=$(cat "$ESETLOG_HA_RUN/check-reason" 2>/dev/null)
  if [ -z "$_ha_f" ] && [ "$(cat /sys/class/net/eth0/carrier 2>/dev/null)" != 1 ]; then _ha_f="the WAN interface is down"
  elif [ -z "$_ha_f" ] && [ "$(cat /sys/class/net/eth1/carrier 2>/dev/null)" != 1 ]; then _ha_f="the LAN interface is down"; fi
  printf '%s' "${_ha_f:-keepalived reports a fault (esetlog ha status)}"
}
ha_role_line(){ # the role of this node in one line: first on the banner and the login message, from esetlog ha role
  ha_enabled || return 0
  _ha_me=$(printf '%s' "$HA_MODE" | tr 'ab' 'AB'); _ha_ot=$(ha_other | tr 'ab' 'AB')
  if ! ha_paired; then printf 'HA ROLE: not paired yet, node %s waits for node %s' "$_ha_me" "$_ha_ot"; return 0; fi
  _ha_sr=$(ha_role)
  case "$_ha_sr" in
    MASTER) _ha_x="holds the shared address $(ha_vip_ip)" ;;
    BACKUP) _ha_x="takes over $(ha_vip_ip) if node $_ha_ot fails" ;;
    FAULT) _ha_x=$(ha_fault_reason) ;;
    STOP) _ha_x="keepalived stopped" ;;
    *) _ha_x="keepalived reports no role" ;;
  esac
  printf 'HA ROLE: %s, node %s: %s' "$(ha_role_show "$_ha_sr")" "$_ha_me" "$_ha_x"
}
# ha_summary: the pair in one line for the console banner: roles, hold, what differs from the
# other node (nothing on a single appliance)
ha_summary(){
  ha_enabled || return 0
  _ha_me=$(printf '%s' "$HA_MODE" | tr 'ab' 'AB'); _ha_ot=$(ha_other | tr 'ab' 'AB')
  if ! ha_paired; then
    printf 'HA: node %s NOT PAIRED yet: waiting for node %s at %s (pairing port %s)' "$_ha_me" "$_ha_ot" "${HA_PEER:-?}" "$(ha_pair_port)"; return 0; fi
  _ha_sr=$(ha_role); _ha_s=$(ha_role_since)
  _ha_w=$(ha_role_show "$_ha_sr")
  [ -f "$ESETLOG_HA_VAR/hold" ] && _ha_w="$_ha_w, HELD as standby"
  _ha_l="HA: node $_ha_me $_ha_w${_ha_s:+ since $(date -d "@$_ha_s" '+%m-%d %H:%M' 2>/dev/null)}"
  if ha_peer_fresh 15; then
    _ha_pr=$(ha_peer role); _ha_pw=$(ha_role_show "$_ha_pr")
    _ha_l="$_ha_l; peer $_ha_ot $_ha_pw"
    [ "$(ha_peer sdig)" = "$(ha_settings_digest)" ] || _ha_l="$_ha_l, SETTINGS DIFFER"
    [ "$(ha_peer idfp)" = "$(ha_identity_fp)" ] || _ha_l="$_ha_l, CERTIFICATE DIFFERS"
  else
    _ha_a=$(ha_peer_age); if [ "$_ha_a" -ge 999999 ]; then _ha_l="$_ha_l; peer $_ha_ot UNREACHABLE"; else _ha_l="$_ha_l; peer $_ha_ot UNREACHABLE for $(( _ha_a / 60 )) min"; fi
  fi
  printf '%s' "$_ha_l"
}
