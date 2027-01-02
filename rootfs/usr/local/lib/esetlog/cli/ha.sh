# shellcheck shell=sh
# cli/ha.sh - esetlog: the HA pair: the ha command and what the other node sends (settings, identity, SSH)
# Sourced by esetlog (rootfs/usr/local/sbin/esetlog), which sets CFG, TLS, PKI, LOGD, META, LIB, TASKD, TAUGHT
# and VERSION, reads the configuration and the libraries first and runs as root (POSIX sh).

# HA pair: a change of a shared setting goes to the other node too (after it worked here; a change that came from the
# other node is not sent back). The other node keeps its own settings when they are newer (changed there before it
# heard of this change): they come back here and undo the change, so it is no success (exit 1)
ha_after_change(){ _rc=$?
  if [ "$_rc" -eq 0 ] && [ "${HA_FROM_PEER:-}" != 1 ] && command -v ha_enabled >/dev/null 2>&1 && ha_enabled && ha_paired; then
    _ha=$(/usr/local/sbin/esetlog-ha push settings --changed 2>&1 | tail -n 1)   # the last line holds the result
    case "$_ha" in
      "OK not applied"*) # the answer ends "(version <the other node's>, sent <this change's>)"
        _hv=${_ha##*(version }; _hv=${_hv%%,*}; _hs=${_ha##*sent }; _hs=${_hs%)}
        echo "note: the other node of the HA pair kept its own settings, which changed there after it last heard from this node (there: version $_hv, this change: version $_hs); they come back here within about a minute and undo this change: make it again then (esetlog ha status shows when both nodes are in step)"
        _rc=1 ;;
      OK*) c "the other node of the HA pair took the change too" ;;
      *) echo "note: the other node of the HA pair did not take the change now (${_ha:-no answer}); it is sent again when that node answers (esetlog ha status)" ;; esac
  fi
  exit "$_rc"; }
ha_apply_ssh(){ # ha_apply_ssh <keys file> [keys]: the administrative SSH as the other node has it (sources, password
  # login, the administrator's public keys); the account itself writes its keys. keys: only the keys changed, they are
  # written and nothing else (sshd reads them at every login; its setup would end a password login, as with a key it
  # allows keys only)
  _su="${ADMIN_USER:-admin}"
  if [ -z "${SSH_ALLOWED_FROM:-}" ]; then
    systemctl disable ssh.service ssh.socket >/dev/null 2>&1; systemctl mask --now ssh.service ssh.socket >/dev/null 2>&1
    runuser -u "$_su" -- rm -f "/home/$_su/.ssh/authorized_keys" 2>/dev/null; return 0
  fi
  runuser -u "$_su" -- mkdir -p -m 0700 "/home/$_su/.ssh" || return 1
  runuser -u "$_su" -- sh -c 'umask 077; cat > "$1.new" && mv -f "$1.new" "$1"' sh "/home/$_su/.ssh/authorized_keys" < "$1" || return 1
  [ "${2:-}" != keys ] || return 0
  setcfg SSH_ADMIN_PUBKEY ""; setcfg SSH_ADMIN_USER "$_su"
  ESETLOG_CONFIG="$CFG" /usr/local/sbin/esetlog-ssh-setup >/dev/null 2>&1; }
ha_apply_settings(){ # ha_apply_settings <file>: the shared settings the other node sent (key, tab, base64 value).
  # Each value is checked as its esetlog command checks it; nothing is applied when one fails. The helpers it calls
  # (nodes_check, setcfg, the validators) use short variable names, so its own carry the prefix _s.
  _sf="$1"; [ -f "$_sf" ] || { echo "ERROR no settings"; exit 1; }
  _tab=$(printf '\t'); _ver=""; _from=""; _sfr=""; _authd=""; _taught=$(mktemp); _new=$(mktemp); _skeys=$(mktemp)
  trap 'rm -f "$_taught" "$_new" "$_skeys"' EXIT
  _have_taught=no; _have_keys=no
  # the source lists as they would be after this change (the ones not sent stay as they are)
  _ls_eset=${ESET_SYSLOG_SOURCES:-}; _ls_ecos=${ECOS_SOURCES:-}; _ls_test=${TEST_SOURCES:-}; _ls_ssh=${SSH_ALLOWED_FROM:-}
  while IFS="$_tab" read -r _sk _sv; do
    case "$_sk" in
      __VERSION) _ver=$_sv; continue ;;
      __FROM) _from=$_sv; continue ;;
      __FRESH) _sfr=$_sv; continue ;;
      __AUTHD) _authd=$(printf '%s' "$_sv" | base64 -d 2>/dev/null); continue ;;
      __TAUGHT) printf '%s' "$_sv" | base64 -d > "$_taught" 2>/dev/null; _have_taught=yes
        # lines as esetlog set-task-type writes them, the format esetlog-tasks reads (update-apply.sh keeps the same)
        ! grep -vqE '^[^"]+"[^"]+"[0-9-]*$' "$_taught" || { echo "ERROR __TAUGHT: not a list of task types: nothing applied"; exit 1; }
        continue ;;
      __SSHKEYS) printf '%s' "$_sv" | base64 -d > "$_skeys" 2>/dev/null; _have_keys=yes
        # public key lines only
        ! grep -vqE '^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh.com|sk-ecdsa-sha2-nistp256@openssh.com) [A-Za-z0-9+/=]+( [^ ]*)*$' "$_skeys" ||
          { echo "ERROR __SSHKEYS: not a list of public keys: nothing applied"; exit 1; }
        continue ;;
    esac
    case " $ESETLOG_HA_SHARED " in *" $_sk "*) ;; *) continue ;; esac
    _sx=$(printf '%s' "$_sv" | base64 -d 2>/dev/null) || { echo "ERROR $_sk: not base64"; exit 1; }
    _sok=yes
    case "$_sk" in
      FQDN) [ -z "$_sx" ] || valid_ip "$_sx" || valid_name "$_sx" || _sok=no ;;
      CERT_IP_SAN) [ -z "$_sx" ] || valid_ip "$_sx" || _sok=no ;;
      CERT_DAYS|EVENTS_MAX_MB) re "$_sx" '^[1-9][0-9]{0,5}$' || _sok=no ;;
      ESET_REGION|ECOS_REGION) [ -z "$_sx" ] || re "$_sx" '^[a-z0-9_]{1,16}$' || _sok=no ;;
      ESET_SYSLOG_SOURCES|ECOS_SOURCES|TEST_SOURCES) [ -z "$_sx" ] || valid_list "$_sx" || _sok=no ;;
      ESET_TENANT_ID) re "$_sx" '^([A-Za-z0-9._:-]{1,64}( [A-Za-z0-9._:-]{1,64}){0,7})?$' || _sok=no ;;
      # each node an IPv4 address (esetlog set-wazuh), then the rules of the list (nodes_check counts with them)
      # in the form esetlog set-wazuh writes it: addresses separated by single spaces
      WAZUH_MANAGER) re "$_sx" '^[0-9.]+( [0-9.]+)*$' || _sok=no; for _sm in $_sx; do valid_ip "$_sm" || _sok=no; done
        [ "$_sok" = no ] || nodes_check "$_sx" "$LAN_ADDR" "${WAN_ADDR:-}" >/dev/null || _sok=no
        # a node outside the LAN subnet needs a router on the LAN side on this node too (as esetlog set-wazuh)
        [ "$_sok" = no ] || [ -n "${LAN_GW:-}" ] || [ -z "$(nodes_off_lan "$_sx" "$LAN_ADDR")" ] || _sok=no ;;
      WAZUH_AGENT_GROUP) re "$_sx" '^[A-Za-z0-9._-]{1,64}$' || _sok=no ;;
      RETENTION_DAYS) re "$_sx" '^([7-9]|1[0-4])$' || _sok=no ;;
      DISK_HIGHWATER) re "$_sx" '^([5-8][0-9]|9[0-5])$' || _sok=no ;;
      APT_MIRRORS) case "$_sx" in *"$NL"*) _sok=no ;; esac; for _sm in $_sx; do valid_name "$_sm" || _sok=no; done ;;
      UPDATE_HOUR) re "$_sx" '^([0-9]|1[0-9]|2[0-3])$' || _sok=no ;;
      AUTO_REBOOT) re "$_sx" '^(yes|no)$' || _sok=no ;;
      # as esetlog ha enable takes it: another free host address of the WAN subnet (not its network or broadcast
      # address), with its prefix
      HA_VIP) re "$_sx" '^([0-9]{1,3}\.){3}[0-9]{1,3}/([89]|[12][0-9]|30)$' && valid_ip "${_sx%/*}" && [ "${_sx#*/}" = "${WAN_ADDR#*/}" ] &&
        node_on_lan "${_sx%/*}" "$WAN_ADDR" && [ "${_sx%/*}" != "${WAN_ADDR%/*}" ] &&
        [ "${_sx%/*}" != "${WAN_GW:-}" ] && nodes_check "${_sx%/*}" "$WAN_ADDR" >/dev/null || _sok=no ;;
      HA_PREFER) re "$_sx" '^(a|b)?$' || _sok=no ;;
      EDR_RECOMMEND) re "$_sx" '^(yes|no)?$' || _sok=no ;;
      DELIVERY_GUARD) re "$_sx" '^(auto|off)?$' || _sok=no ;;
      STATE_REPORT) re "$_sx" '^(yes|no)?$' || _sok=no ;;
      TIMEZONE) valid_tz "$_sx" || _sok=no ;;
      DNS_SERVERS) valid_ip_list "$_sx" 1 2 || _sok=no ;;
      NTP_SERVERS) valid_ip_list "$_sx" 0 2 || _sok=no ;;
      SSH_PASSWORD_LOGIN) re "$_sx" '^(yes|no)$' || _sok=no ;;
      # as esetlog ssh-enable takes it: a source outside the LAN subnet is reached once this node has a LAN-side gateway
      # (a Wazuh node outside it is refused without one: the events wait for it, SSH from there only waits for a route)
      SSH_ALLOWED_FROM) [ -z "$_sx" ] || valid_list "$_sx" || _sok=no ;;
    esac
    [ "$_sok" = yes ] || { echo "ERROR $_sk: the value from the other node is not valid here: nothing applied"; exit 1; }
    case "$_sk" in
      ESET_SYSLOG_SOURCES) _ls_eset=$_sx ;; ECOS_SOURCES) _ls_ecos=$_sx ;; TEST_SOURCES) _ls_test=$_sx ;;
      SSH_ALLOWED_FROM) _ls_ssh=$_sx ;;
    esac
    printf '%s\t%s\n' "$_sk" "$_sv" >> "$_new"
  done < "$_sf"
  # the firewall takes no list in which an entry lies inside another one (addr.sh): refused as a whole
  _lc=$(addr_conflict "$_ls_eset $_ls_ecos $_ls_test") || _lc=$(addr_conflict "$_ls_ssh") || _lc=""
  [ -z "$_lc" ] || { echo "ERROR the source lists from the other node do not fit the firewall ($_lc): nothing applied"; exit 1; }
  # a send that crossed a newer change of this node (the sender judged by this node's state of a moment before):
  # this node's settings stay and go to the sender instead. Precedence: a node that kept running over a fresh one
  # (installed from scratch), then the newer version, on a tie node A's
  _smine=$(ha_settings_version)
  case "$_ver" in ''|*[!0-9]*) echo "ERROR the settings came without a version: nothing applied"; exit 1 ;; esac
  _srs=2; [ "$_sfr" = yes ] && _srs=1; _srm=2; [ -f "$ESETLOG_HA_VAR/fresh" ] && _srm=1
  if [ "$_srs" -lt "$_srm" ] || { [ "$_srs" = "$_srm" ] && { [ "$_ver" -lt "$_smine" ] || { [ "$_ver" = "$_smine" ] && [ "$_from" != a ]; }; }; }; then
    echo "OK not applied: the settings of this node count (version $_smine, sent $_ver)"; return 0; fi
  _changed=""
  while IFS="$_tab" read -r _sk _sv; do
    _sx=$(printf '%s' "$_sv" | base64 -d); _scur=""; eval "_scur=\${$_sk:-}"
    [ "$_sx" = "$_scur" ] && continue
    setcfg "$_sk" "$_sx"; eval "$_sk=\$_sx"; _changed="$_changed $_sk"
  done < "$_new"
  # the firewall and the receiver follow the sources; also when an earlier run stopped half-way and the loaded
  # ruleset still lacks them (the configuration already held them, so nothing counts as changed now)
  _sfw=no; [ -n "${ESET_SYSLOG_SOURCES:-}${ECOS_SOURCES:-}" ] && ! nft list set inet filter eset_src 2>/dev/null | grep -q elements && _sfw=yes
  # the receiver restarts only for what it accepts (its peers, the tenant filter), as esetlog set-... does
  _srx=$_sfw; case " $_changed " in
    *" ESET_SYSLOG_SOURCES "*|*" ECOS_SOURCES "*|*" TEST_SOURCES "*|*" ESET_TENANT_ID "*) _srx=yes ;; esac
  case " $_changed " in *" ESET_SYSLOG_SOURCES "*|*" ECOS_SOURCES "*|*" TEST_SOURCES "*|*" ESET_TENANT_ID "*|*" HA_VIP "*|*" WAZUH_MANAGER "*|*" APT_MIRRORS "*|*" DNS_SERVERS "*|*" NTP_SERVERS "*|*" SSH_ALLOWED_FROM "*) _sfw=yes ;; esac
  if [ "$_sfw" = yes ]; then
    [ -n "${ESET_SYSLOG_SOURCES:-}${ECOS_SOURCES:-}" ] || undo "the other node sent no ESET source addresses"
    reload_fw
    [ "$_srx" = no ] || restart_receiver || echo "note: the receiver did not restart (esetlog doctor)"
  fi
  _agent=no
  case " $_changed " in *" WAZUH_MANAGER "*|*" WAZUH_AGENT_GROUP "*)
    agent_set_servers /var/ossec/etc/ossec.conf "$WAZUH_MANAGER" || undo "/var/ossec/etc/ossec.conf could not be updated"
    sed -i "/<manager_address>[^<]*<\/manager_address>/d; s|<groups>[^<]*</groups>|<groups>$WAZUH_AGENT_GROUP</groups>|" /var/ossec/etc/ossec.conf || undo "/var/ossec/etc/ossec.conf could not be updated"
    lan_routes || true; _agent=yes ;; esac
  if [ -n "$_authd" ] && [ "$_authd" != "$(head -n 1 /var/ossec/etc/authd.pass 2>/dev/null)" ]; then
    printf '%s' "$_authd" > /var/ossec/etc/authd.pass.new && chown "root:$(agent_group)" /var/ossec/etc/authd.pass.new && chmod 0640 /var/ossec/etc/authd.pass.new &&
      mv /var/ossec/etc/authd.pass.new /var/ossec/etc/authd.pass && _changed="$_changed enrollment-password" && _agent=yes
  fi
  if [ "$_have_taught" = yes ] && ! cmp -s "$_taught" "$TAUGHT" 2>/dev/null; then
    if [ -s "$_taught" ] || [ -f "$TAUGHT" ]; then
      install -m 0640 -o root -g esetlog "$_taught" "$TAUGHT.new" && mv -f "$TAUGHT.new" "$TAUGHT" && _changed="$_changed task-types"
    fi
  fi
  case " $_changed " in *" UPDATE_HOUR "*) update_timer || true ;; esac
  case " $_changed " in *" DELIVERY_GUARD "*) delivery_guard_apply "$DELIVERY_GUARD" >/dev/null ;; esac
  case " $_changed " in *" HA_VIP "*) systemctl reload keepalived 2>/dev/null || systemctl restart keepalived ;; esac
  case " $_changed " in *" DNS_SERVERS "*) apply_dns || echo "note: the DNS resolvers could not be applied (esetlog doctor)" ;; esac
  case " $_changed " in *" NTP_SERVERS "*) apply_ntp || echo "note: the time servers could not be applied (esetlog doctor)" ;; esac
  case " $_changed " in *" TIMEZONE "*) apply_tz || echo "note: the time zone could not be applied" ;; esac
  # the administrative SSH: sources, password login and the administrator's keys as on the other node
  _skc=no; case " $_changed " in *" SSH_ALLOWED_FROM "*|*" SSH_PASSWORD_LOGIN "*) _skc=yes ;; esac
  # only the keys changed (one added with ssh-copy-id): written, the login mode stays as it is
  _skk=""; if [ "$_have_keys" = yes ] && [ "$(ha_ssh_keys)" != "$(cat "$_skeys")" ]; then
    [ "$_skc" = yes ] || _skk=keys; _skc=yes; _changed="$_changed ssh-keys"; fi
  # shellcheck disable=SC2086  # _skk: nothing or one word
  if [ "$_skc" = yes ]; then
    ha_apply_ssh "$_skeys" $_skk && lan_routes ||
      echo "note: the administrative SSH could not be applied (esetlog doctor)"
  fi
  [ "$_agent" = no ] || systemctl restart --no-block wazuh-agent
  case "$_ver" in ''|*[!0-9]*) ;; *) printf '%s\n' "$_ver" > "$ESETLOG_HA_VAR/settings.version" ;; esac
  # no log entry when the same settings arrive twice (the other node's command and daemon, a moment apart)
  [ -z "$_changed" ] || ha_log "settings taken over from node $(printf '%s' "$_from" | tr 'ab' 'AB'):$_changed"
  echo "OK settings applied:${_changed:- no change}"
}
ha_apply_identity(){ # ha_apply_identity <dir with server.crt server.key ca.pem> <version>: the pair's certificate
  # from the other node, with the version it has there
  _d="$1"; for _x in server.crt server.key ca.pem; do [ -s "$_d/$_x" ] || { echo "ERROR $_x missing"; exit 1; }; done
  _k=$(openssl x509 -in "$_d/server.crt" -noout -pubkey 2>/dev/null)
  [ -n "$_k" ] && [ "$_k" = "$(openssl pkey -in "$_d/server.key" -pubout 2>/dev/null)" ] || { echo "ERROR the key does not belong to the certificate"; exit 1; }
  openssl x509 -in "$_d/server.crt" -noout -checkend 0 >/dev/null 2>&1 || { echo "ERROR the certificate is not valid"; exit 1; }
  openssl x509 -in "$_d/server.crt" -out "$_d/leaf.pem" 2>/dev/null && openssl verify -CAfile "$_d/ca.pem" "$_d/leaf.pem" >/dev/null 2>&1 || { echo "ERROR the certificate does not chain to the root CA sent with it"; exit 1; }
  for _x in server.crt server.key ca.pem; do install -m 0640 -o root -g esetlog "$_d/$_x" "$TLS/$_x.new" || { rm -f $TLS/*.new; echo "ERROR cannot install $_x"; exit 1; }; done
  for _x in server.crt server.key ca.pem; do mv -f "$TLS/$_x.new" "$TLS/$_x"; done
  mkdir -p "$ESETLOG_HA_VAR"; rm -f "$ESETLOG_HA_VAR/identity-placeholder"; touch "$ESETLOG_HA_VAR/identity-ok"
  printf '%s %s\n' "$(printf '%s' "${2:-0}" | tr -cd '0-9')" "$(sha256sum $TLS/server.crt | cut -c1-64)" > "$ESETLOG_HA_VAR/identity.version"
  if [ -f $PKI/ca.key.enc ] && [ "$(openssl x509 -in $PKI/ca.pem -noout -pubkey 2>/dev/null)" != "$(openssl x509 -in $TLS/ca.pem -noout -pubkey 2>/dev/null)" ]; then
    echo "note: the root CA key on this node belongs to another root CA: renewals here would issue under the old CA"; fi
  tls_apply || { echo "ERROR the receiver did not take the certificate"; exit 1; }
  ha_log "certificate taken over from the other node: $(openssl x509 -in $TLS/server.crt -noout -subject -enddate 2>/dev/null | tr '\n' ' ')"
  echo "OK certificate installed, the receiver presents it"
}

# --- HA pair (esetlog-ha) -----------------------------------------------------------------------------------
cmd_ha(){ # esetlog ha
    command -v ha_enabled >/dev/null 2>&1 || { echo "the HA tools are not installed"; exit 1; }
    case "${2:-status}" in
      status) /usr/local/sbin/esetlog-ha status ;;
      role)
        # the role of this node: MASTER (active, holds the shared address), BACKUP (standby), FAULT (not eligible),
        # STOPPED or UNKNOWN; --short prints the word only (SINGLE: no pair, UNPAIRED: not paired yet)
        if ! ha_enabled; then
          if [ "${3:-}" = --short ]; then echo SINGLE; else echo "SINGLE: one appliance, not a node of an HA pair"; fi; exit 0; fi
        if [ "${3:-}" = --short ]; then
          if ha_paired; then r=$(ha_role); [ "$r" != STOP ] || r=STOPPED; echo "$r"; else echo UNPAIRED; fi; exit 0; fi
        ha_role_line; echo
        s=$(ha_role_since); [ -z "$s" ] || echo "since: $(date -d "@$s" '+%F %T %Z' 2>/dev/null)"
        if ha_paired; then
          o=$(ha_other | tr 'ab' 'AB'); a=$(ha_peer_age)
          if ha_peer_fresh 15; then echo "node $o: $(ha_role_show "$(ha_peer role)"), last contact $a s ago"
          elif [ "$a" -ge 999999 ]; then echo "node $o: no answer on the channel yet"
          else echo "node $o: no answer on the channel for $a s (its last role: $(ha_role_show "$(ha_peer role)"))"; fi
        fi ;;
      log) /usr/local/sbin/esetlog-ha log "${3:-30}" ;;
      switchover) shift 2; /usr/local/sbin/esetlog-ha switchover "$@" ;;
      hold) /usr/local/sbin/esetlog-ha hold "${3:-}" ;;
      sync)
        ha_enabled && ha_paired || { echo "not a paired node of an HA pair"; exit 1; }
        c "sending this node's shared settings and certificate to the other node:"
        /usr/local/sbin/esetlog-ha push settings --changed; ha_identity_placeholder || /usr/local/sbin/esetlog-ha push identity ;;
      pair)
        ha_enabled || { echo "not a node of an HA pair (esetlog ha enable)"; exit 1; }
        # the pair reads the other node's state as JSON: without jq the two would never count as paired
        pm=$(pkg_missing jq); [ -z "$pm" ] || { echo "jq is not installed: the HA pair cannot work without it ($(pkg_hint "$pm"))"; exit 1; }
        read_secret P "pairing password (the same on both nodes, at least 16 characters)"; [ ${#P} -ge 16 ] || { echo "too short"; exit 1; }
        /usr/local/sbin/esetlog-ha unpair; setcfg HA_PAIR_PASSWORD "$P"; unset P
        systemctl reset-failed esetlog-ha-pair 2>/dev/null; systemctl restart esetlog-ha-pair && c "pairing started: run 'esetlog ha pair' with the same password on the other node; esetlog ha status shows when the two are paired" ;;
      enable)
        # an appliance that runs alone becomes node a (keeps its certificate and settings) or b (takes them from a)
        n="${3:-}"; peer="${4:-}"; vip="${5:-}"
        { [ "$n" = a ] || [ "$n" = b ]; } && valid_ip "$peer" && re "$vip" '^([0-9]{1,3}\.){3}[0-9]{1,3}/([89]|[12][0-9]|30)$' || {
          echo "usage: esetlog ha enable a|b <LAN address of the other node> <shared WAN address/prefix>"; exit 1; }
        [ -z "${HA_MODE:-}" ] || { echo "already node ${HA_MODE} of an HA pair"; exit 1; }
        pm=$(pkg_missing jq); [ -z "$pm" ] || { echo "jq is not installed: the HA pair cannot work without it ($(pkg_hint "$pm"))"; exit 1; }
        # host addresses, as the installer takes them: neither the network nor the broadcast address of the subnet
        node_on_lan "$peer" "$LAN_ADDR" && [ "$peer" != "${LAN_ADDR%/*}" ] &&
          nodes_check "$peer" "$LAN_ADDR" >/dev/null || {
          echo "the other node must have another host address inside the LAN subnet $(lan_net)"; exit 1; }
        valid_ip "${vip%/*}" && [ "${vip#*/}" = "${WAN_ADDR#*/}" ] && node_on_lan "${vip%/*}" "$WAN_ADDR" &&
          [ "${vip%/*}" != "${WAN_ADDR%/*}" ] && [ "${vip%/*}" != "${WAN_GW:-}" ] &&
          nodes_check "${vip%/*}" "$WAN_ADDR" >/dev/null || {
          echo "the shared address must be another free host address of the WAN subnet" \
            "with its prefix (/${WAN_ADDR#*/})"; exit 1; }
        read_secret P "pairing password (the same on both nodes, at least 16 characters)"; [ ${#P} -ge 16 ] || { echo "too short"; exit 1; }
        setcfg HA_MODE "$n"; setcfg HA_PEER "$peer"; setcfg HA_VIP "$vip"; setcfg HA_PORT 6515; setcfg HA_PAIR_PASSWORD "$P"; unset P
        /usr/local/sbin/esetlog-ha setup || undo "the HA setup failed (esetlog ha status)"
        reload_fw; c "node $n of an HA pair: pairing with $peer has started; the shared address ${vip%/*} goes to the node that holds the role" ;;
      prefer)
        # the preferred active node (HA_PREFER, a shared setting): it takes the role back once both nodes are updated
        ha_enabled || { echo "not a node of an HA pair"; exit 1; }
        case "${3:-}" in
          a|b) trap 'ha_after_change' EXIT; ! ha_paired || ha_settings_touch; setcfg HA_PREFER "$3"
               c "node $(printf '%s' "$3" | tr 'ab' 'AB') is the preferred active node: it takes the role back after the daily update of both nodes" ;;
          none) trap 'ha_after_change' EXIT; ! ha_paired || ha_settings_touch; setcfg HA_PREFER ""; c "no preferred node: the role stays where it is after the updates" ;;
          *) echo "usage: esetlog ha prefer a|b|none   (now: ${HA_PREFER:-none})"; exit 1 ;;
        esac ;;
      *) echo "usage: esetlog ha status|role [--short]|log [n]|switchover [--force]|hold on|off|sync|pair|prefer a|b|none|enable a|b <peer> <vip/prefix>"; exit 1 ;;
    esac
}

# internal: what the other node of an HA pair sent (esetlog-ha applies it through these, as root)
cmd_ha_apply_settings(){ # esetlog ha-apply-settings
    ha_apply_settings "${2:-}"
}

cmd_ha_apply_identity(){ # esetlog ha-apply-identity
    ha_apply_identity "${2:-}" "${3:-0}"
}
