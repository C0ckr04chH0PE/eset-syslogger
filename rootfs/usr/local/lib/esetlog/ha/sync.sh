# shellcheck shell=sh
# ha/sync.sh - esetlog-ha: what this node publishes, sends and answers, and keeping the two nodes in step
# Sourced by esetlog-ha (rootfs/usr/local/sbin/esetlog-ha), which reads the configuration and ha.sh first,
# sets ETC, VAR, RUN, AK, ME, OT and VERSION and defines die, now, prepare_dirs and atomic; runs as root
# (POSIX sh).

# --- what this node publishes -------------------------------------------------------------------------------
C_IDM=""; C_IDFP=""; C_IDVER=0; C_SKEY=""; C_SDIG=""; C_SVER=""; C_TKEY=""; C_TDIG=""
# publish: this node's state for the other node (state.json); reads the configuration again when it
# changed and bumps the settings version for a change made by hand
publish(){
  # by content, not by time (several changes can fall into one second)
  _m=$(cksum < /etc/esetlog/tls/server.crt 2>/dev/null)
  if [ "$_m" != "$C_IDM" ]; then C_IDM=$_m; C_IDFP=$(ha_identity_fp); C_IDVER=$(ha_identity_version); fi
  # shared settings: read the configuration again when it changed (esetlog set-... and settings from the other node
  # rewrite the file; the digest and what is sent come from the variables)
  _k=$( { cat /etc/esetlog/config /var/ossec/etc/authd.pass /etc/esetlog/tasks-taught; stat -c '%Y %s' "/home/${ADMIN_USER:-admin}/.ssh/authorized_keys"; } 2>/dev/null | cksum)
  if [ "$_k" != "$C_SKEY" ]; then
    _od=$C_SDIG; C_SKEY=$_k; . /etc/esetlog/config 2>/dev/null || true; C_SDIG=$(ha_settings_digest)
    # a change by hand (sudoedit) is a change on this node, like esetlog set-... (which bumps the version before it
    # writes) and unlike one from the other node (applied with the sender's version): bump the version in the same
    # step, so that the other node takes the settings instead of sending its own back
    _ap=$(cat "$RUN/settings.applied" 2>/dev/null); rm -f "$RUN/settings.applied"
    if [ "$C_SDIG" = "$_ap" ]; then :
    elif [ -n "$_od" ] && [ "$C_SDIG" != "$_od" ] && [ "$(ha_settings_version)" = "$C_SVER" ] && ha_paired; then
      ha_settings_touch; ha_log "shared settings changed on node $ME without an esetlog command: they go to node $OT"
    fi
  fi
  C_SVER=$(ha_settings_version)
  _k=$(ha_receiver_cat /var/lib/esetlog-tasks/learned | cksum)
  if [ "$_k" != "$C_TKEY" ]; then C_TKEY=$_k; C_TDIG=$(ha_tasks_digest); fi
  _ag=$(agent_status); _ad=0
  if [ "$_ag" = connected ]; then rm -f "$RUN/agent-down-since"
  else [ -s "$RUN/agent-down-since" ] || now > "$RUN/agent-down-since"; _ad=$(( $(now) - $(cat "$RUN/agent-down-since") )); fi
  _rs=no; ss -Hltn 'sport = :6514' 2>/dev/null | grep -q . && _rs=yes
  _vip=no; ha_has_vip && _vip=yes
  _ph=no; ha_identity_placeholder && _ph=yes
  _hold=no; [ -f "$VAR/hold" ] && _hold=yes
  _hb=$(tail -c 8192 /var/log/esetlog/heartbeat.log 2>/dev/null | tr -d '\000' | tail -n 1 | cut -c1-20)
  jq -cn --arg node "${HA_MODE:-}" --arg role "$(ha_role)" --arg since "$(ha_role_since)" --arg check "$(cat "$RUN/check-reason" 2>/dev/null || echo ok)" \
    --arg rs "$_rs" --arg vip "$_vip" --arg agent "${_ag:-none}" --arg agentdown "$_ad" --arg idfp "$C_IDFP" --arg idver "$C_IDVER" \
    --arg idph "$_ph" --arg sdig "$C_SDIG" --arg sver "$(ha_settings_version)" --arg tasks "$C_TDIG" --arg upd "$(ha_upd)" \
    --arg hold "$_hold" --arg version "$VERSION" --arg hb "$_hb" --arg paired "$(ha_paired && echo yes || echo no)" --arg t "$(now)" \
    --arg wan "$(cat /sys/class/net/eth0/carrier 2>/dev/null || echo 0)" --arg prev "$(cat "$RUN/role-prev" 2>/dev/null)" \
    --arg fresh "$([ -f "$VAR/fresh" ] && echo yes || echo no)" \
    '{node:$node, role:$role, prev:$prev, fresh:$fresh, since:$since, check:$check, rs:$rs, vip:$vip, wan:$wan, agent:$agent, agentdown:$agentdown, idfp:$idfp, idver:$idver, idph:$idph, sdig:$sdig, sver:$sver, tasks:$tasks, upd:$upd, hold:$hold, version:$version, hb:$hb, paired:$paired, t:$t}' \
    | atomic "$RUN/state.json" 0640 esetlog-peer
}

# --- sending to the other node --------------------------------------------------------------------------------
push(){ # push settings|identity|tasks [--changed]
  ha_enabled || die "this appliance is not part of an HA pair"
  ha_paired || die "not paired yet"
  _f=$(mktemp); trap 'rm -f "$_f"' EXIT
  case "$1" in
    settings)
      if [ "${2:-}" = --changed ]; then ha_settings_touch; fi
      { ha_settings_dump; printf '__VERSION\t%s\n' "$(ha_settings_version)"; printf '__FROM\t%s\n' "$HA_MODE"
        printf '__FRESH\t%s\n' "$([ -f "$VAR/fresh" ] && echo yes || echo no)"; } > "$_f" ;;
    identity)
      ha_identity_placeholder && die "this node holds no certificate of the pair yet"
      # first line: the version of the certificate on this node; then the files
      { ha_identity_version; tar -C /etc/esetlog -cf - tls/server.crt tls/server.key tls/ca.pem | base64 -w0; } > "$_f" || die "cannot pack the certificate" ;;
    tasks) ha_receiver_cat /var/lib/esetlog-tasks/learned > "$_f" || : ;;
    *) die "push settings|identity|tasks" ;;
  esac
  # the answer ends with its result: OK ... or ERROR ... (what the other node printed while applying comes first)
  _a=$(ha_request "$1" "$_f")
  printf '%s\n' "$_a"
  case "$(printf '%s\n' "$_a" | tail -n 1)" in OK*) return 0 ;; esac
  return 1
}

# --- requests of the other node (inbox) -----------------------------------------------------------------------
merge_tasks(){ # add the other node's learned task types to ours (the last line of a name wins). The receiver owns
  # the directory: read its file with the receiver's rights, build the new one in root's directory, move it there
  _L=/var/lib/esetlog-tasks/learned; mkdir -p /var/lib/esetlog-tasks
  grep -E '^[^"]+"[^"]+"' "$1" > "$1.ok" 2>/dev/null || :
  [ -s "$1.ok" ] || { rm -f "$1.ok"; echo "OK nothing to merge"; return 0; }
  _n=$(mktemp /var/lib/esetlog/.learned.XXXXXX) || { rm -f "$1.ok"; echo "ERROR no temporary file"; return 0; }
  { ha_receiver_cat "$_L"; cat "$1.ok"; } | awk -F'"' 'NF >= 2 && $1 != "" && $2 != "" {if (!($1 in last)) order[++n] = $1; last[$1] = $0} END {for (i = 1; i <= n; i++) print last[order[i]]}' > "$_n" &&
    chown esetlog:esetlog "$_n" && chmod 0640 "$_n" && mv -fT "$_n" "$_L" || rm -f "$_n"
  rm -f "$1.ok"
  echo "OK $(ha_receiver_cat "$_L" | wc -l) task types known"
}
handle(){ # handle <verb> <file>: prints the answer
  case "$1" in
    ping|hello) echo "OK node $ME" ;;
    settings)
      _o=$(HA_FROM_PEER=1 /usr/local/sbin/esetlog ha-apply-settings "$2" 2>&1 | tail -n 20); printf '%s\n' "$_o"
      # remember what was applied, so that publish() does not take it for a change by hand (with equal versions,
      # applying does not move the version)
      case "$_o" in *"OK settings applied"*) ( . /etc/esetlog/config 2>/dev/null; ha_settings_digest ) > "$RUN/settings.applied" 2>/dev/null ;; esac ;;
    identity)
      _d=$(mktemp -d); _v=$(head -n 1 "$2" | tr -cd '0-9')
      tail -n +2 "$2" | base64 -d 2>/dev/null | tar -C "$_d" -xf - tls/server.crt tls/server.key tls/ca.pem 2>/dev/null \
        && HA_FROM_PEER=1 /usr/local/sbin/esetlog ha-apply-identity "$_d/tls" "${_v:-0}" 2>&1 | tail -n 10 || echo "ERROR the certificate bundle is damaged"
      rm -rf "$_d" ;;
    tasks) merge_tasks "$2" ;;
    switchover) touch "$RUN/takeover-planned"; echo "OK node $ME takes over" ;;
    # a window that runs already (a oneshot unit: activating) began without the request, and a start now would only
    # be merged into it: said so (for an upgrade, the other node asks again once it has ended)
    update-start)
      if [ "$(ha_role)" = MASTER ]; then echo "ERROR node $ME is the active node"
      elif [ "$(systemctl is-active esetlog-update.service 2>/dev/null)" = activating ]; then
        echo "OK the update is already running"
      else touch "$RUN/update-requested"; systemctl start --no-block esetlog-update.service && echo "OK update started on node $ME"; fi ;;
    # an upgrade package: checked with this node's own release key before it is kept
    upgrade-stage)
      _o=$(HA_FROM_PEER=1 /usr/local/sbin/esetlog-upgrade stage "$2" 2>&1 | tail -n 1); printf '%s\n' "$_o"
      # the other node upgrades to the version this node runs already: said in the window it starts next
      case "$_o" in "OK version "*" runs on this node already") touch "$RUN/upgrade-runs-here" ;; *) rm -f "$RUN/upgrade-runs-here" ;; esac ;;
    # esetlog upgrade on the other node: a window that runs already takes no package staged after it began
    upgrade-start)
      if [ "$(systemctl is-active esetlog-update.service 2>/dev/null)" = activating ]; then
        echo "OK the update window is already running"
      else systemctl start --no-block esetlog-update.service && echo "OK update window started on node $ME"; fi ;;
    *) echo "ERROR unknown request" ;;
  esac
}
# process_inbox: answers the other node's requests (inbox/<id>.<verb>) in outbox/<id>.resp;
# drops what is not a request
process_inbox(){
  for _f in "$VAR"/inbox/*; do
    [ -f "$_f" ] || continue
    _n=${_f##*/}
    case "$_n" in *.part) [ -n "$(find "$_f" -mmin +5 2>/dev/null)" ] && rm -f "$_f"; continue ;; esac
    _id=${_n%%.*}; _v=${_n#*.}
    case "$_id" in *[!0-9-]*|'') rm -f "$_f"; continue ;; esac
    case "$_v" in ping|hello|settings|identity|tasks|switchover|update-start|upgrade-stage|upgrade-start) ;; *) rm -f "$_f"; continue ;; esac
    _w="$VAR/work.$_id"; mv -f "$_f" "$_w" 2>/dev/null || continue
    handle "$_v" "$_w" 2>&1 | head -c 4000 | atomic "$VAR/outbox/$_id.resp" 0640 esetlog-peer
    rm -f "$_w"
  done
  find "$VAR/outbox" -type f -mmin +5 -delete 2>/dev/null || true
}

# --- the pair -----------------------------------------------------------------------------------------------
P_ROLE=""; P_SDIG=""; P_SVER=0; P_IDFP=""; P_IDVER=0; P_IDPH=""; P_TASKS=""; P_UPD=""; P_CHECK=""; P_PREV=""; P_VIP=""; P_FRESH=no
peer_state_ok(){ # peer_state_ok <json>: an object with a node name and plain values only (peer_fields evals them)
  printf '%s' "$1" | jq -e 'type == "object" and (.node | type == "string") and all(.[]; type == "string" or type == "number" or type == "boolean" or type == "null")' >/dev/null 2>&1
}
# peer_fields: the other node's last state (peer.json) into P_ROLE, P_SDIG, P_SVER, P_IDFP,
# P_IDVER, P_IDPH, P_TASKS, P_UPD, P_CHECK, P_VIP and P_FRESH
peer_fields(){
  eval "$(jq -r '@sh "P_ROLE=\(.role // "" | tostring) P_SDIG=\(.sdig // "" | tostring) P_SVER=\(.sver // "0" | tostring) P_IDFP=\(.idfp // "" | tostring) P_IDVER=\(.idver // "0" | tostring) P_IDPH=\(.idph // "" | tostring) P_TASKS=\(.tasks // "" | tostring) P_UPD=\(.upd // "" | tostring) P_CHECK=\(.check // "" | tostring) P_VIP=\(.vip // "" | tostring) P_FRESH=\(.fresh // "no" | tostring)"' "$RUN/peer.json" 2>/dev/null)"
  case "$P_SVER" in *[!0-9]*|'') P_SVER=0 ;; esac; case "$P_IDVER" in *[!0-9]*|'') P_IDVER=0 ;; esac
}
BOTH=0; BOTH_REP=0; NONE=0; NONE_REP=0; SDIFF=0; SDIFF_REP=0; IDIFF=0; IDIFF_REP=0; PUSH_S=0; PUSH_I=0; PUSH_T=0; PREFER_DAY=""
send(){ # send settings|identity|tasks in the background, so the daemon keeps answering the other node (two nodes
  # sending to each other at once would wait for each other until the channel gives up). One send per kind at a
  # time (the lock holds for 90 s, longer than a request may take); a failure is logged once per answer, so a
  # refusal by the other node shows without repeating every minute
  _lk="$RUN/send-$1.lock"
  if [ -f "$_lk" ] && [ $(( $(now) - $(stat -c %Y "$_lk" 2>/dev/null || echo 0) )) -lt 90 ]; then return 0; fi
  touch "$_lk"
  ( (
    _a=$( ( push "$1" ) 2>&1 | tail -n 1 ); _l=$(cat "$RUN/send-$1.err" 2>/dev/null)
    case "$_a" in OK*) rm -f "$RUN/send-$1.err" ;;
      *) if [ "$_a" != "$_l" ]; then ha_log "sending the $1 to node $OT did not work: ${_a:-no answer}"; printf '%s' "$_a" > "$RUN/send-$1.err"; fi ;; esac
    rm -f "$_lk"
  ) >/dev/null 2>&1 & )
}
# reconcile: one round of keeping the pair in step: both or no node active, whose settings and
# certificate win and go to the other node, task types, the preferred node taking the role back
reconcile(){
  peer_fields; _t=$(now); _r=$(ha_role)
  # both nodes MASTER and both holding the shared address: node B gives way for 5 minutes (its check fails meanwhile)
  if [ "$_r" = MASTER ] && [ "$P_ROLE" = MASTER ] && [ "$P_VIP" = yes ] && ha_has_vip; then
    [ "$BOTH" -gt 0 ] || BOTH=$_t
    if [ $(( _t - BOTH )) -ge 6 ] && [ "$BOTH_REP" = 0 ]; then
      ha_log "BOTH NODES ACTIVE: nodes A and B both hold the shared address $(ha_vip_ip) (VRRP between the LAN addresses does not get through); node B gives way"; BOTH_REP=1; fi
    [ "${HA_MODE:-}" = b ] && echo $(( _t + 300 )) > "$VAR/yield-until"
  else
    [ "$BOTH_REP" = 1 ] && ha_log "one active node again"; BOTH=0; BOTH_REP=0
  fi
  # the other node gave the shared address up after both were active: announce it at once (gratuitous ARP), or the
  # WAN side keeps sending to the other node until the next refresh (60 s)
  if [ "$_r" = MASTER ] && [ "$P_ROLE" != MASTER ] && [ "$P_PREV" = MASTER ] && command -v arping >/dev/null 2>&1; then
    ( arping -q -U -c 3 -w 3 -I eth0 "$(ha_vip_ip)" >/dev/null 2>&1 & )
  fi
  P_PREV=$P_ROLE
  # no active node although both answer and both are eligible
  if [ "$_r" != MASTER ] && [ "$P_ROLE" != MASTER ] && [ "$P_CHECK" = ok ] && [ ! -s "$RUN/check-reason" ]; then
    [ "$NONE" -gt 0 ] || NONE=$_t
    if [ $(( _t - NONE )) -ge 20 ] && [ "$NONE_REP" = 0 ]; then ha_log "NO ACTIVE NODE: neither node holds the shared address $(ha_vip_ip) (keepalived: systemctl status keepalived)"; NONE_REP=1; fi
  else NONE=0; NONE_REP=0; fi
  # whose state wins: a node that kept running over a fresh one (installed from scratch), between two of a kind the
  # newer change (node A on a tie); a placeholder certificate never wins
  _rk_me=2; [ -f "$VAR/fresh" ] && _rk_me=1; _rk_pe=2; [ "$P_FRESH" = yes ] && _rk_pe=1
  _rk_mi=$_rk_me; ha_identity_placeholder && _rk_mi=0; _rk_pi=$_rk_pe; [ "$P_IDPH" = yes ] && _rk_pi=0
  # a fresh node holding what the other node holds is part of the pair from now on
  if [ "$_rk_me" = 1 ] && [ "$P_IDPH" != yes ] && [ "$P_IDFP" = "$C_IDFP" ] && [ "$P_SDIG" = "$C_SDIG" ] && ! ha_identity_placeholder; then
    rm -f "$VAR/fresh"; ha_log "node $ME holds the certificate and the settings of the pair"
  fi
  # shared settings: sent by the node whose state wins
  if [ "$P_SDIG" != "$C_SDIG" ]; then
    _v=$(ha_settings_version)
    if [ "$_rk_me" -gt "$_rk_pe" ] || { [ "$_rk_me" = "$_rk_pe" ] && { [ "$_v" -gt "$P_SVER" ] || { [ "$_v" = "$P_SVER" ] && [ "${HA_MODE:-}" = a ]; }; }; }; then
      # once a minute; after a send that did not work (send-settings.err), again after 15 seconds
      _spw=60; [ ! -s "$RUN/send-settings.err" ] || _spw=15
      if [ $(( _t - PUSH_S )) -ge "$_spw" ]; then PUSH_S=$_t; send settings; fi
    fi
    [ "$SDIFF" -gt 0 ] || SDIFF=$_t
    if [ $(( _t - SDIFF )) -ge 600 ] && [ "$SDIFF_REP" = 0 ]; then ha_log "SETTINGS DIFFER between the nodes for 10 minutes (esetlog ha status; esetlog ha sync sends this node's settings)"; SDIFF_REP=1; fi
  else [ "$SDIFF_REP" = 1 ] && ha_log "settings of both nodes the same again"; SDIFF=0; SDIFF_REP=0; fi
  # server certificate: sent by the node whose state wins (never by a placeholder)
  if [ "$P_IDFP" != "$C_IDFP" ]; then
    if [ "$_rk_mi" -gt 0 ] && { [ "$_rk_mi" -gt "$_rk_pi" ] || { [ "$_rk_mi" = "$_rk_pi" ] && { [ "$C_IDVER" -gt "$P_IDVER" ] || { [ "$C_IDVER" = "$P_IDVER" ] && [ "${HA_MODE:-}" = a ]; }; }; }; }; then
      if [ $(( _t - PUSH_I )) -ge 60 ]; then PUSH_I=$_t; send identity; fi
    fi
    [ "$IDIFF" -gt 0 ] || IDIFF=$_t
    if [ $(( _t - IDIFF )) -ge 600 ] && [ "$IDIFF_REP" = 0 ]; then ha_log "CERTIFICATE DIFFERS between the nodes for 10 minutes (esetlog ha status; esetlog ha sync)"; IDIFF_REP=1; fi
  else [ "$IDIFF_REP" = 1 ] && ha_log "certificate of both nodes the same again"; IDIFF=0; IDIFF_REP=0; fi
  # client task types: the active node learns them (only it gets the audit log); sent every 10 minutes when new
  if [ "$_r" = MASTER ] && [ "$P_TASKS" != "$C_TDIG" ] && [ $(( _t - PUSH_T )) -ge 600 ]; then PUSH_T=$_t; send tasks; fi
  # a preferred node (HA_PREFER) gets the role back once both nodes have been updated today
  _d=$(date +%F)
  if [ -n "${HA_PREFER:-}" ] && [ "$HA_PREFER" != "${HA_MODE:-}" ] && [ "$_r" = MASTER ] && [ "$P_ROLE" = BACKUP ] && [ "$P_CHECK" = ok ] && [ "$PREFER_DAY" != "$_d" ]; then
    case "$(ha_upd)" in "done-ok $_d "*)
      case "$P_UPD" in "done-ok $_d "*)
        PREFER_DAY=$_d; "$0" switchover --reason "the preferred node $(printf '%s' "$HA_PREFER" | tr 'ab' 'AB') takes the role back after the updates" >/dev/null 2>&1 || true ;;
      esac ;;
    esac
  fi
}
