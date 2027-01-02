# shellcheck shell=sh
# ha/health.sh - esetlog-ha: the health check keepalived runs and the role changes keepalived reports
# Sourced by esetlog-ha (rootfs/usr/local/sbin/esetlog-ha), which reads the configuration and ha.sh first,
# sets ETC, VAR, RUN, AK, ME, OT and VERSION and defines die, now, prepare_dirs and atomic; runs as root
# (POSIX sh).

# --- health check and role changes (keepalived) ---------------------------------------------------------------
agent_status(){ # connected when the agent's state file or its connection to a node (as ss shows it) says so; the
  # state file's word otherwise (its name began with ossec- before Wazuh 4.2). The file keeps its last word after a
  # power cut, a failed start or a stop: it counts only while the agent's unit is active
  _as=""
  if [ "$(systemctl is-active wazuh-agent 2>/dev/null)" = active ]; then
    _as=$(awk -F"'" '/^status=/{print $2}' /var/ossec/var/run/wazuh-agentd.state \
      /var/ossec/var/run/ossec-agentd.state 2>/dev/null | head -n 1)
  fi
  if [ "$_as" = connected ] || ss -Htn state established '( dport = :1514 )' 2>/dev/null | grep -q .; then echo connected; else echo "${_as:-disconnected}"; fi
}
# check: keepalived's health check: exit 0 when this node may hold the shared address, else exit 1
# with the reason in check-reason
check(){
  _why=""
  if [ -f "$VAR/hold" ]; then _why="held as standby (esetlog ha hold off)"
  elif [ ! -f "$VAR/identity-ok" ] || ha_identity_placeholder; then
    if [ "${HA_MODE:-}" = b ]; then _why="no certificate of the pair yet (it comes from node A after the pairing)"; else _why="the certificate of the pair is not set up yet"; fi
  elif ! ss -Hltn 'sport = :6514' 2>/dev/null | grep -q .; then _why="the receiver does not listen on 6514"
  # listening but no TLS handshake: hung, or broken TLS material. The chain is not verified here: an expired
  # certificate is the same on both nodes and must not leave the pair without an active node
  elif ! timeout 2 openssl s_client -connect 127.0.0.1:6514 </dev/null 2>&1 | grep -q '^New, TLS'; then _why="the receiver does not complete a TLS handshake on 6514"
  elif ! nft list set inet filter eset_src >/dev/null 2>&1; then _why="the firewall ruleset is not loaded"
  elif [ -n "$(cat "$VAR/yield-until" 2>/dev/null)" ] && [ "$(now)" -lt "$(cat "$VAR/yield-until")" ]; then _why="gives way after both nodes were active"
  fi
  # agent without a manager for 5 minutes: give way, but only to a node that can take the address (standby, healthy)
  if [ -z "$_why" ] && [ -s "$RUN/agent-down-since" ] && [ $(( $(now) - $(cat "$RUN/agent-down-since") )) -ge 300 ] && ha_peer_fresh 15 &&
     [ "$(ha_peer agent)" = connected ] && [ "$(ha_peer role)" = BACKUP ] && [ "$(ha_peer check)" = ok ]; then
    _why="its Wazuh agent has had no manager for 5 minutes, the agent of node $OT has one"
  fi
  # node B gives way when the shared address also answers from another machine on the WAN side (both nodes active)
  if [ -z "$_why" ] && [ "${HA_MODE:-}" = b ] && [ "$(ha_role)" = MASTER ] && command -v arping >/dev/null 2>&1; then
    if ! arping -D -q -c 2 -w 2 -I eth0 "$(ha_vip_ip)" >/dev/null 2>&1; then
      _why="the shared address also answers from another machine"; echo $(( $(now) + 300 )) > "$VAR/yield-until"; fi
  fi
  # ... and does not take it while it answers from there and node A is silent on the channel (the LAN between the
  # nodes cut: no VRRP either, and node A would announce the address again only at its next refresh). A node A that
  # failed stops answering, and node B takes over; before the first contact (no peer.json) node B does not look
  if [ -z "$_why" ] && [ "${HA_MODE:-}" = b ] && [ "$(ha_role)" != MASTER ] && [ -s "$RUN/peer.json" ] &&
     ! ha_peer_fresh 15 && command -v arping >/dev/null 2>&1 &&
     ! arping -D -q -c 2 -w 2 -I eth0 "$(ha_vip_ip)" >/dev/null 2>&1; then
    _why="the shared address answers from another machine and node $OT does not answer on the channel"; fi
  if [ -n "$_why" ]; then printf '%s\n' "$_why" > "$RUN/check-reason.new" 2>/dev/null && mv -f "$RUN/check-reason.new" "$RUN/check-reason"; return 1; fi
  rm -f "$RUN/check-reason"; return 0
}
notify(){ # notify <INSTANCE|GROUP> <name> <MASTER|BACKUP|FAULT|STOP> <priority>
  _st="${3:-}"; prepare_dirs; _prev=$(ha_role); _t=$(now)
  # publish the previous role too: it lets the other node tell a takeover (this node was active) from a start
  printf '%s\n' "$_prev" > "$RUN/role-prev"
  printf '%s\n' "$_st" > "$RUN/role.new" && mv -f "$RUN/role.new" "$RUN/role"; echo "$_t" > "$RUN/role-since"
  publish 2>/dev/null || true                     # the other node sees the new role at once
  _vip=$(ha_vip_ip)
  case "$_st" in
    MASTER)
      # a takeover is a change of the active node: the other node held the address when last heard, or left the
      # active role a moment ago; becoming active while it starts (or with no other node around) is not one. Fetch
      # its state once more: it publishes a new role at once, and a node that is down does not answer
      _pr0=$(ha_peer role); _fr=no
      if ha_paired; then
        sleep 1; _o=$(ha_peer_state 3)
        # a state published before this change may not show the other node's change yet (it publishes every 2 s):
        # fetch again after its next publication
        if [ -n "$_o" ] && [ "$(printf '%s' "$_o" | jq -r '.t // 0' 2>/dev/null)" -lt "$_t" ] 2>/dev/null; then
          sleep 2; _o2=$(ha_peer_state 3); [ -z "$_o2" ] || _o=$_o2; fi
        if [ -n "$_o" ] && peer_state_ok "$_o"; then printf '%s\n' "$_o" | atomic "$RUN/peer.json" 0640 root; _fr=yes; fi
      fi
      _pa=$(ha_peer_age); _pr=$(ha_peer role); _ps=$(ha_peer since); case "$_ps" in ''|*[!0-9]*) _ps=0 ;; esac
      if [ -f "$RUN/takeover-planned" ] && [ $(( _t - $(stat -c %Y "$RUN/takeover-planned") )) -le 180 ]; then
        _m="role ACTIVE: planned switchover, node $OT handed over the shared address $_vip"; rm -f "$RUN/takeover-planned"
      elif [ "$_pa" -le 60 ] && { [ "$_pr0" = MASTER ] || [ "$_pr" = MASTER ] || { [ "$(ha_peer prev)" = MASTER ] && [ $(( _t - _ps )) -le 60 ]; }; }; then
        if [ "$_fr" = no ]; then _r="node $OT stopped answering"
        else
          case "$_pr" in
            FAULT)
              # FAULT with a passing health check: a link keepalived tracks is down
              case "$(ha_peer check):$(ha_peer wan)" in
                ok:0) _r="the WAN interface of node $OT is down" ;;
                ok:*|:*) _r="node $OT is not eligible: its LAN link is down or keepalived reports a fault" ;;
                *) _r="node $OT failed its health check: $(ha_peer check)" ;;
              esac ;;
            STOP) _r="keepalived on node $OT stopped" ;;
            BACKUP) _r="node $OT gave the role up" ;;
            MASTER) _r="node $OT still holds the shared address: VRRP between the nodes does not get through" ;;
            *) _r="node $OT left the role ($_pr)" ;;
          esac
        fi
        _m="TAKEOVER: role ACTIVE, node $ME took over the shared address $_vip ($_r)"
      else _m="role ACTIVE: node $ME holds the shared address $_vip (no other node held it)"; fi ;;
    BACKUP)
      # a planned switchover stops keepalived here (priority 0 hands the address over at once) and starts it again:
      # the node comes back from STOP as standby
      _pl=no; [ -f "$RUN/switchover-out" ] && [ $(( _t - $(stat -c %Y "$RUN/switchover-out") )) -le 180 ] && _pl=yes
      rm -f "$RUN/switchover-out"
      if [ "$_pl" = yes ]; then _m="role standby: handed the shared address over to node $OT (planned)"
      elif [ "$_prev" = MASTER ]; then _m="GAVE UP the active role: the shared address went to node $OT"
      else _m="role standby (node $OT holds the shared address or is starting)"; fi ;;
    FAULT)
      # init_fail: keepalived starts in FAULT, with no reason until the check has run; that is a start, not a finding
      if [ -f "$VAR/hold" ]; then _m="role held as standby (maintenance: esetlog ha hold off ends it)"
      elif [ "$_prev" = UNKNOWN ] || [ "$_prev" = STOP ]; then _m="starting: the health check decides when this node is eligible ($(cat "$RUN/check-reason" 2>/dev/null || echo "not run yet"))"
      elif [ -s "$RUN/check-reason" ]; then _m="NOT ELIGIBLE for the shared address: $(cat "$RUN/check-reason")"
      elif [ "$(cat /sys/class/net/eth0/carrier 2>/dev/null)" != 1 ]; then _m="NOT ELIGIBLE for the shared address: the WAN interface is down"
      elif [ "$(cat /sys/class/net/eth1/carrier 2>/dev/null)" != 1 ]; then _m="NOT ELIGIBLE for the shared address: the LAN interface is down"
      else _m="NOT ELIGIBLE for the shared address: keepalived reports a fault (systemctl status keepalived)"; fi ;;
    STOP)
      if [ -f "$RUN/switchover-out" ] && [ $(( _t - $(stat -c %Y "$RUN/switchover-out") )) -le 60 ]; then
        _m="planned switchover: keepalived restarts on node $ME, node $OT takes the shared address"
      else _m="keepalived stopped: this node holds no role"; fi ;;
    *) _m="role $_st" ;;
  esac
  ha_log "$_m"
  # the console follows the role, but not during the first start: its notice and steps stay on the screen until its
  # restart (keepalived starts while the first start installs it; a failed one keeps its FIRST BOOT FAILED screen)
  [ ! -f /etc/esetlog/state/firstboot.done ] || ( /usr/local/sbin/esetlog-banner >/dev/null 2>&1 & ) 2>/dev/null
  return 0
}
