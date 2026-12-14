# shellcheck shell=sh
# ha/control.sh - esetlog-ha: planned switchover, hold and the status
# Sourced by esetlog-ha (rootfs/usr/local/sbin/esetlog-ha), which reads the configuration and ha.sh first,
# sets ETC, VAR, RUN, AK, ME, OT and VERSION and defines die, now, prepare_dirs and atomic; runs as root
# (POSIX sh).

# --- planned switchover and hold -------------------------------------------------------------------------------
switchover(){ # switchover [--force] [--wait <seconds>] [--reason <text>]
  _force=no; _why="requested by the administrator"; _wait=0
  while [ $# -gt 0 ]; do
    case "$1" in --force) _force=yes ;; --wait) shift; _wait="${1:-0}" ;; --reason) shift; _why="${1:-}" ;; esac; shift; done
  case "$_wait" in ''|*[!0-9]*) _wait=0 ;; esac
  [ "$(ha_role)" = MASTER ] || die "node $ME is not the active node (role $(ha_role_word "$(ha_role)"))"
  # the other node has to be standby and healthy, and to accept. One look can meet it at a bad moment (it has just
  # restarted, one of its checks took too long): with --wait it is asked again every 5 s for that long, as the
  # update window does before it gives up
  _n=0
  while :; do
    _s=$(ha_peer_state) || _s=""
    _pr=$(printf '%s' "$_s" | jq -r '.role // empty' 2>/dev/null); _pc=$(printf '%s' "$_s" | jq -r '.check // empty' 2>/dev/null)
    if [ "$_force" = no ] && { [ "$_pr" != BACKUP ] || [ "$_pc" != ok ]; }; then
      _e="node $OT is not ready to take over (role: ${_pr:-no answer}, health: ${_pc:-?})"; _h="; --force hands over anyway"
    else
      _a=$(ha_request switchover); case "$_a" in OK*) break ;; esac
      [ "$_force" = no ] || break
      _e="node $OT did not accept the switchover: $_a"; _h=""
    fi
    [ $((_n * 5)) -lt "$_wait" ] || die "$_e$_h"
    [ "$_n" -gt 0 ] || echo "$_e: asked again for up to $_wait s"
    _n=$((_n + 1)); sleep 5
  done
  ha_log "planned switchover: node $ME hands the shared address $(ha_vip_ip) to node $OT ($_why)"
  touch "$RUN/switchover-out"
  systemctl stop keepalived
  _n=0; _ok=no
  while [ "$_n" -lt 15 ]; do
    sleep 1; _n=$((_n + 1))
    [ "$(ha_peer_state | jq -r '.role // empty' 2>/dev/null)" = MASTER ] && { _ok=yes; break; }
  done
  systemctl start keepalived
  if [ "$_ok" = yes ]; then echo "node $OT holds the shared address now; node $ME is standby"; return 0; fi
  ha_log "SWITCHOVER FAILED: node $OT did not take the shared address within 15 s; node $ME takes it back"
  rm -f "$RUN/switchover-out"; return 1
}
# hold on|off: keep this node standby for maintenance (the active node hands over first), or make it
# eligible again
hold(){
  case "${1:-}" in
    on) # switchover in a subshell, as its checks exit; set the hold only once the address is handed over
        if [ "$(ha_role)" = MASTER ]; then
          ( switchover --reason "node $ME held as standby for maintenance" ) || die "switchover failed: hold not set"; fi
        touch "$VAR/hold"
        ha_log "node $ME held as standby (maintenance) until: esetlog ha hold off"; echo "node $ME stays standby until: esetlog ha hold off" ;;
    off) rm -f "$VAR/hold"; ha_log "node $ME eligible again (hold ended)"; echo "node $ME is eligible again" ;;
    *) die "usage: esetlog ha hold on|off" ;;
  esac
}

# status: the pair as this node sees it: roles, health check, the other node, settings, certificate,
# updates and the last events
status(){
  ha_enabled || { echo "single appliance (no HA pair)"; return 0; }
  echo "node $ME of an HA pair; node $OT at ${HA_PEER:-?}, shared address ${HA_VIP:-?} on eth0, channel port $(ha_port)"
  if ! ha_paired; then echo "NOT PAIRED: $(cat "$RUN/pair-status" 2>/dev/null || echo "esetlog-ha-pair.service: systemctl status esetlog-ha-pair")"; fi
  _r=$(ha_role); _s=$(ha_role_since)
  echo "role: $(ha_role_show "$_r")${_s:+ since $(date -d "@$_s" '+%F %T' 2>/dev/null)}; shared address on this node: $(ha_has_vip && echo yes || echo no); keepalived: $(systemctl is-active keepalived 2>/dev/null)"
  if check; then echo "health check: passed (eligible for the shared address)"; else echo "health check: FAILED: $(cat "$RUN/check-reason" 2>/dev/null)"; fi
  [ ! -f "$VAR/hold" ] || echo "HELD as standby (esetlog ha hold off)"
  if ha_paired; then
    if ha_peer_fresh 15; then
      echo "node $OT: role $(ha_role_show "$(ha_peer role)"), health $(ha_peer check), Wazuh agent $(ha_peer agent), version $(ha_peer version), last contact $(ha_peer_age) s ago"
    else echo "node $OT: NO ANSWER on the channel for $(ha_peer_age) s"; fi
    echo "settings: this node $(ha_settings_digest) (version $(ha_settings_version)), node $OT $(ha_peer sdig) (version $(ha_peer sver))"
    echo "certificate: this node $(ha_identity_fp)$(ha_identity_placeholder && echo ' (placeholder)'), node $OT $(ha_peer idfp)"
    # the state of the last update window (its time left out); a node that had none yet has no state file at all
    _u=$(ha_upd | cut -d' ' -f1-2,4-); _pu=$(ha_peer upd | cut -d' ' -f1-2,4-)
    echo "updates: this node ${_u:-none yet}; node $OT ${_pu:-none yet}"
  fi
  echo "last events of the pair ($ESETLOG_HA_LOG):"; tail -n 5 "$ESETLOG_HA_LOG" 2>/dev/null | sed 's/^/  /'
}
