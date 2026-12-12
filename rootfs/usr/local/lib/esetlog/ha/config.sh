# shellcheck shell=sh
# ha/config.sh - esetlog-ha: keys, keepalived's and the channel's configuration, placeholder certificate, setup
# Sourced by esetlog-ha (rootfs/usr/local/sbin/esetlog-ha), which reads the configuration and ha.sh first,
# sets ETC, VAR, RUN, AK, ME, OT and VERSION and defines die, now, prepare_dirs and atomic; runs as root
# (POSIX sh).

# --- keys, rendering, placeholder ----------------------------------------------------------------------------
# keys: this node's host key and channel key (made once), and the files of the other node's keys (empty until paired)
keys(){
  prepare_dirs
  [ -s "$ETC/ssh_host_ed25519_key" ] || ssh-keygen -q -t ed25519 -N '' -C "esetlog-ha-${HA_MODE:-x}-host" -f "$ETC/ssh_host_ed25519_key" || die "ssh-keygen failed"
  [ -s "$ETC/peer_ed25519" ] || ssh-keygen -q -t ed25519 -N '' -C "esetlog-ha-${HA_MODE:-x}" -f "$ETC/peer_ed25519" || die "ssh-keygen failed"
  [ -f "$AK" ] || : > "$AK"; chmod 0644 "$AK"; chown root:root "$AK"
  [ -f "$ETC/known_hosts" ] || : > "$ETC/known_hosts"
}
# render: keepalived.conf (checked with keepalived -t first) and the channel's sshd_config from the
# configuration; ESETLOG_HA_RENDER_DIR: both into that directory, nothing installed
render(){
  ha_enabled || return 0
  _lan=${LAN_ADDR%/*}; _prio=100; [ "$HA_MODE" = a ] && _prio=110
  # ESETLOG_HA_RENDER_DIR: both files into one directory, nothing installed (scripts/validate.sh)
  _kd=${ESETLOG_HA_RENDER_DIR:-/etc/keepalived}; _sd=${ESETLOG_HA_RENDER_DIR:-$ETC}
  mkdir -p "$_kd" "$_sd"
  # unicast VRRP between the LAN addresses; the shared address sits on eth0, which is tracked: a node whose WAN link
  # is down gives the address up (eth1 carries VRRP, so its state counts anyway). Both nodes start as BACKUP and a
  # node that comes back does not take the address back (nopreempt); priority only decides when both start at once.
  # init_fail: the health check starts failed, so a node holds the address only after two passed checks; three
  # failures in a row (15 s) give it up
  cat > "$_kd/keepalived.conf.new" <<KA
# rendered by esetlog-ha from /etc/esetlog/config: the HA pair of eset-syslogger, node $HA_MODE
global_defs {
    router_id esetlog-$HA_MODE
    script_user root
    enable_script_security
    vrrp_garp_master_delay 1
    vrrp_garp_master_repeat 3
    vrrp_garp_master_refresh 60
    vrrp_garp_master_refresh_repeat 2
}
vrrp_script esetlog_check {
    script "/usr/local/sbin/esetlog-ha check"
    interval 5
    timeout 4
    fall 3
    rise 2
    init_fail
}
vrrp_instance esetlog {
    state BACKUP
    nopreempt
    interface eth1
    virtual_router_id ${HA_VRID:-65}
    priority $_prio
    advert_int 1
    unicast_src_ip $_lan
    unicast_peer {
        ${HA_PEER:?}
    }
    virtual_ipaddress {
        ${HA_VIP:?} dev eth0
    }
    track_interface {
        eth0
    }
    track_script {
        esetlog_check
    }
    notify "/usr/local/sbin/esetlog-ha notify"
}
KA
  if command -v keepalived >/dev/null 2>&1; then
    keepalived -t -f "$_kd/keepalived.conf.new" >/dev/null 2>&1 || { keepalived -t -f "$_kd/keepalived.conf.new"; rm -f "$_kd/keepalived.conf.new"; die "the keepalived configuration does not validate"; }
  fi
  chmod 0644 "$_kd/keepalived.conf.new"; mv -f "$_kd/keepalived.conf.new" "$_kd/keepalived.conf"
  # the channel: the other node only (firewall), keys only, one command, nothing forwarded
  cat > "$_sd/sshd_config.new" <<SSHD
# rendered by esetlog-ha: the channel of the HA pair (the other node only, keys only, one command)
Port $(ha_port)
ListenAddress $_lan
AddressFamily inet
HostKey $ETC/ssh_host_ed25519_key
PidFile /run/esetlog-peer-sshd.pid
AuthorizedKeysFile $AK
AllowUsers esetlog-peer
PermitRootLogin no
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthenticationMethods publickey
UsePAM no
PermitTTY no
PermitUserRC no
PermitUserEnvironment no
DisableForwarding yes
X11Forwarding no
AllowTcpForwarding no
AllowAgentForwarding no
AllowStreamLocalForwarding no
PermitTunnel no
ForceCommand /usr/local/sbin/esetlog-peer
MaxAuthTries 2
MaxSessions 10
MaxStartups 4:50:10
LoginGraceTime 10
ClientAliveInterval 15
ClientAliveCountMax 3
StrictModes yes
PrintMotd no
SyslogFacility AUTH
LogLevel INFO
SSHD
  chmod 0644 "$_sd/sshd_config.new"; mv -f "$_sd/sshd_config.new" "$_sd/sshd_config"
}
placeholder(){ # node B before its first pairing: a throw-away certificate so that the receiver starts; the node is
  # not eligible until it holds the pair's certificate (identity-placeholder)
  T=/etc/esetlog/tls; mkdir -p "$T"
  [ -s "$T/server.crt" ] && [ -s "$T/server.key" ] && return 0
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$T/server.key" -out "$T/server.crt" -days 30 \
    -subj "/CN=eset-syslogger HA placeholder/O=eset-syslogger" >/dev/null 2>&1 || die "placeholder certificate failed"
  cp "$T/server.crt" "$T/ca.pem"
  chown root:esetlog "$T" "$T/server.key" "$T/server.crt" "$T/ca.pem" 2>/dev/null || true
  chmod 0750 "$T"; chmod 0640 "$T/server.key" "$T/server.crt" "$T/ca.pem"
  mkdir -p "$VAR"; touch "$VAR/identity-placeholder"; rm -f "$VAR/identity-ok"
}

setup(){ # setup [--firstboot]
  ha_enabled || die "HA_MODE is not set"
  _fb=no; [ "${1:-}" = --firstboot ] && _fb=yes
  # channel user: its only command is esetlog-peer (sshd ForceCommand); no password, but not locked: sshd without
  # PAM refuses a locked account even with a valid key
  getent passwd esetlog-peer >/dev/null 2>&1 || adduser --system --group --home "$VAR" --no-create-home --shell /bin/sh esetlog-peer >/dev/null 2>&1 || die "cannot create the user esetlog-peer"
  usermod -p '*' esetlog-peer 2>/dev/null || true
  prepare_dirs
  if ! command -v keepalived >/dev/null 2>&1 || ! command -v arping >/dev/null 2>&1; then
    if [ "$_fb" = yes ]; then
      DEBIAN_FRONTEND=noninteractive apt-get -y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold install keepalived iputils-arping || die "keepalived could not be installed"
    else
      # shellcheck disable=SC2086
      /usr/local/sbin/esetlog-open-mirrors 1 ${APT_MIRRORS:-deb.debian.org security.debian.org} >/dev/null || die "cannot resolve the Debian mirrors (DNS)"
      apt-get -q -o APT::Update::Error-Mode=any update >/dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get -y -q install keepalived iputils-arping >/dev/null 2>&1; _rc=$?
      /usr/local/sbin/esetlog-open-mirrors --close
      [ "$_rc" -eq 0 ] || die "keepalived could not be installed"
    fi
  fi
  keys
  # a node installed from scratch stays fresh until it holds the other node's certificate and settings; a node that
  # kept running wins over a fresh one, two fresh nodes take node A's (docs/HA.md, "Installation")
  [ "$_fb" = no ] || touch "$VAR/fresh"
  if [ "$HA_MODE" = a ]; then
    [ -s /etc/esetlog/tls/server.crt ] || die "node a needs the certificate of the pair (/etc/esetlog/tls)"
    touch "$VAR/identity-ok"; rm -f "$VAR/identity-placeholder"; [ -s "$VAR/settings.version" ] || now > "$VAR/settings.version"
    if [ "$_fb" = yes ]; then
      # the installer's certificate and settings: version 0 (any later change on a node is newer)
      echo 0 > "$VAR/settings.version"
      printf '0 %s\n' "$(sha256sum /etc/esetlog/tls/server.crt | cut -c1-64)" > "$VAR/identity.version"
    fi
  elif [ ! -f "$VAR/identity-ok" ]; then
    # node B presents the pair's certificate only after node A sent it; what it has until then never wins
    if [ -s /etc/esetlog/tls/server.crt ]; then touch "$VAR/identity-placeholder"; else placeholder; fi
    [ -s "$VAR/settings.version" ] || echo 0 > "$VAR/settings.version"
  fi
  render
  systemctl daemon-reload
  systemctl enable esetlog-peer-sshd.service esetlog-ha.service keepalived.service >/dev/null 2>&1
  ha_paired || systemctl enable esetlog-ha-pair.service >/dev/null 2>&1
  if [ "$_fb" = no ]; then
    systemctl restart esetlog-peer-sshd.service esetlog-ha.service; systemctl restart keepalived.service
    ha_paired || systemctl restart esetlog-ha-pair.service
  fi
  ha_log "node $ME of the HA pair set up (node $OT at $HA_PEER, shared address $HA_VIP)"
}
