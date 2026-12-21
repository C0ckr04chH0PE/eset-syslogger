# shellcheck shell=sh
# ha/pairing.sh - esetlog-ha: pairing (the channel keys, exchanged over TLS keyed by the pairing password)
# Sourced by esetlog-ha (rootfs/usr/local/sbin/esetlog-ha), which reads the configuration and ha.sh first,
# sets ETC, VAR, RUN, AK, ME, OT and VERSION and defines die, now, prepare_dirs and atomic; runs as root
# (POSIX sh).

# --- pairing --------------------------------------------------------------------------------------------------
psk(){ # the TLS key of the pairing: PBKDF2 of the pairing password (the password stays on this machine)
  printf '%s\n' "$HA_PAIR_PASSWORD" | openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -md sha256 -S 657365746c676861 -P -pass stdin 2>/dev/null | sed -n 's/^key=//p'; }
# hello_payload: what this node tells the other one when pairing: node, addresses, port,
# version and its public keys
hello_payload(){
  printf 'node=%s\nlan=%s\nwan=%s\nport=%s\nversion=%s\nhost=%s\nclient=%s\n' "$HA_MODE" "${LAN_ADDR%/*}" "${WAN_ADDR%/*}" "$(ha_port)" "$VERSION" \
    "$(cut -d' ' -f1,2 "$ETC/ssh_host_ed25519_key.pub")" "$(cut -d' ' -f1,2 "$ETC/peer_ed25519.pub")"; }
fetch_hello(){ # print the other node's payload (the body of its answer); nothing when the TLS handshake fails (other
  # password). The connection stays open after the request until the server has sent the file and closed it
  printf 'GET /hello HTTP/1.0\r\n\r\n' | timeout 15 openssl s_client -quiet -connect "$HA_PEER:$(ha_pair_port)" -psk "$PSK" -psk_identity esetlog-ha \
    -tls1_2 -cipher PSK-AES256-GCM-SHA384 2>/dev/null | tr -d '\r' | sed '1,/^$/d'
}
# pv <payload> <key>: the value of <key> in a pairing payload
pv(){ printf '%s\n' "$1" | sed -n "s/^$2=//p" | head -n 1; }
install_peer(){ # install_peer <payload>
  _n=$(pv "$1" node); _l=$(pv "$1" lan); _w=$(pv "$1" wan); _p=$(pv "$1" port); _v=$(pv "$1" version); _h=$(pv "$1" host); _c=$(pv "$1" client)
  [ "$_n" = "$(ha_other)" ] || { ha_log "pairing: the answer from $HA_PEER names node '$_n', expected $(ha_other)"; return 1; }
  [ "$_l" = "$HA_PEER" ] || { ha_log "pairing: node $OT reports LAN address $_l, configured $HA_PEER"; return 1; }
  [ "$_p" = "$(ha_port)" ] || { ha_log "pairing: node $OT uses channel port $_p, this node $(ha_port)"; return 1; }
  printf '%s\n' "$_w" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$' || return 1
  printf '%s\n' "$_h" | grep -Eq '^ssh-ed25519 [A-Za-z0-9+/]{60,80}=*$' || return 1
  printf '%s\n' "$_c" | grep -Eq '^ssh-ed25519 [A-Za-z0-9+/]{60,80}=*$' || return 1
  printf 'restrict,command="/usr/local/sbin/esetlog-peer",from="%s" %s esetlog-ha-%s\n' "$HA_PEER" "$_c" "$_n" | atomic "$AK" 0644 root
  printf '[%s]:%s %s\n' "$HA_PEER" "$(ha_port)" "$_h" | atomic "$ETC/known_hosts" 0644 root
  printf "PEER_NODE='%s'\nPEER_LAN='%s'\nPEER_WAN='%s'\nPEER_VERSION='%s'\n" "$_n" "$_l" "$_w" "$_v" | atomic "$ETC/peer.env" 0644 root
  touch "$VAR/keys-exchanged"
  ha_log "pairing: channel keys exchanged with node $OT ($HA_PEER, version $_v)"
}
# pair: until paired, serve this node's payload and fetch the other node's over TLS keyed by the
# pairing password, install its keys; paired once its daemon answers on the channel (the pairing
# password is then removed)
pair(){
  ha_enabled || exit 0
  ha_paired && { echo "already paired"; exit 0; }
  [ -n "${HA_PAIR_PASSWORD:-}" ] || { ha_log "pairing: no pairing password in the configuration (esetlog ha pair asks for it)"; exit 1; }
  # the other node's state is JSON: without jq the keys would be exchanged and the two never count as paired. Said
  # once and left (the restart that follows the update window's installation of jq starts the pairing again)
  if ! command -v jq >/dev/null 2>&1; then
    mkdir -p "$RUN"; echo "not started: jq is not installed (esetlog doctor)" > "$RUN/pair-status"
    ha_log "pairing: NOT started: jq is not installed, the pair cannot work without it (esetlog doctor names what installs it)"; exit 0
  fi
  keys; prepare_dirs
  PSK=$(psk); [ ${#PSK} -eq 64 ] || die "cannot derive the pairing key"
  W="$RUN/pair-www"; rm -rf "$W"; mkdir -p "$W"; chmod 0700 "$W"
  hello_payload > "$W/hello"
  echo "waiting for node $OT at $HA_PEER (pairing port $(ha_pair_port))" > "$RUN/pair-status"
  ha_log "pairing: waiting for node $OT at $HA_PEER (pairing port $(ha_pair_port), same pairing password on both nodes)"
  SPID=""
  # serve: the pairing server (openssl s_server with the key of the password) in the background (SPID)
  serve(){ ( cd "$W" && exec openssl s_server -quiet -WWW -accept "${LAN_ADDR%/*}:$(ha_pair_port)" -nocert -psk "$PSK" -psk_identity esetlog-ha \
             -tls1_2 -cipher PSK-AES256-GCM-SHA384 -no_ticket >/dev/null 2>&1 ) & SPID=$!; }
  trap '[ -z "$SPID" ] || kill "$SPID" 2>/dev/null; rm -rf "$W"' EXIT
  trap 'exit 0' INT TERM
  serve; _tries=0
  while :; do
    if [ ! -f "$VAR/keys-exchanged" ]; then
      _p=$(fetch_hello)
      if [ -n "$_p" ]; then install_peer "$_p" || true
      else _tries=$((_tries + 1)); [ $((_tries % 60)) -eq 0 ] && ha_log "pairing: still no answer from node $OT at $HA_PEER:$(ha_pair_port) (is it installed, is the pairing password the same?)"; fi
    fi
    if [ -f "$VAR/keys-exchanged" ] && _s=$(ha_peer_state) && [ "$(printf '%s' "$_s" | jq -r '.node' 2>/dev/null)" = "$(ha_other)" ]; then
      touch "$VAR/paired"; rm -f "$RUN/pair-status"
      sed -i "s/^HA_PAIR_PASSWORD=.*/HA_PAIR_PASSWORD=''/" /etc/esetlog/config
      ha_log "PAIRED: node $ME and node $OT ($HA_PEER) form the HA pair; the pairing password is removed from the configuration"
      ha_request hello >/dev/null 2>&1 || true
      exit 0
    fi
    kill -0 "$SPID" 2>/dev/null || serve
    sleep 5
  done
}
# unpair: forget the other node's keys and state (esetlog ha pair pairs again)
unpair(){
  rm -f "$VAR/paired" "$VAR/keys-exchanged" "$ETC/peer.env" "$RUN/peer.json"
  : > "$AK"; : > "$ETC/known_hosts"
  ha_log "unpaired: the keys of node $OT are removed (esetlog ha pair pairs again)"
}
