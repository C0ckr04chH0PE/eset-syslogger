# shellcheck shell=sh
# nodes.sh - helpers for the Wazuh server nodes (docs/DESIGN.md, "Several Wazuh nodes"), shared by esetlog,
# esetlog-firstboot, esetlog-agent-prestart and esetlog-smoke; source it with ". /usr/local/lib/esetlog/nodes.sh".
# WAZUH_MANAGER: one IPv4 address, or the nodes of one Wazuh cluster separated by spaces in the order the agent tries
# them; the agent reports to one node at a time and moves to the next when that node stops answering.

# node_ip2int <IPv4 address>: the address as a 32-bit number
node_ip2int(){ printf '%s\n' "$1" | { IFS=. read -r _a _b _c _d; echo $(( (_a << 24) + (_b << 16) + (_c << 8) + _d )); }; }

node_on_lan(){ # node_on_lan <ip> <address/prefix>: the address lies inside the prefix (reached without a gateway)
  _np=${2#*/}; _nm=$(( (0xFFFFFFFF << (32 - _np)) & 0xFFFFFFFF ))
  [ $(( $(node_ip2int "$1") & _nm )) -eq $(( $(node_ip2int "${2%/*}") & _nm )) ]
}

nodes_off_lan(){ # nodes_off_lan "<nodes>" <address/prefix>: print the nodes reached through the LAN-side gateway
  for _n in $1; do node_on_lan "$_n" "$2" || printf '%s ' "$_n"; done
}

nodes_count(){ # nodes_count "<nodes>"
  # shellcheck disable=SC2086
  set -- $1; echo $#
}

NODES_MAX=5                               # as many nodes as the installer asks for
nodes_check(){ # nodes_check "<nodes>" <LAN address/prefix> [WAN address/prefix]: 0 when the addresses can be the
  # Wazuh nodes of an appliance with these interfaces, else print the reason and return 1. The installer's rules: 1 to
  # NODES_MAX nodes, none twice, none of the appliance's own addresses, none in the WAN subnet (nodes are reached
  # through the LAN interface only), not the network or broadcast address of the LAN subnet.
  _seen=" "; _c=0; _w=${3:-}; _lp=${2#*/}; _lh=$(( ~((0xFFFFFFFF << (32 - _lp)) & 0xFFFFFFFF) & 0xFFFFFFFF ))
  for _k in $1; do
    _c=$(( _c + 1 ))
    case "$_seen" in *" $_k "*) echo "node $_k is listed twice"; return 1 ;; esac; _seen="$_seen$_k "
    if [ "$_k" = "${2%/*}" ] || [ "$_k" = "${_w%/*}" ]; then echo "$_k is an address of this appliance"; return 1; fi
    if [ -n "$_w" ] && node_on_lan "$_k" "$_w"; then
      echo "$_k lies in the WAN subnet: Wazuh nodes are reached through the LAN interface only"; return 1
    fi
    if node_on_lan "$_k" "$2"; then
      _kh=$(( $(node_ip2int "$_k") & _lh ))
      if [ "$_kh" -eq 0 ] || [ "$_kh" -eq "$_lh" ]; then echo "$_k is the network or broadcast address of the LAN subnet"; return 1; fi
    fi
  done
  [ "$_c" -ge 1 ] || { echo "no node given"; return 1; }
  [ "$_c" -le "$NODES_MAX" ] || { echo "$_c nodes given: at most $NODES_MAX (the nodes of one cluster)"; return 1; }
}

node_answers(){ # node_answers <ip>: the node accepts a connection on 1514/tcp (agent traffic) within 3 seconds
  timeout 3 bash -c "exec 3<>/dev/tcp/$1/1514" 2>/dev/null
}

nodes_live_first(){ # nodes_live_first "<nodes>": the nodes that answer right now, in their order, then the others
  _live=""; _dead=""
  for _n in $1; do if node_answers "$_n"; then _live="$_live $_n"; else _dead="$_dead $_n"; fi; done
  # shellcheck disable=SC2086
  echo $_live $_dead
}

nodes_same_set(){ # nodes_same_set "<nodes>" "<nodes>": the same addresses, in whatever order
  # shellcheck disable=SC2086
  [ "$(printf '%s\n' $1 | sort)" = "$(printf '%s\n' $2 | sort)" ]
}

# how long the agent stays with a node that stopped answering: NODE_MAX_RETRIES attempts NODE_RETRY_INTERVAL seconds
# apart, one attempt to enroll there again, then the next node (Wazuh defaults: 5 and 10). An attempt at a host that
# is down lasts the kernel's connect timeout, about 19 s with sysctl.d/91-connect-timeout.conf: the next node is
# tried about 90 s after a node went down (with Wazuh and kernel defaults: about 15 minutes).
NODE_MAX_RETRIES=3
NODE_RETRY_INTERVAL=10

agent_server_blocks(){ # agent_server_blocks "<nodes>": one <server> block per node, in the order of the list
  for _n in $1; do
    printf '    <server>\n      <address>%s</address>\n      <port>1514</port>\n      <protocol>tcp</protocol>\n' "$_n"
    printf '      <max_retries>%s</max_retries>\n      <retry_interval>%s</retry_interval>\n    </server>\n' "$NODE_MAX_RETRIES" "$NODE_RETRY_INTERVAL"
  done
}

agent_set_servers(){ # agent_set_servers <ossec.conf> "<nodes>": replaces every <server> block of the file by the list
  _af="$1"; _ab=$(agent_server_blocks "$2"); [ -n "$_ab" ] || return 1
  ESETLOG_BLOCKS="$_ab" awk '
    /^[[:space:]]*<server>[[:space:]]*$/ { if (!done) { print ENVIRON["ESETLOG_BLOCKS"]; done = 1 }; skip = 1; next }
    skip { if ($0 ~ /<\/server>/) skip = 0; next }
    { print }
    END { exit done ? 0 : 1 }' "$_af" > "$_af.new" || { rm -f "$_af.new"; return 1; }
  chown --reference="$_af" "$_af.new" 2>/dev/null; chmod --reference="$_af" "$_af.new" 2>/dev/null
  mv -f "$_af.new" "$_af"
}

agent_conf_nodes(){ # agent_conf_nodes [ossec.conf]: the addresses of the <server> blocks, in their order
  sed -n 's|.*<address>\(.*\)</address>.*|\1|p' "${1:-/var/ossec/etc/ossec.conf}" 2>/dev/null | tr '\n' ' ' | sed 's/ $//'
}

agent_active_node(){ # the node the agent holds its connection to right now (prints nothing when there is none)
  ss -Htn state established '( dport = :1514 )' 2>/dev/null | awk '{ sub(/:[0-9]+$/, "", $NF); print $NF; exit }'
}
