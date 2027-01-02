#!/usr/bin/env bash
# tests/ha/run.sh - characterization of the HA pair's tool (esetlog-ha): its commands on node A, node B and a single
# appliance, and changes of shared settings made with esetlog on a node of the pair (they go to the other node at
# once), each run from the same state in a throwaway container, with stand-ins for keepalived, systemd, the
# network, the other node (the channel: ssh) and the pauses (sleep: the daemon ends after one round). The transcript
# (exit code, output, what changed in the files of the pair, which stand-ins were called and how) must equal
# tests/ha/golden.txt: a change in the tool's behaviour shows up here. An intended change writes the file anew:
# GOLDEN=write bash tests/ha/run.sh (review the difference before committing it). The pairing itself (TLS with the
# key of the pairing password) and keepalived's own decisions are tested on two machines (docs/RELEASING.md).
#   docker run --rm -v "$PWD:/src:ro" debian:trixie bash -c 'apt-get update -qq && apt-get install -y -qq jq \
#     openssl procps >/dev/null && bash /src/tests/ha/run.sh'
set -uo pipefail
SRC="$(cd "$(dirname "$0")/../.." && pwd)"
[ "$(id -u)" = 0 ] || { echo "run as root, in a throwaway container"; exit 2; }
[ -f /.dockerenv ] || [ "${CI:-}" = true ] || { echo "refused: this test installs the appliance's files; run it in a throwaway container"; exit 2; }
for c in jq openssl setpriv runuser getent pgrep tar; do command -v "$c" >/dev/null || { echo "missing: $c"; exit 2; }; done
STUB=/tmp/ha-stubs; SIM=/tmp/ha-sim; CALLS=/tmp/ha-calls.log; BASE=/tmp/ha-base; WAS=/tmp/ha-was; OUT=/tmp/ha-transcript.txt
GOLD="$SRC/tests/ha/golden.txt"
E=/etc/esetlog/ha; V=/var/lib/esetlog/ha; R=/run/esetlog/ha
# what a command may change: compared before and after each command
WATCH="etc/esetlog var/lib/esetlog/ha run/esetlog/ha etc/keepalived etc/ssh/esetlog-peer.authorized_keys var/lib/esetlog-tasks
etc/systemd/network var/log/esetlog/ha.log var/log/esetlog/update.log home/sysadmin/.ssh"
SLEEP=/usr/bin/sleep   # the test's own pauses: sleep itself is a stand-in for the tool

# --- the appliance: its files, accounts and the files every node keeps --------------------------------------------------
cp -a "$SRC/rootfs/." /
getent group esetlog >/dev/null || groupadd -r esetlog
getent passwd esetlog >/dev/null || useradd -r -g esetlog -d /var/lib/esetlog-tasks -s /usr/sbin/nologin esetlog
getent group wazuh >/dev/null || groupadd -r wazuh
getent passwd sysadmin >/dev/null || useradd -m -s /bin/bash sysadmin
# the channel's account, as esetlog-ha setup makes it
getent passwd esetlog-peer >/dev/null || useradd -r -U -d "$V" -M -s /bin/sh esetlog-peer
mkdir -p /var/log/eset /var/log/esetlog /var/lib/esetlog /var/lib/esetlog-tasks /run/esetlog /etc/esetlog/tls /var/ossec/etc \
  /var/ossec/var/run /home/sysadmin/.ssh /etc/systemd/network /etc/ssh
echo "0.0.0-test" > /etc/esetlog/version
printf 'enroll-password' > /var/ossec/etc/authd.pass
printf "status='connected'\nlast_keepalive='2026-12-11 10:00:00'\nlast_ack='2026-12-11 10:00:00'\n" > /var/ossec/var/run/wazuh-agentd.state
printf 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITESTKEYTESTKEYTESTKEYTESTKEYTESTKEYTEST test@example\n' > /home/sysadmin/.ssh/authorized_keys
chown -R sysadmin:sysadmin /home/sysadmin/.ssh
printf '2026-12-11T10:00:00Z heartbeat\n' > /var/log/esetlog/heartbeat.log
printf 'Nightly scan"Run command"2026-12-01\n' > /etc/esetlog/tasks-taught; chown root:esetlog /etc/esetlog/tasks-taught
chmod 0640 /etc/esetlog/tasks-taught
printf 'Weekly scan"On-demand scan"2026-12-02\n' > /var/lib/esetlog-tasks/learned
chown -R esetlog:esetlog /var/lib/esetlog-tasks; chmod 0640 /var/lib/esetlog-tasks/learned
printf '[Match]\nMACAddress=02:00:00:00:00:01\n\n[Network]\nAddress=198.51.100.10/24\nGateway=198.51.100.1\nDNS=198.51.100.53\n' \
  > /etc/systemd/network/10-eth0.network
printf '[Match]\nMACAddress=02:00:00:00:00:02\n\n[Network]\nAddress=192.0.2.10/24\n' > /etc/systemd/network/10-eth1.network
# the certificate of the pair (its dates and fingerprints are masked in the transcript)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=test CA" -days 30 \
  -keyout /tmp/ca.key -out /etc/esetlog/tls/ca.pem >/dev/null 2>&1
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=syslog.example.test" \
  -keyout /etc/esetlog/tls/server.key -out /tmp/server.csr >/dev/null 2>&1
openssl x509 -req -in /tmp/server.csr -CA /etc/esetlog/tls/ca.pem -CAkey /tmp/ca.key -CAcreateserial -days 30 \
  -out /etc/esetlog/tls/server.crt >/dev/null 2>&1
chown root:esetlog /etc/esetlog/tls /etc/esetlog/tls/*; chmod 0750 /etc/esetlog/tls; chmod 0640 /etc/esetlog/tls/*
# the login banner runs in the background after a role change: not part of this test
printf '#!/bin/sh\nexit 0\n' > /usr/local/sbin/esetlog-banner

# --- stand-ins: each notes how it was called (the ones that only look are not noted) -------------------------------------
mkdir -p "$STUB"
stub(){ # stub <name> <shell code>
  printf '#!/bin/sh\n%s\n' "$2" > "$STUB/$1"; chmod 0755 "$STUB/$1"; }
note="printf '%s\\n' \"\$0 \$*\" | sed 's|^$STUB/||' >> $CALLS"
systemctl_stub(){ # systemctl_stub [shell code: more cases]: a unit listed in $SIM/active is active, one listed in
  # $SIM/activating starts (a oneshot unit that runs: an update window)
  stub systemctl "$note"'
case " $* " in
  *" is-active "*)
    for u; do :; done; q=no; case " $* " in *" -q "*) q=yes ;; esac
    if grep -qx "$u" '"$SIM"'/active 2>/dev/null; then [ "$q" = yes ] || echo active; exit 0; fi
    if grep -qx "$u" '"$SIM"'/activating 2>/dev/null; then [ "$q" = yes ] || echo activating; exit 3; fi
    [ "$q" = yes ] || echo inactive; exit 3 ;;
  *" is-enabled "*) echo enabled ;;'"${1:-}"'
esac
exit 0'; }
systemctl_stub
for s in keepalived resolvectl networkctl; do stub "$s" "$note"; done
# a message on standard input (logger -t <tag>, at the end of a pipe) is read to its end: a writer into the pipe
# must not lose its line to a reader that went away
stub logger '[ "$#" -gt 2 ] || cat > /dev/null; exit 0'
stub ss 'case "$*" in *-Hltn*) cat '"$SIM"'/ss-listen 2>/dev/null ;; *established*) cat '"$SIM"'/ss-est 2>/dev/null ;; esac; exit 0'
stub ip 'case "$*" in *"addr show dev eth0"*) cat '"$SIM"'/ip-eth0 2>/dev/null ;; esac; exit 0'
# the loaded ruleset: its set of ESET sources lists them only when a case says so ($SIM/nft-elements)
stub nft '[ ! -f '"$SIM"'/nft-fail ] || exit 1
case "$*" in
  *"list set inet filter eset_src"*) [ ! -f '"$SIM"'/nft-elements ] || echo "elements = { 20.170.86.116 }" ;;
esac
exit 0'
stub sshd "$note"
# the SSH server package: installed unless a case says otherwise ($SIM/no-openssh), and then its download may fail
stub dpkg-query "$note"'; [ ! -f '"$SIM"'/no-openssh ] || exit 1; exit 0'
stub apt-get "$note"'; [ ! -f '"$SIM"'/apt-fails ] || exit 100; exit 0'
stub ssh-keygen "$note"'
f=""; c=""; while [ $# -gt 0 ]; do case "$1" in -f) f=$2; shift ;; -C) c=$2; shift ;; esac; shift; done
printf "FAKE PRIVATE KEY %s\n" "$c" > "$f"; chmod 0600 "$f"
printf "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFAKEKEYFAKEKEYFAKEKEYFAKEKEYFAKEKEYFAKEKEYFAKE %s\n" "$c" > "$f.pub"'
# the pauses: none; the daemon ends at the end of its first round (not noted: a send it started in the background
# may still be writing its own notes); the update window's first pause ends the other node's window when a case says
# so ($SIM/peer-ends: the state that node publishes then)
stub sleep '
case "$(tr "\0" " " < /proc/$PPID/cmdline 2>/dev/null)" in
  *"esetlog-ha daemon"*) kill -TERM "$PPID"; exit 0 ;;
  *esetlog-update*)
    [ ! -f '"$SIM"'/peer-ends ] || { cp '"$SIM"'/peer-ends '"$R"'/peer.json; rm -f '"$SIM"'/peer-ends; }; exit 0 ;;
esac
'"$note"'
exit 0'
# the channel: the other node's state ($SIM/peer-state; $SIM/peer-second from the second time it is asked;
# $SIM/peer-after once it accepted a switchover) and its answers to requests ($SIM/answer1-<verb> the first time,
# $SIM/answer-<verb>, else OK <verb>)
stub ssh '
for last; do :; done
case "$last" in
  state)
    echo "ssh state" >> '"$CALLS"'
    if [ -f '"$SIM"'/switched ] && [ -f '"$SIM"'/peer-after ]; then cat '"$SIM"'/peer-after; exit 0; fi
    if [ -f '"$SIM"'/asked ] && [ -f '"$SIM"'/peer-second ]; then cat '"$SIM"'/peer-second; exit 0; fi
    touch '"$SIM"'/asked
    [ -f '"$SIM"'/peer-state ] || exit 255; cat '"$SIM"'/peer-state ;;
  "request "*)
    v=${last#request }; echo "ssh request $v" >> '"$CALLS"'
    case "$v" in
      settings|tasks) sed "s/^/  | /" >> '"$CALLS"' ;;
      identity) { read -r first; cat > /dev/null; printf "  | %s\n  | (the certificate bundle)\n" "$first"; } >> '"$CALLS"' ;;
      *) cat > /dev/null ;;
    esac
    [ "$v" != switchover ] || touch '"$SIM"'/switched
    # the state the other node publishes once it took this request (its daemon copies it here)
    [ ! -f '"$SIM"'/stored-after-"$v" ] || cp '"$SIM"'/stored-after-"$v" '"$R"'/peer.json
    if [ -f '"$SIM"'/answer1-"$v" ]; then cat '"$SIM"'/answer1-"$v"; rm -f '"$SIM"'/answer1-"$v"
    elif [ -f '"$SIM"'/answer-"$v" ]; then cat '"$SIM"'/answer-"$v"; else echo "OK $v"; fi ;;
  *) echo "ssh $last" >> '"$CALLS"'; exit 255 ;;
esac'

# --- the nodes ---------------------------------------------------------------------------------------------------------
config(){ # config a|b|single: the configuration of node A, node B or a single appliance
  local mode=$1 lan=192.0.2.10 wan=198.51.100.10 peer=192.0.2.11 vip=198.51.100.20/24
  [ "$mode" != b ] || { lan=192.0.2.11; wan=198.51.100.11; peer=192.0.2.10; }
  [ "$mode" != single ] || { mode=""; peer=""; vip=""; }
  cat > /etc/esetlog/config <<CFG
FQDN='syslog.example.test'
TIMEZONE='UTC'
WAN_ADDR='$wan/24'
WAN_GW='198.51.100.1'
LAN_ADDR='$lan/24'
WAZUH_MANAGER='192.0.2.20'
WAZUH_AGENT_NAME='eset-syslogger-${mode:-single}'
WAZUH_AGENT_GROUP='eset'
ESET_REGION='de'
ESET_SYSLOG_SOURCES='20.170.86.116 4.184.232.133'
ESET_TENANT_ID='00000000-0000-4000-8000-000000000001'
DNS_SERVERS='198.51.100.53'
UPDATE_HOUR='4'
AUTO_REBOOT='yes'
RETENTION_DAYS='7'
EVENTS_MAX_MB='4096'
DISK_HIGHWATER='80'
ADMIN_USER='sysadmin'
SSH_ALLOWED_FROM='192.0.2.0/24'
SSH_PASSWORD_LOGIN='no'
CERT_DAYS='730'
HA_MODE='$mode'
HA_PEER='$peer'
HA_VIP='$vip'
HA_PORT='6515'
HA_VRID='65'
HA_PREFER=''
HA_PAIR_PASSWORD=''
CFG
  chmod 0640 /etc/esetlog/config
}
wan_of(){ case "$1" in b) echo 198.51.100.11/24 ;; *) echo 198.51.100.10/24 ;; esac; }
lan_of(){ case "$1" in b) echo 192.0.2.11 ;; *) echo 192.0.2.10 ;; esac; }
peer_json(){ # peer_json <node> <role> [jq filter]: a state as a node publishes it (esetlog-ha publish)
  jq -cn --arg node "$1" --arg role "$2" --arg idfp "$IDFP" --arg sdig "$SDIG" --arg tasks "$TDIG" \
    '{node:$node, role:$role, prev:"BACKUP", fresh:"no", since:"1765400000", check:"ok", rs:"yes",
      vip:(if $role == "MASTER" then "yes" else "no" end), wan:"1", agent:"connected", agentdown:"0", idfp:$idfp,
      idver:"1765300000", idph:"no", sdig:$sdig, sver:"1765400000", tasks:$tasks, upd:"", hold:"no",
      version:"0.0.0-test", hb:"", paired:"yes", t:"4102444800"}' | jq -c "${3:-.}"; }
save_base(){ # the state of node $1, restored before each of its commands
  # shellcheck disable=SC2086
  (cd / && tar -cpf "$BASE/$1.tar" $WATCH 2>/dev/null); }
restore(){ local p; for p in $WATCH; do rm -rf "/${p:?}"; done; tar -C / -xpf "$BASE/$1.tar"; }
build_base(){ # build_base a|b|single: the files of a node of a pair that has run for a while (single: no pair)
  local n=$1 o; o=$([ "$n" = a ] && echo b || echo a)
  rm -rf "$E" "$V" "$R" /etc/keepalived /etc/ssh/esetlog-peer.authorized_keys /var/log/esetlog/ha.log
  config "$n"
  if [ "$n" != single ]; then
    mkdir -p "$E" "$V/inbox" "$V/outbox" "$R" /etc/keepalived
    chmod 0700 "$E"; chmod 0755 "$V"
    chown esetlog-peer:esetlog-peer "$V/inbox"; chmod 0700 "$V/inbox"
    chown root:esetlog-peer "$V/outbox" "$R"; chmod 0750 "$V/outbox" "$R"
    "$STUB/ssh-keygen" -q -t ed25519 -N '' -C "esetlog-ha-$n-host" -f "$E/ssh_host_ed25519_key"
    "$STUB/ssh-keygen" -q -t ed25519 -N '' -C "esetlog-ha-$n" -f "$E/peer_ed25519"
    printf 'restrict,command="/usr/local/sbin/esetlog-peer",from="%s" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPEERKEY esetlog-ha-%s\n' \
      "$(lan_of "$o")" "$o" > /etc/ssh/esetlog-peer.authorized_keys
    chmod 0644 /etc/ssh/esetlog-peer.authorized_keys
    printf '[%s]:6515 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPEERHOSTKEY\n' "$(lan_of "$o")" > "$E/known_hosts"
    printf "PEER_NODE='%s'\nPEER_LAN='%s'\nPEER_WAN='%s'\nPEER_VERSION='0.0.0-test'\n" "$o" "$(lan_of "$o")" "$(wan_of "$o")" \
      > "$E/peer.env"
    touch "$V/paired" "$V/keys-exchanged" "$V/identity-ok"
    echo 1765400000 > "$V/settings.version"
    printf '1765300000 %s\n' "$(sha256sum /etc/esetlog/tls/server.crt | cut -c1-64)" > "$V/identity.version"
    echo BACKUP > "$R/role"; echo 1765400100 > "$R/role-since"; echo FAULT > "$R/role-prev"
    peer_json "$o" MASTER > "$R/peer.json"; chmod 0640 "$R/peer.json"
    peer_json "$n" BACKUP '.prev = "FAULT" | .hb = "2026-12-11T10:00:00Z"' > "$R/state.json"
    chown root:esetlog-peer "$R/state.json"; chmod 0640 "$R/state.json"
    PATH="$STUB:$PATH" /usr/local/sbin/esetlog-ha render >/dev/null 2>&1
    printf '2026-12-11T10:00:00+00:00 node %s of the HA pair set up (node %s at %s, shared address 198.51.100.20/24)\n' \
      "${n^^}" "${o^^}" "$(lan_of "$o")" > /var/log/esetlog/ha.log
  fi
  save_base "$n"
}
mkdir -p "$BASE"
config a
SDIG=$(sh -c '. /etc/esetlog/config; . /usr/local/lib/esetlog/ha.sh; ha_settings_digest')
IDFP=$(sh -c '. /usr/local/lib/esetlog/ha.sh; ha_identity_fp')
TDIG=$(sh -c '. /usr/local/lib/esetlog/ha.sh; ha_tasks_digest')
for n in a b single; do build_base "$n"; done

# the receiver on 6514, for the health check's TLS handshake
SERVER=""
server_start(){ # -www: it answers each connection by itself and reads nothing from its input
  openssl s_server -quiet -www -accept 127.0.0.1:6514 -cert /etc/esetlog/tls/server.crt \
    -key /etc/esetlog/tls/server.key < /dev/null >/dev/null 2>&1 &
  SERVER=$!; $SLEEP 0.5; }
server_stop(){ [ -z "$SERVER" ] || kill "$SERVER" 2>/dev/null; wait "$SERVER" 2>/dev/null; SERVER=""; }

# --- what a case may set up (shell code given to run) ---------------------------------------------------------------------
defaults(){ # a healthy node and the other node active; the stand-ins report so unless a case says otherwise
  printf 'keepalived\nkeepalived.service\nesetlog-ha.service\nesetlog-peer-sshd.service\nwazuh-agent\n' > "$SIM/active"
  echo "LISTEN 0 4096 0.0.0.0:6514 0.0.0.0:*" > "$SIM/ss-listen"
  : > "$SIM/ss-est"
  printf '2: eth0    inet %s brd 198.51.100.255 scope global eth0\n' "$(wan_of "$NODE")" > "$SIM/ip-eth0"
  [ "$NODE" = single ] || peer MASTER
}
role(){ printf '%s\n' "$1" > "$R/role"; }                                 # this node's role (keepalived's last report)
vip(){ echo "2: eth0    inet 198.51.100.20/24 scope global secondary eth0" >> "$SIM/ip-eth0"; }   # this node holds it
peer(){ peer_json "$OTHER" "$1" "${2:-.}" > "$SIM/peer-state"; }       # what the other node answers now
second(){ peer_json "$OTHER" "$1" "${2:-.}" > "$SIM/peer-second"; }    # ... from the second time it is asked
after(){ peer_json "$OTHER" "$1" "${2:-.}" > "$SIM/peer-after"; }      # ... once it accepted a switchover
nopeer(){ rm -f "$SIM/peer-state"; }                                    # the other node does not answer
stored(){ peer_json "$OTHER" "$1" "${2:-.}" > "$R/peer.json"; }        # what it answered last (the daemon's copy)
answer(){ printf '%s\n' "$2" > "$SIM/answer-$1"; }                      # its answer to a request
answer1(){ printf '%s\n' "$2" > "$SIM/answer1-$1"; }                    # ... the first time it is asked
ended(){ peer_json "$OTHER" "$1" "${2:-.}" > "$SIM/peer-ends"; }       # its state once the update window paused
arping_dup(){ stub arping "$note"'; exit 1'; }                          # the shared address answers from elsewhere
arping_free(){ stub arping "$note"'; exit 0'; }
cfg(){ sed -i "s|^$1=.*|$1='$2'|" /etc/esetlog/config; }
inbox(){ # inbox <id> <verb> [content]: a request of the other node, as its channel command leaves it
  printf '%b' "${3:-}" > "$V/inbox/$1.$2"; chown esetlog-peer:esetlog-peer "$V/inbox/$1.$2"; }
settings_from(){ # settings_from <version> [KEY=value...]: the shared settings as the other node sends them
  local ver=$1; shift
  ( set -a; . /etc/esetlog/config; set +a; for kv in "$@"; do export "${kv?}"; done; . /usr/local/lib/esetlog/ha.sh
    ha_settings_dump; printf '__VERSION\t%s\n__FROM\t%s\n__FRESH\tno\n' "$ver" "$OTHER" ); }
booted(){ awk '/^btime /{print $2}' /proc/stat; }   # when the machine started (the update check compares with it)
sdig_now(){ sh -c '. /etc/esetlog/config; . /usr/local/lib/esetlog/ha.sh; ha_settings_digest'; }   # after a cfg
identity_from(){ # identity_from <version>: the certificate of the pair as the other node sends it
  { echo "$1"; tar -C /etc/esetlog -cf - tls/server.crt tls/server.key tls/ca.pem | base64 -w0; }; }

# --- the transcript ----------------------------------------------------------------------------------------------------
normalize(){ # what differs from run to run: times, dates, durations, fingerprints, temporary names
  sed -E -e 's/[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}(:[0-9]{2})?(\.[0-9]+)?(Z|[+-][0-9]{2}:?[0-9]{2})?/<TIME>/g' \
    -e 's/(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +[0-9]+ [0-9:]+ [0-9]{4}( GMT)?/<DATE>/g' \
    -e 's/[0-9]{4}-[0-9]{2}-[0-9]{2}/<DAY>/g' -e 's/\b[0-9A-Fa-f]{32,}\b/<HEX>/g' -e 's/\b1[6-9][0-9]{8}\b/<EPOCH>/g' \
    -e 's/\/tmp\/tmp\.[A-Za-z0-9]+/<TMP>/g' -e 's/[0-9]+ s ago/<N> s ago/g' -e 's/for [0-9]+ s\b/for <N> s/g' \
    -e 's/"agentdown": "[0-9]+"/"agentdown": "<N>"/'
}
attrs(){ stat -c '%A %U:%G' "$1"; }
body(){ # body <file>: its content as the transcript shows it (of a PEM file its markers only)
  if grep -q -- '-----BEGIN' "$1" 2>/dev/null; then grep -- '-----' "$1"
  elif [ ! -s "$1" ]; then echo "<empty>"
  elif ! grep -Iq . "$1"; then echo "<binary>"
  else case "$1" in *.json) jq -S . "$1" 2>/dev/null || cat "$1" ;; *) cat "$1" ;; esac; fi | normalize | head -n 60; }
changes(){ # what the command changed under the watched paths: new, removed, changed (owner, mode, content)
  local p a b
  # shellcheck disable=SC2086
  { (cd "$WAS" && find $WATCH 2>/dev/null); (cd / && find $WATCH 2>/dev/null); } | sort -u | while IFS= read -r p; do
    a="$WAS/$p"; b="/$p"
    if [ ! -e "$b" ]; then echo "  removed /$p"
    elif [ ! -e "$a" ]; then echo "  new /$p ($(attrs "$b"))"; [ -d "$b" ] || body "$b" | sed 's/^/    /'
    else
      [ "$(attrs "$a")" = "$(attrs "$b")" ] || echo "  /$p: $(attrs "$a"), now $(attrs "$b")"
      if [ -f "$b" ] && ! cmp -s "$a" "$b"; then
        echo "  changed /$p"; diff <(body "$a") <(body "$b") | grep -E '^[<>]' | sed 's/^/    /'; fi
    fi
  done
}
case_n=0
TOOL=esetlog-ha
run(){ # run <node> <case> [arguments...]: one esetlog-ha command on node a, b or a single appliance, from that node's
  # state after the shell code <case> (the helpers above) set up what the case is about
  local prep=$2 out rc; NODE=$1; shift 2
  OTHER=$([ "$NODE" = a ] && echo b || echo a)
  case_n=$((case_n + 1))
  restore "$NODE"; [ ! -f "$R/peer.json" ] || touch "$R/peer.json"   # the other node answered a moment ago
  rm -rf "$SIM"; mkdir -p "$SIM"; rm -f "$STUB/arping"
  [ -n "$SERVER" ] && kill -0 "$SERVER" 2>/dev/null || server_start
  defaults
  eval "$prep"
  # shellcheck disable=SC2086
  rm -rf "$WAS"; mkdir -p "$WAS"; (cd / && tar -cpf - $WATCH 2>/dev/null) | tar -C "$WAS" -xpf -
  : > "$CALLS"
  out=$(cd / && PATH="$STUB:$PATH" timeout 60 "/usr/local/sbin/$TOOL" "$@" < /dev/null 2>&1); rc=$?
  # what it started in the background (a send to the other node) finishes first
  for _ in $(seq 100); do pgrep -f /usr/local/sbin/esetlog-ha >/dev/null || break; $SLEEP 0.1; done
  {
    printf '### %s: node %s: %s' "$case_n" "$NODE" "$TOOL"; printf ' [%s]' "$@"; printf '\n'
    [ -z "$prep" ] || printf 'case: %s\n' "$prep"
    echo "exit $rc"
    [ -z "$out" ] || printf '%s\n' "$out" | normalize
    echo "-- files:"; changes
    echo "-- calls:"; normalize < "$CALLS" | awk 'NR <= 200; END { if (NR > 200) printf "(%d more calls)\n", NR - 200 }'
  } >> "$OUT"
  [ ! -e /usr/bin/jq.off ] || mv /usr/bin/jq.off /usr/bin/jq      # a case without jq: back for the next one
}
run_cli(){ # run_cli <node> <case> [arguments...]: as run, with the administration tool (esetlog) on a node of the pair
  TOOL=esetlog; run "$@"; TOOL=esetlog-ha; }

: > "$OUT"
# usage, the pair's log, a single appliance
run a ''
run a '' log 2
run single '' status
run single '' daemon
run single '' render
run single '' setup
# the files keepalived and the channel's sshd read
run a 'rm -f /etc/keepalived/keepalived.conf $E/sshd_config' render
run b 'rm -f /etc/keepalived/keepalived.conf $E/sshd_config' render
run a 'cfg HA_VRID 77; cfg HA_PORT 6600' render
# status
run a '' status
run a 'rm -f $V/paired; echo "waiting for node B at 192.0.2.11 (pairing port 6516)" > $R/pair-status' status
run a 'touch -d "-1 hour" $R/peer.json; touch $V/hold; echo "held as standby (esetlog ha hold off)" > $R/check-reason' status
run b 'role MASTER; vip; stored BACKUP ".sdig=\"0000000000000000\""' status
run a 'printf "done-ok %s 1765400000 after restart\n" "$(date +%F)" > $V/update.state
  stored MASTER ".upd=\"failed $(date +%F) 1765400000 no restart\""' status
# the health check (keepalived: exit 0 = may hold the shared address)
run a '' check
run a 'touch $V/hold' check
run b 'touch $V/identity-placeholder' check
run a 'rm -f $V/identity-ok' check
run a ': > $SIM/ss-listen' check
run a 'server_stop' check
run a 'touch $SIM/nft-fail' check
run a 'echo 4102444800 > $V/yield-until' check
run a 'echo 1765400000 > $R/agent-down-since; stored BACKUP' check
run a 'echo 1765400000 > $R/agent-down-since; stored BACKUP ".agent=\"disconnected\""' check
run b 'role MASTER; vip; arping_dup' check
run b 'role MASTER; vip; arping_free' check
# role changes keepalived reports
run a 'rm -f $V/paired $R/role $R/role-since $R/role-prev $R/peer.json; nopeer' notify INSTANCE esetlog MASTER 110
run a 'peer FAULT ".wan=\"0\""' notify INSTANCE esetlog MASTER 110
run a 'peer FAULT ".check=\"the receiver does not listen on 6514\""' notify INSTANCE esetlog MASTER 110
run a 'peer FAULT' notify INSTANCE esetlog MASTER 110
run a 'nopeer' notify INSTANCE esetlog MASTER 110
run a 'peer STOP' notify INSTANCE esetlog MASTER 110
run a 'peer BACKUP' notify INSTANCE esetlog MASTER 110
run a 'peer MASTER' notify INSTANCE esetlog MASTER 110
run a 'stored BACKUP; peer BACKUP; touch $R/takeover-planned' notify INSTANCE esetlog MASTER 110
run a 'stored BACKUP; peer BACKUP' notify INSTANCE esetlog MASTER 110
run a 'role MASTER; touch $R/switchover-out' notify INSTANCE esetlog BACKUP 110
run a 'role MASTER' notify INSTANCE esetlog BACKUP 110
run a '' notify INSTANCE esetlog BACKUP 110
run a 'touch $V/hold' notify INSTANCE esetlog FAULT 110
run a 'rm -f $R/role' notify INSTANCE esetlog FAULT 110
run a 'echo "the receiver does not listen on 6514" > $R/check-reason' notify INSTANCE esetlog FAULT 110
run a 'role MASTER; touch $R/switchover-out' notify INSTANCE esetlog STOP 0
run a 'role MASTER' notify INSTANCE esetlog STOP 0
run a 'role MASTER' stopped
run a 'role STOP' stopped
# hold and planned switchover
run a '' hold off
run a '' hold
run a '' hold on
run a '' switchover
run a 'role MASTER; vip; nopeer' switchover
run a 'role MASTER; vip; peer FAULT' switchover
run a 'role MASTER; vip; peer BACKUP; after MASTER' switchover
run a 'role MASTER; vip; peer BACKUP' switchover
run a 'role MASTER; vip; peer BACKUP; answer switchover "ERROR busy"' switchover
run a 'role MASTER; vip; peer FAULT; answer switchover "ERROR busy"; after MASTER' switchover --force --reason "a test"
# ... that waits for the other node, as the update window does: not ready at all, ready the second time, never accepted
run a 'role MASTER; vip; peer FAULT' switchover --wait 10
run a 'role MASTER; vip; peer FAULT; second BACKUP; after MASTER' switchover --wait 10 --reason "a test"
run a 'role MASTER; vip; peer BACKUP; answer switchover "ERROR busy"' switchover --wait 5
run a 'role MASTER; vip; peer BACKUP; after MASTER' hold on
# sending to the other node
run a 'rm -f $V/paired' push settings
run a '' push settings
run a '' push settings --changed
run a 'answer settings "ERROR the settings of this node count"' push settings
run a '' push identity
run b 'touch $V/identity-placeholder' push identity
run a '' push tasks
run a '' push nothing
# the daemon, one round: publish, the other node's state, keep in step, the inbox, the check after an update
run a '' daemon
run a 'nopeer; touch -d "-2 min" $R/peer.json' daemon
run a 'nopeer; rm -f $R/peer.json' daemon
run a 'peer MASTER ".sdig=\"0000000000000000\" | .sver=\"1765000000\""' daemon
run a 'peer MASTER ".sdig=\"0000000000000000\" | .sver=\"1765900000\""' daemon
run a 'peer MASTER ".idfp=\"00000000000000000000000000000000\" | .idver=\"1765000000\""' daemon
run a 'role MASTER; vip; peer BACKUP ".tasks=\"0000000000000000\""' daemon
run a 'role MASTER; vip; peer MASTER ".vip=\"yes\""' daemon
run a 'echo "198.51.100.54 198.51.100.55" > $V/eth0-dns' daemon
run a 'echo "198.51.100.54 198.51.100.55" > $V/eth0-dns; role MASTER; vip; peer BACKUP' daemon
run a 'touch $V/update-verify' daemon
run a 'touch -d "@$(( $(booted) - 10 ))" $V/update-verify' daemon
run a 'echo 14 > $R/update-ready; touch -d "@$(( $(booted) - 10 ))" $V/update-verify' daemon
# (a node that is not healthy is judged after 15 minutes, counted from before the machine's start: the marker lies
# 1000 s before it, so that the case does not depend on how long the host of the test has been running)
run a 'touch $V/hold; echo 7 > $R/update-ready; touch -d "@$(( $(booted) - 1000 ))" $V/update-verify' daemon
run a 'touch $V/hold; echo "held as standby (esetlog ha hold off)" > $R/check-reason
  touch -d "@$(( $(booted) - 1000 ))" $V/update-verify' daemon
# ... and a node whose agent's unit is not active, also when it would be the last healthy round: the last word of the
# agent's state file does not count then (the agent is disconnected)
run a 'sed -i "/^wazuh-agent\$/d" $SIM/active
  echo 14 > $R/update-ready; touch -d "@$(( $(booted) - 1000 ))" $V/update-verify' daemon
run a 'cfg HA_PREFER b; role MASTER; vip; printf "done-ok %s 1765400000 after restart\n" "$(date +%F)" > $V/update.state
  peer BACKUP ".upd=\"done-ok $(date +%F) 1765400000 after restart\" | .sdig=\"$(sdig_now)\""; after MASTER' daemon
run a 'inbox 100 ping; inbox 101 tasks "Monthly scan\"Run command\"2026-12-03\n"; inbox 102 bogus; inbox abc ping
  inbox 103 switchover; inbox 104 update-start; inbox 105 upgrade-start; inbox 106.hello part' daemon
run a 'role MASTER; vip; peer BACKUP; inbox 107 update-start; echo esetlog-update.service >> $SIM/activating
  inbox 108 upgrade-start' daemon
run a 'settings_from 1765500000 RETENTION_DAYS=9 > $V/inbox/109.settings; chown esetlog-peer $V/inbox/109.settings' daemon
run a 'settings_from 1765000000 RETENTION_DAYS=9 > $V/inbox/110.settings; chown esetlog-peer $V/inbox/110.settings' daemon
run a 'identity_from 1765600000 > $V/inbox/111.identity; inbox 112 identity "1765600000\nnot a bundle"' daemon
# a package the other node sends: esetlog-upgrade checks it (a signed package: tests/vm) and answers; the version this
# node runs already is remembered for the update window the other node starts next, any other answer forgets it
cp /usr/local/sbin/esetlog-upgrade /tmp/esetlog-upgrade.real
printf '#!/bin/sh\necho "esetlog-upgrade $* (HA_FROM_PEER=${HA_FROM_PEER:-})" >> %s\necho "OK version 0.0.0-test runs on this node already"\n' "$CALLS" > /usr/local/sbin/esetlog-upgrade
run a 'inbox 113 upgrade-stage "a package"' daemon
printf '#!/bin/sh\necho "ERROR: the signature does not verify with the release key of this appliance, or the package is damaged"\nexit 1\n' > /usr/local/sbin/esetlog-upgrade
run a 'touch $R/upgrade-runs-here; inbox 114 upgrade-stage "a package"' daemon
cp /tmp/esetlog-upgrade.real /usr/local/sbin/esetlog-upgrade
# pairing, keys, the placeholder certificate, setting a node up
run a '' pair
run a 'rm -f $V/paired' pair
# pairing without jq: said once and left (the other node's state could never be read)
run a 'rm -f $V/paired; cfg HA_PAIR_PASSWORD pairing-password-1234; mv /usr/bin/jq /usr/bin/jq.off' pair
run a '' unpair
run a '' keys
run a 'rm -f $E/*_ed25519* $E/known_hosts /etc/ssh/esetlog-peer.authorized_keys' keys
run b 'rm -f /etc/esetlog/tls/server.* /etc/esetlog/tls/ca.pem $V/identity-ok' placeholder
run b '' placeholder
run a 'arping_free' setup
run a 'arping_free; rm -f $V/settings.version $V/identity.version' setup --firstboot
run b 'arping_free; rm -f $V/identity-ok' setup
run a 'arping_free; rm -f /etc/esetlog/tls/server.crt' setup
# the administration tool on a node of the pair: a change of a shared setting goes to the other node at once
run_cli a '' set-retention 9
run_cli a 'answer settings "ERROR the settings of this node count"' set-retention 10
# the other node changed its settings before it heard of this change and keeps them: they come back and undo it
run_cli a 'answer settings "OK not applied: the settings of this node count (version 1765900000, sent 1765400001)"' set-retention 10
# settings taken over from the other node whose clock is ahead: the change made here still gets a newer version
run_cli a 'echo 4102444800 > $V/settings.version' set-retention 9
run_cli a '' ssh-keys-only
run_cli a '' ssh-enable
run_cli a '' ssh-disable
run_cli a 'touch $SIM/no-openssh $SIM/apt-fails' ssh-keys-only
# the state as JSON on a node of the pair (its HA part: the rest belongs to the machine the test runs on), also as its
# unit runs it, with the home directories out of its reach (ProtectHome: the administrator's SSH keys are part of the
# settings digest), and the switch of the state report, a shared setting
restore a; NODE=a; OTHER=b; rm -rf "$SIM"; mkdir -p "$SIM"; defaults; touch "$R/peer.json"; case_n=$((case_n + 1))
{ echo "### $case_n: node a: esetlog-state, its HA part"
  PATH="$STUB:$PATH" /usr/local/sbin/esetlog-state 2>&1 | jq -c '.collector_state | with_entries(select(.key | startswith("ha_"))) | .ha_peer_age_s |= (if . >= 0 and . < 15 then "under 15" else . end)' | normalize
} >> "$OUT"
restore a; NODE=a; OTHER=b; rm -rf "$SIM"; mkdir -p "$SIM"; defaults; touch "$R/peer.json"; case_n=$((case_n + 1))
mv /home/sysadmin/.ssh/authorized_keys /tmp/ha-keys
{ echo "### $case_n: node a: esetlog-state, the home directories out of its reach (ProtectHome)"
  PATH="$STUB:$PATH" /usr/local/sbin/esetlog-state 2>&1 | jq -c '.collector_state.ha_settings' | normalize
} >> "$OUT"
mv /tmp/ha-keys /home/sysadmin/.ssh/authorized_keys
run_cli a '' set-state-report off
# settings from the other node with a source list the firewall would refuse: nothing is applied
run a 'settings_from 1765500000 TEST_SOURCES=20.170.0.0/16 > $V/inbox/113.settings; chown esetlog-peer $V/inbox/113.settings' daemon
# node B, standby, while the other node does not answer on the channel: not eligible while the shared address answers
# from another machine (the LAN between the nodes cut, node A still active), eligible when it does not or when the
# other node answers (no look then)
run b 'touch -d "-1 min" $R/peer.json; arping_dup' check
run b 'touch -d "-1 min" $R/peer.json; arping_free' check
run b 'arping_dup' check
# settings from the other node: the receiver restarts only for what it accepts (its peers, the tenant filter), with
# the loaded ruleset holding the sources; a Wazuh node outside the LAN subnet is refused without a LAN-side gateway
# (the events would wait for it), an SSH source outside it is taken (it waits for a route); only the administrator's
# keys changed (one added with ssh-copy-id): they are written, and the password login stays
run a 'role MASTER; vip; peer BACKUP; touch $SIM/nft-elements
  settings_from 1765500000 DNS_SERVERS=198.51.100.54 > $V/inbox/115.settings
  chown esetlog-peer $V/inbox/115.settings' daemon
run a 'touch $SIM/nft-elements
  settings_from 1765500000 TEST_SOURCES=198.51.100.50 > $V/inbox/116.settings
  chown esetlog-peer $V/inbox/116.settings' daemon
run a 'settings_from 1765500000 WAZUH_MANAGER=10.20.30.40 > $V/inbox/117.settings
  chown esetlog-peer $V/inbox/117.settings' daemon
run a 'touch $SIM/nft-elements
  settings_from 1765500000 SSH_ALLOWED_FROM=10.20.30.0/24 > $V/inbox/118.settings
  chown esetlog-peer $V/inbox/118.settings' daemon
run b 'touch $SIM/nft-elements; cfg SSH_PASSWORD_LOGIN yes
  settings_from 1765500000 > $V/inbox/119.settings; chown esetlog-peer $V/inbox/119.settings
  rm -f /home/sysadmin/.ssh/authorized_keys' daemon
# a request to update while this node's own window runs: said so, nothing requested (a start would only be merged)
run a 'inbox 120 update-start; echo esetlog-update.service >> $SIM/activating' daemon

# --- the update window (esetlog-update): a single appliance, the standby and the active node of a pair, an upgrade of
# the pair and one that stopped half-way, the packages the appliance needs. Stand-ins for the upgrade tool, the
# mirrors and apt, each set up by the case: $SIM/pkgs and $SIM/pkgs-after (the installed packages before and after
# dist-upgrade), $SIM/pending (what the active node's simulated dist-upgrade would install), $SIM/missing-pkgs (dpkg
# does not have them; apt install takes them off), $SIM/staged (an upgrade of the appliance waits: staged), the other
# node's state once it took the request update-start ($SIM/stored-after-update-start: done_peer), $SIM/takeover (this
# node takes the shared address while dist-upgrade runs), $SIM/dpkg-interrupted (an apt run cut off inside dpkg: apt
# installs nothing until dpkg --configure -a), $SIM/unconfigured (packages whose configuration a cut ended: dpkg
# --configure -a finishes them), $SIM/half-pkgs (packages a cut left half-installed while dpkg unpacked them: apt
# install takes them off; while wazuh-agent is one of them apt installs and plans nothing), $SIM/removing (packages
# whose removal a cut ended: half-installed and selected for removal), $SIM/date-once (the date the window reads first:
# it began on another day). While /etc/apt/sources.list.d/wazuh.list is there (left by a cut esetlog agent-upgrade)
# apt-get update fails: the firewall keeps Wazuh's repository closed. A switchover stops keepalived: this node is
# standby from then on (keepalived's report is not simulated). ESET's kernel modules for a new kernel (esetlog-edr
# kernel): a stand-in that notes its call
systemctl_stub '
  *" stop keepalived "*) echo BACKUP > '"$R"'/role ;;'
cp -p /usr/local/sbin/esetlog-upgrade /tmp/esetlog-upgrade.real; cp -p /usr/local/sbin/esetlog-open-mirrors /tmp/esetlog-open-mirrors.real
cp -p /usr/local/sbin/esetlog-render /tmp/esetlog-render.real; cp -p /usr/local/sbin/esetlog-edr /tmp/esetlog-edr.real
printf '#!/bin/sh\necho "esetlog-edr $*" >> %s\n' "$CALLS" > /usr/local/sbin/esetlog-edr
cat > /usr/local/sbin/esetlog-upgrade <<EOF
#!/bin/sh
echo "esetlog-upgrade \$*" >> $CALLS
case "\$1" in
  pending) [ -f $SIM/staged ] ;;
  apply) [ ! -f $SIM/upgrade-fails ] || { echo "ERROR: the stand-in of the upgrade failed"; exit 1; }; echo "the stand-in of the upgrade: installed" ;;
esac
EOF
cat > /usr/local/sbin/esetlog-open-mirrors <<EOF
#!/bin/sh
echo "esetlog-open-mirrors \$*" >> $CALLS
[ "\$1" = --close ] || [ ! -f $SIM/mirrors-fail ] || { echo "ERROR: cannot resolve deb.debian.org (DNS blocked?)"; exit 1; }
EOF
printf '#!/bin/sh\necho esetlog-render >> %s\n' "$CALLS" > /usr/local/sbin/esetlog-render
chmod 0755 /usr/local/sbin/esetlog-upgrade /usr/local/sbin/esetlog-open-mirrors /usr/local/sbin/esetlog-render \
  /usr/local/sbin/esetlog-edr
stub apt-get "$note"'
[ ! -f '"$SIM"'/apt-fails ] || exit 100
case " $* " in
  *" update "*)
    [ ! -f /etc/apt/sources.list.d/wazuh.list ] || {
      printf "E: Failed to fetch %s  Temporary failure resolving '\''%s'\''\n" \
        https://packages.wazuh.com/4.x/apt/dists/stable/InRelease packages.wazuh.com
      echo "E: Some index files failed to download. They have been ignored, or old ones used instead."; exit 100; } ;;
  *" -s "*|*" dist-upgrade "*|*" install "*)
    ! grep -qx wazuh-agent '"$SIM"'/half-pkgs 2>/dev/null || {
      echo "E: The package wazuh-agent needs to be reinstalled, but I can'\''t find an archive for it."; exit 100; } ;;
esac
case " $* " in
  *" -s "*) sed "s/^/Inst /" '"$SIM"'/pending 2>/dev/null ;;
  *" dist-upgrade "*|*" install "*)
    [ ! -f '"$SIM"'/dpkg-interrupted ] || { echo "E: dpkg was interrupted"; exit 100; } ;;
esac
case " $* " in
  *" -s "*) ;;
  *" dist-upgrade "*) touch '"$SIM"'/dist-upgraded; [ ! -f '"$SIM"'/takeover ] || echo MASTER > '"$R"'/role ;;
  *" install "*)
    for a in "$@"; do
      grep -vxF -- "$a" '"$SIM"'/missing-pkgs > '"$SIM"'/m.new 2>/dev/null
      mv '"$SIM"'/m.new '"$SIM"'/missing-pkgs 2>/dev/null
      grep -vxF -- "$a" '"$SIM"'/half-pkgs > '"$SIM"'/h.new 2>/dev/null
      mv '"$SIM"'/h.new '"$SIM"'/half-pkgs 2>/dev/null
    done ;;
esac
exit 0'
stub dpkg "$note"'
case " $* " in *" --configure "*) rm -f '"$SIM"'/dpkg-interrupted '"$SIM"'/unconfigured ;; esac
exit 0'
stub date '[ "$*" != +%F ] || [ ! -f '"$SIM"'/date-once ] ||
  { cat '"$SIM"'/date-once; rm -f '"$SIM"'/date-once; exit 0; }
exec /usr/bin/date "$@"'
stub dpkg-query "$note"'
case "$*" in
  *db:Status-Status*)
    n=0
    for a in "$@"; do case "$a" in -*|*"{"*) ;; *) n=1
      if grep -qxF -- "$a" '"$SIM"'/missing-pkgs 2>/dev/null; then :
      elif grep -qxF -- "$a" '"$SIM"'/half-pkgs 2>/dev/null; then printf "%s half-installed\n" "$a"
      elif grep -qxF -- "$a" '"$SIM"'/unconfigured 2>/dev/null; then printf "%s half-configured\n" "$a"
      else printf "%s installed\n" "$a"; fi ;; esac; done
    # no package named: the ones dpkg has not installed whole, the status first (the selection before it when the
    # format asks for it: install, and deinstall for the removals a cut ended)
    [ "$n" = 1 ] || { w=""; case "$*" in *db:Status-Want*) w="install " ;; esac
      sed "s/^/${w}half-installed /" '"$SIM"'/half-pkgs; sed "s/^/${w}half-configured /" '"$SIM"'/unconfigured
      sed "s/^/${w:+deinstall }half-installed /" '"$SIM"'/removing; } 2>/dev/null ;;
  *Version*) if [ -f '"$SIM"'/dist-upgraded ]; then cat '"$SIM"'/pkgs-after 2>/dev/null; else cat '"$SIM"'/pkgs 2>/dev/null; fi ;;
esac
exit 0'
upd(){ # upd <node> <case>: as run, with the update window; what it leaves outside the watched files (a restart due, a
  # pause of the feed, a staged upgrade) goes first
  rm -f /run/esetlog/reboot-due /run/esetlog/feed-paused /run/esetlog/pause-reason; rm -rf /var/lib/esetlog/upgrade
  TOOL=esetlog-update; run "$@"; TOOL=esetlog-ha; }
staged(){ touch "$SIM/staged"; mkdir -p /var/lib/esetlog/upgrade; echo "${1:-9.9.9}" > /var/lib/esetlog/upgrade/staged.version; }
done_peer(){ # done_peer <role> <result> [jq filter]: the other node's state once it took update-start: its result
  peer_json "$OTHER" "$1" ".upd = \"$2 $(date +%F) 4102444800 the stand-in\" | ${3:-.}" > "$SIM/stored-after-update-start"; }
critical(){ printf 'rsyslog 1\n' > "$SIM/pkgs"; printf 'rsyslog 2\n' > "$SIM/pkgs-after"; }   # dist-upgrade changes rsyslog
# a single appliance: nothing new, a critical package (restart; AUTO_REBOOT=no; during an outage), a staged upgrade
# (restarts with AUTO_REBOOT=no too; one that fails), apt or the mirrors failing
upd single ''
upd single 'critical'
upd single 'critical; cfg AUTO_REBOOT no'
upd single 'critical; date -u +%FT%TZ > /run/esetlog/feed-paused; echo outage > /run/esetlog/pause-reason'
upd single 'staged; cfg AUTO_REBOOT no'
upd single 'staged; touch $SIM/upgrade-fails'
upd single 'touch $SIM/apt-fails'
upd single 'touch $SIM/mirrors-fail'
# the packages the appliance needs: installed first, with a restart due; the mirrors not answering
upd single 'printf "jq\nrsyslog-openssl\n" > $SIM/missing-pkgs'
upd single 'printf "jq\n" > $SIM/missing-pkgs; touch $SIM/mirrors-fail'
# the standby node (node A, node B active): it updates first; not with the other node not active or silent; a node
# not eligible (FAULT) updates as standby; done today already; a critical package (restart, the check after it)
upd a ''
upd a 'stored BACKUP'
upd a 'touch -d "-1 hour" $R/peer.json'
upd a 'role FAULT'
upd a 'printf "done-ok %s 1765400000 updated\n" "$(date +%F)" > $V/update.state'
upd a 'critical'
# an upgrade of the pair on the standby node: not in its own window, only in the one the active node starts; one that
# stopped half-way (this node runs the version the active node upgrades to); a package the appliance needs missing
upd a 'staged'
upd a 'staged; touch $R/update-requested'
upd a 'touch $R/update-requested $R/upgrade-runs-here'
upd a 'printf "jq\n" > $SIM/missing-pkgs'
# the active node (node A, node B standby): the other node first; its failure stops the window; silent, it updates
# alone; a critical package (hand over first, then restart; a handover that is not accepted); an upgrade of the pair
# (the other node runs the new version: handed over and upgraded; another version; it failed)
upd a 'role MASTER; vip; stored BACKUP; done_peer BACKUP done-ok'
upd a 'role MASTER; vip; stored BACKUP; done_peer BACKUP failed'
upd a 'role MASTER; vip; stored BACKUP; touch -d "-1 hour" $R/peer.json'
upd a 'role MASTER; vip; stored BACKUP; done_peer BACKUP done-ok; echo rsyslog > $SIM/pending; critical; peer BACKUP; after MASTER'
upd a 'role MASTER; vip; stored BACKUP; done_peer BACKUP done-ok; echo rsyslog > $SIM/pending; peer BACKUP; answer switchover "ERROR busy"'
upd a 'role MASTER; vip; stored BACKUP; staged; done_peer BACKUP done-ok ".version = \"9.9.9\""; peer BACKUP; after MASTER'
upd a 'role MASTER; vip; stored BACKUP; staged; done_peer BACKUP done-ok'
upd a 'role MASTER; vip; stored BACKUP; staged; done_peer BACKUP failed'
# an apt run cut off inside dpkg: finished first, then the window goes on; cron without the mail server it recommends
upd single 'touch $SIM/dpkg-interrupted'
upd single 'printf "jq\ncron\n" > $SIM/missing-pkgs'
# the standby node takes the shared address during its update (the other node failed): its restart waits while the
# other node does not take the address back
upd a 'critical; touch $SIM/takeover; peer FAULT ".check=\"the receiver does not listen on 6514\""'
# the active node's window began the day before: the other node's result written after midnight counts
upd a 'role MASTER; vip; stored BACKUP; date -d yesterday +%F > $SIM/date-once; done_peer BACKUP done-ok'
# an upgrade of the pair while the other node runs a window of its own (its timer): its end is waited for, by its
# state and then by its answer, and the request is made after it
upd a 'role MASTER; vip; stored BACKUP ".upd=\"running $(date +%F) 1765400000\""; staged
  ended BACKUP ".upd=\"done-ok $(date +%F) 1765400000 updated\""
  answer1 update-start "OK the update is already running"
  done_peer BACKUP done-ok ".version = \"9.9.9\""; peer BACKUP; after MASTER'
# a cut while dpkg unpacked a new kernel: installed again before the dist-upgrade, a change (ESET's kernel modules,
# the restart); one while it configured the kernel: dpkg --configure -a finishes it, a change too; a package the
# appliance needs left half-installed: installed again first; the Wazuh agent left half-installed (no source of the
# window has it): an error that names the remedy, and apt does nothing
upd single 'echo linux-image-6.12.99-amd64 > $SIM/half-pkgs'
upd single 'echo linux-image-6.12.99-amd64 > $SIM/unconfigured'
upd single 'echo jq > $SIM/half-pkgs'
upd single 'echo wazuh-agent > $SIM/half-pkgs'
# a cut while dpkg removed an old kernel (the autoremove of a window): apt finishes the removal in the dist-upgrade,
# nothing is installed again and nothing restarts
upd single 'echo linux-image-6.12.96-amd64 > $SIM/removing'
# the active node: a kernel left half-installed restarts the machine, so the shared address goes over first; with
# the agent half-installed apt can plan nothing, which is a failure and not "nothing to install"; a kernel whose
# removal a cut ended is nothing to install there (no handover)
upd a 'role MASTER; vip; stored BACKUP; done_peer BACKUP done-ok; echo linux-image-6.12.99-amd64 > $SIM/half-pkgs
  peer BACKUP; after MASTER'
upd a 'role MASTER; vip; stored BACKUP; done_peer BACKUP done-ok; echo wazuh-agent > $SIM/half-pkgs'
upd a 'role MASTER; vip; stored BACKUP; done_peer BACKUP done-ok; echo linux-image-6.12.96-amd64 > $SIM/removing'
# the active node, a kernel whose configuration a cut ended: dpkg --configure -a finishes it at the start of the
# window, where it counts as changed: the shared address goes over first, then ESET's kernel modules, the restart
upd a 'role MASTER; vip; stored BACKUP; done_peer BACKUP done-ok; echo linux-image-6.12.99-amd64 > $SIM/unconfigured
  peer BACKUP; after MASTER'
# the agent left half-installed with the list of Wazuh's repository the cut left behind: the window fails at its
# apt-get update, after the ERROR that names the remedy (with the version the agent had, WAZUH_VERSION) and before apt
# could plan anything
wazuh_list(){ echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
  > /etc/apt/sources.list.d/wazuh.list; }
upd single 'echo wazuh-agent > $SIM/half-pkgs; wazuh_list; echo "WAZUH_VERSION=\"4.14.11-1\"" >> /etc/esetlog/config'
upd a 'role MASTER; vip; stored BACKUP; done_peer BACKUP done-ok; echo wazuh-agent > $SIM/half-pkgs; wazuh_list
  echo "WAZUH_VERSION=\"4.14.11-1\"" >> /etc/esetlog/config'
rm -f /etc/apt/sources.list.d/wazuh.list
cp -p /tmp/esetlog-upgrade.real /usr/local/sbin/esetlog-upgrade; cp -p /tmp/esetlog-open-mirrors.real /usr/local/sbin/esetlog-open-mirrors
cp -p /tmp/esetlog-render.real /usr/local/sbin/esetlog-render; cp -p /tmp/esetlog-edr.real /usr/local/sbin/esetlog-edr
server_stop

if [ "${GOLDEN:-}" = write ]; then cp "$OUT" "$GOLD"; echo "ha: $case_n commands, golden file written ($GOLD)"; exit 0; fi
if diff -u "$GOLD" "$OUT" > /tmp/ha.diff; then echo "ha: $case_n commands, all as in the golden file"; exit 0; fi
echo "ha: $case_n commands, the transcript differs from the golden file:"; head -n 200 /tmp/ha.diff; exit 1
