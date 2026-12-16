#!/usr/bin/env bash
# tests/cli/run.sh - characterization of the administration tool (esetlog): a fixed list of commands, with valid and
# invalid arguments, each run from the same appliance state in a throwaway container, with stand-ins for what touches
# the system (systemd, the firewall, the receiver, the agent, the package manager, the network). The transcript (exit
# code, output, what changed in the configuration, which stand-ins were called and how) must equal
# tests/cli/golden.txt: a change in the tool's behaviour shows up here. An intended change writes the file anew:
# GOLDEN=write bash tests/cli/run.sh (review the difference before committing it).
#   docker run --rm -v "$PWD:/src:ro" debian:trixie bash -c 'apt-get update -qq && apt-get install -y -qq jq perl \
#     iproute2 openssl procps >/dev/null && bash /src/tests/cli/run.sh'
set -uo pipefail
SRC="$(cd "$(dirname "$0")/../.." && pwd)"
[ "$(id -u)" = 0 ] || { echo "run as root, in a throwaway container"; exit 2; }
[ -f /.dockerenv ] || [ "${CI:-}" = true ] || { echo "refused: this test installs the appliance's files; run it in a throwaway container"; exit 2; }
for c in jq perl openssl setpriv runuser getent; do command -v "$c" >/dev/null || { echo "missing: $c"; exit 2; }; done
STUB=/tmp/cli-stubs; CALLS=/tmp/cli-calls.log; BASE=/tmp/cli-base; OUT=/tmp/cli-transcript.txt
GOLD="$SRC/tests/cli/golden.txt"

# --- the appliance: its files, accounts and a configuration as the first boot leaves it ------------------------------
cp -a "$SRC/rootfs/." /
getent group esetlog >/dev/null || groupadd -r esetlog
getent passwd esetlog >/dev/null || useradd -r -g esetlog -d /var/lib/esetlog-tasks -s /usr/sbin/nologin esetlog
getent group wazuh >/dev/null || groupadd -r wazuh
getent passwd sysadmin >/dev/null || useradd -m -s /bin/bash sysadmin
mkdir -p /var/log/eset /var/log/esetlog /var/lib/esetlog /var/lib/esetlog-tasks /run/esetlog /etc/esetlog/tls /etc/esetlog/pki \
  /var/ossec/etc /var/ossec/bin /var/ossec/logs /var/ossec/var/run /var/ossec/queue/sockets /home/sysadmin/.ssh
chown esetlog:esetlog /var/lib/esetlog-tasks
echo "0.0.0-test" > /etc/esetlog/version
cat > /etc/esetlog/config <<'CFG'
FQDN='syslog.example.test'
TIMEZONE='UTC'
WAN_MAC='02:00:00:00:00:01'
LAN_MAC='02:00:00:00:00:02'
WAN_ADDR='198.51.100.10/24'
WAN_GW='198.51.100.1'
LAN_ADDR='192.0.2.10/24'
WAZUH_MANAGER='192.0.2.20'
WAZUH_AGENT_NAME='eset-syslogger'
WAZUH_AGENT_GROUP='eset'
ESET_REGION='de'
ECOS_REGION='eu'
ESET_SYSLOG_SOURCES='20.170.86.116 4.184.232.133'
ECOS_SOURCES='51.144.165.221'
TEST_SOURCES='198.51.100.50'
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
CFG
chmod 0640 /etc/esetlog/config
printf 'enroll-password' > /var/ossec/etc/authd.pass
printf "status='connected'\nlast_keepalive='2026-12-11 10:00:00'\nlast_ack='2026-12-11 10:00:00'\nmsg_count='5'\nmsg_sent='5'\nmsg_buffer='0'\n" \
  > /var/ossec/var/run/wazuh-agentd.state
: > /var/ossec/logs/ossec.log
mkdir -p /etc/systemd/network /etc/chrony
printf '[Match]\nMACAddress=02:00:00:00:00:01\n\n[Network]\nAddress=198.51.100.10/24\nGateway=198.51.100.1\nLinkLocalAddressing=no\nIPv6AcceptRA=no\nDNS=198.51.100.53\n' \
  > /etc/systemd/network/10-eth0.network
printf '[Match]\nMACAddress=02:00:00:00:00:02\n\n[Network]\nAddress=192.0.2.10/24\nLinkLocalAddressing=no\nIPv6AcceptRA=no\n' \
  > /etc/systemd/network/10-eth1.network
printf '2026-12-11T10:00:00Z peer=198.51.100.9 not a JSON event\n' > /var/log/esetlog/eset-nonjson.log
printf '2026-12-11T10:00:00Z peer=198.51.100.9 tenant=00000000-0000-4000-8000-000000000099 REJECTED (tenant not pinned here) bytes=99\n' \
  > /var/log/esetlog/eset-rejected.log
printf 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITESTKEYTESTKEYTESTKEYTESTKEYTESTKEYTEST test@example\n' > /home/sysadmin/.ssh/authorized_keys
chown -R sysadmin:sysadmin /home/sysadmin/.ssh
# a test CA and server certificate (their dates and fingerprints are masked in the transcript)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=test CA" -days 30 \
  -keyout /tmp/ca.key -out /etc/esetlog/tls/ca.pem >/dev/null 2>&1
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=syslog.example.test" \
  -keyout /etc/esetlog/tls/server.key -out /tmp/server.csr >/dev/null 2>&1
openssl x509 -req -in /tmp/server.csr -CA /etc/esetlog/tls/ca.pem -CAkey /tmp/ca.key -CAcreateserial -days 30 \
  -out /etc/esetlog/tls/server.crt >/dev/null 2>&1

# --- stand-ins: each notes how it was called; the agent's and systemd's report what a running appliance reports --------
mkdir -p "$STUB"
stub(){ # stub <name> [shell code run after the call is noted]
  printf '#!/bin/sh\nprintf "%%s %%s\\n" "%s" "$*" >> %s\n%s\nexit 0\n' "$1" "$CALLS" "${2:-}" > "$STUB/$1"; chmod 0755 "$STUB/$1"
}
stub systemctl 'case "$1" in is-active) echo active ;; is-enabled) echo enabled ;; show) echo "" ;; esac'
for s in nft rsyslogd keepalived sshd resolvectl networkctl chronyc timedatectl apt-get apt-mark logger journalctl agetty \
         hostnamectl systemd-run update-ca-certificates visudo systemd-analyze dig curl wget host; do stub "$s"; done
stub ip 'case "$*" in *"-o addr show"*|*"addr show"*|*"route show"*|*"-4 route"*) ;; esac'
stub dpkg-query 'case "$*" in *wazuh-agent*) printf "4.14.11-1" ;; esac'
printf '#!/bin/sh\nprintf "%%s %%s\\n" wazuh-control "$*" >> %s\ncase "$*" in "info -v") echo v4.14.11 ;; info) echo WAZUH_VERSION=\\"v4.14.11\\" ;; esac\nexit 0\n' "$CALLS" \
  > /var/ossec/bin/wazuh-control; chmod 0755 /var/ossec/bin/wazuh-control
export PATH="$STUB:$PATH"
# the agent's configuration as the first boot writes it, from this configuration
( . /etc/esetlog/config; . /usr/local/lib/esetlog/nodes.sh; . /usr/local/lib/esetlog/agentconf.sh; agent_conf_write ) >/dev/null 2>&1
/usr/local/sbin/esetlog-render >/dev/null 2>&1
mkdir -p "$BASE"; cp -a /etc/esetlog /var/ossec/etc /etc/systemd/network "$BASE/"; cp -a /etc/nftables.conf "$BASE/" 2>/dev/null

# --- the transcript ----------------------------------------------------------------------------------------------------
normalize(){ # what differs from run to run: times, dates, durations, fingerprints, certificates, temporary names; the
  # line of uptime changes its form with the time the machine has run (13 min, 3:05, 2 days), not only its numbers,
  # and df pads its columns to the widths of the sizes (another disk, other widths): one space between them
  sed -E -e 's/^ ?[0-9]{1,2}:[0-9]{2}:[0-9]{2} up .*load average.*$/<UPTIME>/' \
    -e '/^(overlay|tmpfs|\/dev\/[^ ]+) +[0-9.,]+[KMGTP]? /s/ +/ /g' \
    -e 's/[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}(:[0-9]{2})?(\.[0-9]+)?(Z|[+-][0-9]{2}:?[0-9]{2})?/<TIME>/g' \
    -e 's/[0-9]{4}\/[0-9]{2}\/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}/<TIME>/g' \
    -e 's/(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +[0-9]+ [0-9:]+ [0-9]{4}( GMT)?/<DATE>/g' \
    -e 's/[0-9]{4}-[0-9]{2}-[0-9]{2}/<DAY>/g' \
    -e 's/([0-9A-F]{2}:){8,}[0-9A-F]{2}/<FP>/g' -e 's/\b[0-9A-Fa-f]{32,}\b/<HEX>/g' \
    -e 's/^[A-Za-z0-9+\/=]{40,}$/<PEM>/' \
    -e 's/\/tmp\/tmp\.[A-Za-z0-9]+/<TMP>/g' -e "s/$(hostname)/<HOST>/g" \
    -e 's/[0-9]+ s ago/<N> s ago/g' -e 's/\(([0-9]+) s\)/(<N> s)/g'
}
mask_digits(){ sed -E 's/[0-9]+/<n>/g'; }
case_n=0
PREP=""; POST=""
run(){ # run [--digits] <arguments...>: one command from the baseline state; --digits masks every number of its output.
  # PREP: shell code run once the baseline is back (what the case is about); POST: shell code whose output is noted
  # after the command (what to look at afterwards). Both hold for the next run only
  local masked=0 out rc
  if [ "${1:-}" = --digits ]; then masked=1; shift; fi
  case_n=$((case_n + 1))
  rm -rf /etc/esetlog /var/ossec/etc /etc/systemd/network; cp -a "$BASE/esetlog" /etc/esetlog; cp -a "$BASE/etc" /var/ossec/etc
  cp -a "$BASE/network" /etc/systemd/network; [ ! -f "$BASE/nftables.conf" ] || cp -a "$BASE/nftables.conf" /etc/nftables.conf
  [ -z "$PREP" ] || eval "$PREP"
  : > "$CALLS"
  out=$(cd / && timeout 60 /usr/local/sbin/esetlog "$@" < /dev/null 2>&1); rc=$?
  {
    printf '### %s: esetlog' "$case_n"; printf ' [%s]' "$@"; printf '\n'
    echo "exit $rc"
    if [ "$masked" = 1 ]; then printf '%s\n' "$out" | normalize | mask_digits; else printf '%s\n' "$out" | normalize; fi
    echo "-- configuration:"; diff "$BASE/esetlog/config" /etc/esetlog/config | grep -E '^[<>]' | normalize || true
    echo "-- agent configuration:"; diff -r "$BASE/etc" /var/ossec/etc 2>&1 | grep -E '^[<>]|^Only' | normalize | head -n 40 || true
    echo "-- network files:"; diff -r "$BASE/network" /etc/systemd/network 2>&1 | grep -E '^[<>]|^Only' | normalize | head -n 20 || true
    echo "-- calls:"; normalize < "$CALLS" | sed -E 's/^(apt-get|systemd-run) .*/\1 .../' | head -n 40
    [ -z "$POST" ] || { echo "-- looked at:"; eval "$POST" 2>&1 | normalize; }
  } >> "$OUT"
  PREP=""; POST=""
}

: > "$OUT"
run
run help
run version
run show-config
run --digits status
run --digits doctor
run set-region de
run set-region fr
run set-region xx
run set-ecos-region us
run set-ecos-region zz
run set-sources "203.0.113.5"
run set-sources "not-an-address"
run set-test-sources ""
run set-test-sources "198.51.100.77 198.51.100.78"
run set-tenant 00000000-0000-4000-8000-000000000009
run set-tenant "not-a-tenant"
run set-retention 9
run set-retention 99
run set-dns "198.51.100.54 198.51.100.55"
run set-dns "bad"
run set-ntp "198.51.100.123"
run set-ntp "not an address"
run set-timezone Europe/Warsaw
run set-timezone No/Where
run set-update-hour 5
run set-update-hour 25
run set-wazuh 192.0.2.21,192.0.2.22 eset2
run set-wazuh "not-an-address"
run set-wazuh 203.0.113.9
run set-lan-gw 192.0.2.1
run set-lan-gw "bad"
run set-agent-name eset-renamed
run set-agent-name "bad name"
run set-enroll-password
run set-manager-ca
run set-delivery-guard off
run set-delivery-guard auto
run set-delivery-guard maybe
run agent-upgrade 99.1
run ssh-enable "bad source"
run ssh-keys-only
run ssh-disable
run task-types
run set-task-type
run set-task-type "Nightly scan" "Run command"
run set-task-type "Nightly scan" "No such type"
run del-task-type "Nightly scan"
run ha
run ha status
run edr-status
run edr-recommend off
run edr-recommend maybe
run cert-renew 0
run cert-forget-ca
run upgrade status
run upgrade /nonexistent.pgp
run wazuh-log 5
run nonjson 5
run rejected 5
run selfcheck-now
run no-such-command
# source lists the firewall would refuse (an entry that lies inside another one; addr.sh), and one it takes
run set-test-sources "198.51.100.0/24 198.51.100.77"
run set-test-sources "20.170.0.0/16"
run set-sources "203.0.113.0/24 203.0.113.9"
run ssh-enable "192.0.2.0/24 192.0.2.99"
run set-test-sources "198.51.100.77 198.51.100.77"

# --- the state as JSON, the report switch ----------------------------------------------------------------------------------
# every number is masked: they belong to the machine the test runs on (uptime, disk, sizes)
run --digits status --json
POST='rm -f /var/log/esetlog/state.log; /usr/local/sbin/esetlog-state --report; echo "lines reported with the report off: $(cat /var/log/esetlog/state.log 2>/dev/null | wc -l)"'
run set-state-report off
POST='rm -f /var/log/esetlog/state.log; /usr/local/sbin/esetlog-state --report; echo "lines reported: $(wc -l < /var/log/esetlog/state.log), as $(jq -r .collector_event /var/log/esetlog/state.log), file $(stat -c "%a %U:%G" /var/log/esetlog/state.log)"; rm -f /var/log/esetlog/state.log'
run set-state-report on
run set-state-report maybe

# --- the counts of the last full hour (esetlog-state): two ESET events, one of them cut short, a message in another
# format, two heartbeats and a task_run object of the appliance; nothing confirmed, so the oldest event that waits
# is of that hour. Not within the last ten seconds of an hour: the state counts the hour before its own start
state_fixture(){
  while [ "$(date -u +%M%S)" -ge 5950 ]; do sleep 1; done
  STATE_HOUR=/var/log/eset/eset-$(date -u -d "@$(( $(date +%s) - 3600 ))" +%Y%m%d-%H).json
  printf '%s\n' \
    '{"event_type":"Threat_Event","hostname":"pc-1","collector_id":"aaaa"}' \
    '{"event_type":"Audit_Event","detail":"cut","collector_truncated":"yes","collector_rest":"x","collector_id":"bbbb"}' \
    '{"collector_event":"unparsed","received":"2026-12-11T10:00:00Z","srcip":"198.51.100.1","format":"cef","message":"CEF:0|ESET|x"}' \
    '{"collector_event":"heartbeat","received":"2026-12-11T10:00:00Z","srcip":"198.51.100.1","tenant":"","message":"HEARTBEAT"}' \
    '{"collector_event":"heartbeat","received":"2026-12-11T10:05:00Z","srcip":"198.51.100.1","tenant":"","message":"HEARTBEAT"}' \
    '{"collector_event":"task_run","occured":"2026-12-11T10:01:00Z","user":"admin","collector_id":"cccc"}' > "$STATE_HOUR"
  chown esetlog:esetlog "$STATE_HOUR"; chmod 0640 "$STATE_HOUR"; rm -f /run/esetlog/hour-counts /var/lib/esetlog/delivered.json
}
PREP=state_fixture
POST='h=$(date -u -d "$(basename "$STATE_HOUR" .json | sed -E "s/^eset-([0-9]{4})([0-9]{2})([0-9]{2})-([0-9]{2})/\\1-\\2-\\3 \\4:00/")" +%Y-%m-%dT%H:00:00Z)
  /usr/local/sbin/esetlog-state | jq -c --arg h "$h" ".collector_state | {events_last_hour, heartbeats_last_hour,
    truncated_last_hour, unparsed_last_hour, oldest_is_that_hour: (.oldest_unconfirmed == \$h), age_known: (.oldest_unconfirmed_age_s >= 0)}"
  echo "counted once: $(cut -d" " -f3- /run/esetlog/hour-counts)"; rm -f "$STATE_HOUR" /run/esetlog/hour-counts'
run --digits status --json

# --- where an event is: three events of one hour (the first confirmed, the second fed, the third only written) and one
# in a packed file of the day before
TRACE=/var/log/eset/eset-20261211-10.json
trace_fixture(){
  local l1='{"event_type":"Threat_Event","hostname":"pc-1","object_uri":"file:///C:/x/trace-mark.exe","collector_id":"1111"}'
  local l2='{"event_type":"Threat_Event","hostname":"pc-2","object_uri":"file:///C:/x/trace-mark.exe","collector_id":"2222"}'
  local l3='{"event_type":"Audit_Event","detail":"trace-mark of an audit entry","collector_id":"3333"}'
  printf '%s\n' "$l1" "$l2" "$l3" > "$TRACE"; chown esetlog:esetlog "$TRACE"; chmod 0640 "$TRACE"
  printf '%s\n' '{"event_type":"Threat_Event","hostname":"pc-0","object_uri":"trace-mark.exe","collector_id":"0000"}' | gzip > /var/log/eset/eset-20261210-09.json.gz
  chown esetlog:esetlog /var/log/eset/eset-20261210-09.json.gz
  local ino; ino=$(stat -c %i "$TRACE"); mkdir -p /run/esetlog /var/lib/esetlog
  jq -cn --arg p "$TRACE" --argjson o $(( ${#l1} + 1 )) --argjson i "$ino" '{time: "2026-12-11T10:00:05Z", files: [{path: $p, offset: $o, ino: $i}]}' \
    > /var/lib/esetlog/delivered.json
  echo "$(( ${#l1} + ${#l2} + 2 )) $ino $TRACE" > /run/esetlog/fed
}
trace_clean(){ rm -f "$TRACE" /var/log/eset/eset-20261210-09.json.gz /var/lib/esetlog/delivered.json /run/esetlog/fed; }
PREP=trace_fixture; POST=trace_clean
run trace-event trace-mark
PREP=trace_fixture; POST=trace_clean
run trace-event "pc-2"
PREP=trace_fixture; POST=trace_clean
run trace-event "no such text anywhere"
# ... and the packed file was packed while the delivery guard was off: what it holds was fed, not confirmed
PREP='trace_fixture; echo eset-20261210-09.json.gz > /var/lib/esetlog/packed-fed'
POST='trace_clean; rm -f /var/lib/esetlog/packed-fed'
run trace-event trace-mark
run trace-event

# --- the support bundle: a mark is planted in every secret and in every record of single events; none may be in the
# bundle (its files are listed, and those holding a mark)
bundle_fixture(){
  local m=SECRETMARK
  printf "WAZUH_ENROLL_PASSWORD='%s-01'\nHA_PAIR_PASSWORD='%s-02'\nEDR_INSTALL_LINK='https://example.test/%s-03'\nEDR_MOK_PASSWORD='%s-04'\nSSH_ADMIN_PUBKEY='ssh-ed25519 %s05 x'\n" \
    "$m" "$m" "$m" "$m" "$m" >> /etc/esetlog/config
  printf '%s-06' "$m" > /var/ossec/etc/authd.pass; printf '001 x any %s-07\n' "$m" > /var/ossec/etc/client.keys
  printf '%s-08\n' "$m" >> /etc/esetlog/tls/server.key
  mkdir -p /etc/esetlog/pki /etc/esetlog/ha /var/lib/esetlog/ha/inbox /var/lib/esetlog/upgrade/rollback /var/lib/esetlog/edr
  printf '%s-09\n' "$m" > /etc/esetlog/pki/ca.key.enc; printf '%s-10\n' "$m" > /etc/esetlog/ha/peer_ed25519
  printf '%s-11\n' "$m" > /var/lib/esetlog/ha/inbox/1.settings; printf '%s-12\n' "$m" > /var/lib/esetlog/ha/work.5
  printf '%s-13\n' "$m" > /var/lib/esetlog/upgrade/rollback/config; printf 'MOK password %s-14\n' "$m" > /var/lib/esetlog/edr/mok-pending
  echo 1765400000 > /var/lib/esetlog/ha/settings.version
  printf '{"event_type":"Threat_Event","hostname":"%s-15"}\n' "$m" > "$TRACE"; chown esetlog:esetlog "$TRACE"
  printf '2026-12-11T10:00:00Z peer=198.51.100.9 %s-16\n' "$m" >> /var/log/esetlog/eset-nonjson.log
  printf '2026-12-11T10:00:00Z peer=198.51.100.9 tenant=t status=ok bytes=1 type=Threat_Event host=%s-17 sev=Warning\n' "$m" >> /var/log/esetlog/eset-audit.log
}
bundle_look(){
  local b; b=$(find /var/lib/esetlog/support -maxdepth 1 -name '*.tar.gz' | head -n 1)
  rm -rf /tmp/cli-bundle; mkdir -p /tmp/cli-bundle; tar -C /tmp/cli-bundle -xzf "$b"
  echo "rights: the bundle $(stat -c '%a %U:%G' "$b"), its directory $(stat -c '%a %U:%G' /var/lib/esetlog/support)"
  (cd /tmp/cli-bundle/*/ && find . -type f | LC_ALL=C sort)
  echo "files of the bundle holding a mark: $(grep -rl SECRETMARK /tmp/cli-bundle | wc -l)"
  grep -rl SECRETMARK /tmp/cli-bundle | sed 's|^/tmp/cli-bundle/[^/]*/|  |'
  echo "where the status showed the one-time password of the signing key: $(grep -h 'waits for confirmation' /tmp/cli-bundle/*/edr.txt | sed 's/.*next start: //')"
  echo "the shared settings' version went along (state of the pair): $(find /tmp/cli-bundle -name settings.version | wc -l)"
  rm -rf /tmp/cli-bundle /var/lib/esetlog/support /var/lib/esetlog/ha /var/lib/esetlog/upgrade /var/lib/esetlog/edr "$TRACE"
  sed -i '/SECRETMARK/d' /var/log/esetlog/eset-nonjson.log /var/log/esetlog/eset-audit.log
}
PREP=bundle_fixture; POST=bundle_look
run --digits support-bundle

if [ "${GOLDEN:-}" = write ]; then cp "$OUT" "$GOLD"; echo "cli: $case_n commands, golden file written ($GOLD)"; exit 0; fi
if diff -u "$GOLD" "$OUT" > /tmp/cli.diff; then echo "cli: $case_n commands, all as in the golden file"; exit 0; fi
echo "cli: $case_n commands, the transcript differs from the golden file:"; head -n 200 /tmp/cli.diff; exit 1
