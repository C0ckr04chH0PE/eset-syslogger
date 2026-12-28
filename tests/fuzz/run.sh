#!/usr/bin/env bash
# tests/fuzz/run.sh - fuzzing of the appliance's input handling, in a throwaway container: the receiver
# (rootfs/etc/rsyslog.conf with real rsyslogd, messages over TLS), the helper of the client tasks (esetlog-tasks),
# what a node takes from the other node of an HA pair (its settings, its state, its learned task types) and the lists
# of addresses (the installer's checks and esetlog's against each other and against nft). Every case in
# tests/fuzz/cases runs first and must pass; then generated cases for FUZZ_SECONDS in all (default 600), drawn from
# FUZZ_SEED (default: a new one, printed; CI gives the commit, so a commit always gives the same result). A generated
# case that fails is shrunk and written to OUT (default /tmp/fuzz-out): it goes into tests/fuzz/cases/<target>/ with
# the fix. tests/fuzz/fuzz.py says what each target checks.
#   docker run --rm --cap-add=NET_ADMIN -v "$PWD:/src:ro" debian:trixie bash -c 'apt-get update -qq &&
#     apt-get install -y -qq python3 rsyslog rsyslog-openssl openssl jq nftables dash bsdutils perl >/dev/null &&
#     bash /src/tests/fuzz/run.sh'
#   FUZZ_TARGETS   the targets (default: receiver tasks pair addr)
# Exit status: 0 every case passed, 1 a case failed, 2 could not run.
set -uo pipefail
SRC="$(cd "$(dirname "$0")/../.." && pwd)"
[ "$(id -u)" = 0 ] || { echo "run as root, in a throwaway container"; exit 2; }
[ -f /.dockerenv ] || [ "${CI:-}" = true ] || { echo "refused: this test installs the appliance's files; run it in a throwaway container"; exit 2; }
for c in python3 rsyslogd openssl jq nft dash logger setpriv runuser getent perl; do command -v "$c" >/dev/null || { echo "missing: $c"; exit 2; }; done
STUB=/tmp/fuzz-stubs; R=/tmp/fuzz-receiver; RPORT=16614

# --- the appliance: its files, accounts and the configuration of node a of an HA pair, as the first boot leaves it ---
cp -a "$SRC/rootfs/." /
getent group esetlog >/dev/null || groupadd -r esetlog
getent passwd esetlog >/dev/null || useradd -r -g esetlog -d /var/lib/esetlog-tasks -s /usr/sbin/nologin esetlog
getent group wazuh >/dev/null || groupadd -r wazuh
getent passwd sysadmin >/dev/null || useradd -m -s /bin/bash sysadmin
mkdir -p /var/log/eset /var/log/esetlog /var/lib/esetlog/ha /var/lib/esetlog-tasks /run/esetlog /etc/esetlog/tls /etc/esetlog/pki \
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
WAZUH_AGENT_NAME='eset-syslogger-a'
WAZUH_AGENT_GROUP='eset'
ESET_REGION='de'
ECOS_REGION='eu'
ESET_SYSLOG_SOURCES='20.170.86.116 4.184.232.133'
ECOS_SOURCES='51.144.165.221'
TEST_SOURCES='198.51.100.50'
ESET_TENANT_ID='00000000-0000-4000-8000-000000000001'
DNS_SERVERS='198.51.100.53'
NTP_SERVERS='198.51.100.123'
APT_MIRRORS='deb.debian.org security.debian.org'
UPDATE_HOUR='4'
AUTO_REBOOT='yes'
RETENTION_DAYS='7'
EVENTS_MAX_MB='4096'
DISK_HIGHWATER='80'
ADMIN_USER='sysadmin'
SSH_ALLOWED_FROM='192.0.2.0/24'
SSH_PASSWORD_LOGIN='no'
CERT_DAYS='730'
HA_MODE='a'
HA_PEER='192.0.2.12'
HA_VIP='198.51.100.20/24'
HA_PORT='6515'
HA_VRID='65'
CFG
chmod 0640 /etc/esetlog/config
mkdir -p /etc/systemd/network /etc/chrony
printf '[Match]\nMACAddress=02:00:00:00:00:01\n\n[Network]\nAddress=198.51.100.10/24\nGateway=198.51.100.1\nLinkLocalAddressing=no\nIPv6AcceptRA=no\nDNS=198.51.100.53\n' \
  > /etc/systemd/network/10-eth0.network
printf '[Match]\nMACAddress=02:00:00:00:00:02\n\n[Network]\nAddress=192.0.2.10/24\nLinkLocalAddressing=no\nIPv6AcceptRA=no\n' \
  > /etc/systemd/network/10-eth1.network
printf 'enroll-password' > /var/ossec/etc/authd.pass
printf "status='connected'\nlast_keepalive='2026-12-11 10:00:00'\nlast_ack='2026-12-11 10:00:00'\nmsg_count='5'\nmsg_sent='5'\nmsg_buffer='0'\n" \
  > /var/ossec/var/run/wazuh-agentd.state
: > /var/ossec/logs/ossec.log
printf 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITESTKEYTESTKEYTESTKEYTESTKEYTESTKEYTEST test@example\n' > /home/sysadmin/.ssh/authorized_keys
chown -R sysadmin:sysadmin /home/sysadmin/.ssh
printf 'Nightly scan"Run command"2026-12-01\n' > /etc/esetlog/tasks-taught
printf 'Weekly scan"On-demand scan"2026-12-01\n' > /var/lib/esetlog-tasks/learned
chown esetlog:esetlog /var/lib/esetlog-tasks/learned
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=test CA" -days 30 \
  -keyout /tmp/ca.key -out /etc/esetlog/tls/ca.pem >/dev/null 2>&1
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=syslog.example.test" \
  -keyout /etc/esetlog/tls/server.key -out /tmp/server.csr >/dev/null 2>&1
openssl x509 -req -in /tmp/server.csr -CA /etc/esetlog/tls/ca.pem -CAkey /tmp/ca.key -CAcreateserial -days 30 \
  -out /etc/esetlog/tls/server.crt >/dev/null 2>&1

# --- stand-ins for what touches the system: the services, the firewall, the network, the package manager ----------
mkdir -p "$STUB"
stub(){ printf '#!/bin/sh\n%s\nexit 0\n' "${2:-}" > "$STUB/$1"; chmod 0755 "$STUB/$1"; }
stub systemctl 'case "$1" in is-active) echo active ;; is-enabled) echo enabled ;; esac'
for s in nft rsyslogd keepalived sshd resolvectl networkctl chronyc timedatectl apt-get apt-mark journalctl agetty \
         hostnamectl systemd-run update-ca-certificates visudo systemd-analyze dig curl wget host ip logger; do stub "$s"; done
stub dpkg-query 'case "$*" in *db:Status-Status*) for a in "$@"; do case "$a" in -*|*"{"*) ;; *) printf "%s installed\n" "$a" ;; esac; done ;; *wazuh-agent*) printf "4.14.12-1" ;; esac'
printf '#!/bin/sh\ncase "$*" in "info -v") echo v4.14.12 ;; esac\nexit 0\n' > /var/ossec/bin/wazuh-control; chmod 0755 /var/ossec/bin/wazuh-control
( export PATH="$STUB:$PATH"; . /etc/esetlog/config; . /usr/local/lib/esetlog/nodes.sh; . /usr/local/lib/esetlog/agentconf.sh; agent_conf_write ) >/dev/null 2>&1

# --- the receiver: the appliance's configuration with its paths in a directory (tests/receiver/conf.sh) -------------
# shellcheck source=tests/receiver/conf.sh
. "$SRC/tests/receiver/conf.sh"
receiver_conf "$SRC" "$R" "$RPORT" || { echo "the receiver's configuration could not be prepared"; exit 2; }

# shellcheck disable=SC2086  # the targets are words
python3 -B "$SRC/tests/fuzz/fuzz.py" --src "$SRC" --seconds "${FUZZ_SECONDS:-600}" --seed "${FUZZ_SEED:-}" \
  --out "${OUT:-/tmp/fuzz-out}" --stubs "$STUB" --receiver "$R" --port "$RPORT" ${FUZZ_TARGETS:-receiver tasks pair addr}
