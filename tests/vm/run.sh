#!/usr/bin/env bash
# tests/vm/run.sh - the appliance on virtual machines: installed from its installer ISO, then put through what it
# must stand. The machines run with QEMU and KVM in a container (tests/vm/inside.sh), a Wazuh manager with the
# appliance's rules in another one; the events of every stream are counted in the manager's archive.
#   tests/vm/run.sh <scenario> <directory>     <directory>: a test build made by tests/vm/build.sh
# The directory holds installer.iso and the file versions (this version, a later one), and what a scenario needs
# of: update-next.pgp (the later version), update-this.pgp (this version), update-other.pgp and update-broken.pgp
# (packages an appliance must refuse), update-removed.pgp (signed with a key the later version takes away: refused
# after the upgrade and after its rollback), test-key.pgp. The steps that need a missing file are left out, so a
# directory with the signed files of a release (its ISO as installer.iso, its package as update-this.pgp, no test
# key) tries the release itself: single installs it, from-release upgrades the release before it with its package.
# Scenarios:
#   single        one appliance: unattended installation, the first start, the health check, a stream with every
#                 event counted at the manager, where an event is (trace-event), the state as JSON and at the
#                 manager, a support bundle without this run's passwords (the receiver's log in it without the
#                 errors of a start before the first start gave the receiver its files, its package list without
#                 a package the first start removed), a port scan from an allowed and from a foreign source, a
#                 restart under a stream (the receiver refuses connections only for a moment before the reset), a
#                 power cut under a stream (the login screen of the next start names the last event and no agent
#                 state while the agent does not run), the manager cut off under a stream, upgrade packages with a
#                 foreign signature and with a changed byte refused, an upgrade and a rollback under a stream, the
#                 power button
#   pair          two appliances as an HA pair: pairing at the first start of node b (its installation summary shows
#                 no test sources of its own, the console of a node keeps its first start's notice and steps, and the
#                 manager refuses no enrollment for a missing password), a stream to the shared address, a power cut
#                 of the active node under a stream (its login screen read as in single), a setting carried to the
#                 other node, an upgrade of the pair under a stream
#   store         one appliance with a small event store and the manager cut off: the store stays within its limit
#                 and the appliance keeps receiving; what is left arrives when the manager is back
#   restore       one appliance with settings changed after its installation (a network among the test sources),
#                 exported (esetlog config-export), then lost: a new one installed from the ISO with the exported
#                 settings and the passwords filled in, the time measured; with the commands the export lists it has
#                 the same settings (its own export is the same), the health check passes, a stream arrives
#   firstboot     one appliance installed while its way out to the Debian mirrors is refused: the first start installs
#                 nftables from the installer medium, stops ("[firstboot <time>] FAILED (exit" on the serial
#                 console), names the packages it could not install and does not restart (QEMU's RESET events); its
#                 fallback ruleset answers no ping and no TCP SYN to 22 and 6514 from the WAN or the LAN side. A login
#                 on its console finds the login screen redrawn with FIRST BOOT FAILED and the remedy (the banner's
#                 state, written to the serial port) and only the local resolver listening (the NTP client's socket
#                 aside), then restarts it: the fallback ruleset is loaded again, and the login screen the failed
#                 first start drew names nftables active. With the way open again,
#                 esetlog firstboot-retry typed on the console finishes it (the base packages installed, nothing of
#                 the Debian image left to upgrade, the health check passes, a stream arrives). Then two packages
#                 removed from the running appliance: the self-check, the banner, doctor and the manager (rules
#                 100686, 100687) say so, and the update window installs them and restarts the appliance (the login
#                 screen after it names the result of the window's update). Then installed again with the way open, and
#                 a power cut as its first start begins the agent's step: the next start shows FIRST BOOT FAILED and the
#                 remedy on the login screen (as the getty of the serial console prints it), esetlog firstboot-retry
#                 typed on the console finishes it and the appliance restarts by itself (the health check passes, a
#                 stream arrives). Then once more, with a power cut while cloud-init's package stage unpacks: at the
#                 next start the first start finishes dpkg's run, goes on and restarts the appliance, and dpkg --audit
#                 finds nothing
#   agent-choice  one appliance installed with a Wazuh agent version that does not exist (WAZUH_AGENT_VERSION=4.99.0):
#                 the first start stops ("[firstboot <time>] FAILED (exit" on the serial console), names that version
#                 and does not restart; then one installed with an older agent (WAZUH_AGENT_VERSION=4.9.2) while
#                 packages.wazuh.com alone is refused: the first start stops at the agent's download and does not
#                 restart, and its login screen is checked as in firstboot; with the way open again, esetlog
#                 firstboot-retry typed on the console downloads the agent (needs the internet) and pins it, the health
#                 check passes, a stream arrives, esetlog status and esetlog config-export name that agent. With
#                 update-next.pgp, an upgrade of the appliance keeps that agent. Then esetlog agent-upgrade to the
#                 manager's version: the agent pinned again, what the command opened closed again, the agent
#                 connected, esetlog status and esetlog config-export name it, the health check passes, a stream arrives
#   from-release  one appliance installed from the ISO of a published release (PREVIOUS=<that ISO>), given the test
#                 key and what 1.5.1 leaves on some appliances (WAZUH_VERSION naming another agent, chrony's leap
#                 second zone right/UTC), then upgraded to this tree under a stream, which puts both right.
#                 With BROKEN=packages, jq, rsyslog-openssl and cron are removed from the release first (the
#                 receiver no longer listens: an appliance whose first start had no Debian mirror, before 1.5.0;
#                 from 1.5.0 on as if removed by hand) and the upgrade runs without a stream: they must be installed
#                 before its restart (from a release of 1.5.0 or later by its update window, before the upgrade;
#                 from an older one by the apply step of this version, cron without the mail server it recommends:
#                 only such a run tests that step) and the upgrade kept, not taken back by its check
#   pair-from-release   the same for an HA pair: both nodes from the published ISO, then the upgrade of the pair
#                 (the standby node first, so for a while the nodes run different versions); then an upgrade to the
#                 later version that stops half-way (the window of the active node is ended) and is finished by
#                 running it again
#   load          measurements, not a test of the checks above: one appliance (CPUS, MEM) under the streams of LOAD,
#                 "<events a second>:<seconds>[:<bytes an event>]" each, one after the other (default: 10, 100 and
#                 250 a second for half an hour each and 500 and 1000 a second for five minutes, events of 500
#                 bytes; 100 a second of 7000 bytes for ten minutes), then BACKLOG events of 500 bytes (default
#                 1000000) sent as fast as the receiver takes them while the manager is away. For each: what the
#                 receiver took a second, how long after the stream all of it was in the event files and how long
#                 until the manager had confirmed it, the most that waited to be fed, the processor's share, the
#                 memory left, the feed's speed the guard measured, the counters of the receiver's queue (the
#                 lines go to load.txt in the run's logs as well)
#   outage        the manager away for OUTAGE_MINUTES (default 1440, a day) under OUTAGE_RATE events a second
#                 (default 5): the events wait, the appliance stays healthy apart from the missing manager, and
#                 everything arrives when it is back. Started with KEEP=1, a run whose script ended early (a
#                 closed terminal) is taken up again with RESUME=<its number>: the machine, the sender and the
#                 manager go on in their containers meanwhile
# Every upgrade of an appliance in these scenarios must keep its agent (its version, its hold and its lines in dpkg's
# log as before it), and every first start of this tree must leave nothing of its medium in /var/cache/esetlog.
# Under a break (restart, power cut) the sender loses what it had handed to its system for a connection that then
# ended: such events never reached the receiver, and ESET sends again what it could not deliver. The tests therefore
# ask: everything sent before the break is in the event files, everything the receiver wrote reached the manager,
# and what arrived twice stays within what the guard feeds again (docs/OPERATIONS.md, "Delivery to the manager").
# A power cut here ends the machine's process: what the appliance had not yet written is gone, as with real power;
# what it had written without syncing survives on this host, so the test shows the recovery, not the sync itself.
#   MAX_LINES       load and outage: logcollector.max_lines of the appliance (default 2000), the delivery guard's
#                   doses a quarter of it; set in the guard's environment for measuring other doses
#   VARIANT         the machine variant (tests/vm/inside.sh; default pve-uefi-sb: UEFI with Secure Boot)
#   MANAGER_IMAGE   the manager's image (default wazuh/wazuh-manager:4.14.12, by digest)
#   OUT             where the logs of the run go (default: a new directory under ${TMPDIR:-/tmp})
#   KEEP=1          keep the containers for a look
# Exit status: 0 passed, 1 failed, 2 could not run, 77 no KVM for containers on this host (nothing was tested).
# Needs Docker with /dev/kvm and the internet (the appliances install their packages from the Debian mirrors).
set -uo pipefail
SCEN=${1:-}; B=${2:-}
case "$SCEN" in single|pair|store|restore|firstboot|agent-choice|from-release|pair-from-release|load|outage) ;; *) awk 'NR == 1 {next} !/^#/ {exit} {sub(/^# ?/, ""); print}' "$0"; exit 2 ;; esac
[ -d "$B" ] || { echo "no such directory: $B (tests/vm/build.sh makes one)"; exit 2; }
B=$(cd "$B" && pwd); cd "$(dirname "$0")/../.." || exit 2
SRC=$(pwd)
command -v docker >/dev/null || { echo "needs docker"; exit 2; }
case "$(uname -s)" in MINGW*|MSYS*) export MSYS_NO_PATHCONV=1 ;; esac
dv(){ if command -v cygpath >/dev/null; then cygpath -m "$1"; else printf '%s' "$1"; fi; }   # a path Docker takes
VARIANT=${VARIANT:-pve-uefi-sb}
MANAGER_IMAGE=${MANAGER_IMAGE:-wazuh/wazuh-manager:4.14.12@sha256:f7886406c49da4aa4fe3636f3e9e2d564c8b97c45e72c28d6c73f011114a2290}
ISO=$B/installer.iso
case "$SCEN" in *from-release) ISO=${PREVIOUS:-}; [ -f "$ISO" ] || { echo "$SCEN: PREVIOUS=<installer ISO of the published release>"; exit 2; } ;; esac
[ -f "$ISO" ] || { echo "no $ISO (tests/vm/build.sh makes it)"; exit 2; }
{ read -r V; read -r NEXT; } < "$B/versions" || { echo "no $B/versions (tests/vm/build.sh writes it)"; exit 2; }
RUN=${RESUME:-$(date -u +%H%M%S)}; R="V$RUN"
[ -z "${RESUME:-}" ] || KEEP=1               # the containers of a run that is taken up again are never removed here
NET=esetlog-vm-$RUN; M=esetlog-vm-manager-$RUN; C=esetlog-vm-$RUN
IMG=esetlog-vm-test:$(sha256sum tests/vm/Dockerfile | cut -c1-12)
PASSWORD="enroll-$(head -c 32 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | cut -c1-20)"
OUT=${OUT:-${TMPDIR:-/tmp}/esetlog-vm-$SCEN-$RUN}; mkdir -p "$OUT" || exit 2
WANA=198.51.100.11; LANA=192.0.2.11; VIP=198.51.100.10; SRC_OK=198.51.100.1; SRC_FOREIGN=198.51.100.2; LAN_HOST=192.0.2.1

if [ -z "${RESUME:-}" ]; then
  docker image inspect "$IMG" >/dev/null 2>&1 || { echo "building the image $IMG"; docker build -q -t "$IMG" "$(dv "$SRC/tests/vm")" >/dev/null || { echo "the image could not be built"; exit 2; }; }
  docker run --rm "$IMG" true || { echo "a container of the image $IMG does not start"; exit 2; }
  docker run --rm --device /dev/kvm "$IMG" test -c /dev/kvm 2>/dev/null || { echo "no /dev/kvm for containers on this host: the machine tests did not run"; exit 77; }
fi

fails=0
ok(){ echo "  ok   $*"; }
bad(){ echo "  FAIL $*"; fails=$((fails + 1)); }
phase(){ echo; echo "== [$(date -u +%T)] $*"; }
vm(){ docker exec -e T -e MEM -e CPUS -e DISK_GB "$C" bash /src/tests/vm/inside.sh "$@"; }
g(){ vm guest "$@"; }                       # g <node> '<commands for a root shell of the appliance>'
manager_log(){ # the manager's whole log: the parts its rotation packed (at midnight UTC) first, then the current one
  docker exec "$M" sh -c "find /var/ossec/logs -type f -name 'ossec-[0-9]*.log*' ! -samefile /var/ossec/logs/ossec.log -exec zcat -f {} + 2>/dev/null
    cat /var/ossec/logs/ossec.log" 2>/dev/null; }
cleanup(){
  docker cp -q "$C:/out/." "$(dv "$OUT")/" 2>/dev/null
  manager_log > "$OUT/manager-ossec.log"
  [ -n "${KEEP:-}" ] || { docker rm -f "$C" "$M" >/dev/null 2>&1; docker network rm "$NET" >/dev/null 2>&1; }
  echo "logs of the run: $OUT"
}
trap cleanup EXIT

echo "run $RUN: scenario $SCEN, variant $VARIANT, version $V (later version for the upgrade: $NEXT), ISO $(basename "$ISO") ($(sha256sum "$ISO" | cut -c1-12)); the logs go to $OUT"

if [ -n "${RESUME:-}" ]; then
  # an outage run started with KEEP=1 whose script ended early is taken up where it was (the machine, the sender
  # and the manager went on in their containers)
  [ "$SCEN" = outage ] || { echo "RESUME takes up a run of the outage scenario"; exit 2; }
  if ! docker exec "$C" test -s /w/outage-cut 2>/dev/null || ! docker exec "$M" true 2>/dev/null; then
    echo "run $RUN has no kept containers with an outage under way"; exit 2; fi
else

# --- the manager: enrollment with a password, as the appliance enrolls; every event in the archive; the rules ----
docker network create "$NET" >/dev/null || exit 2
docker run -d --name "$M" --network "$NET" "$MANAGER_IMAGE" >/dev/null || exit 2
ready(){ docker exec "$M" test -S /var/ossec/queue/sockets/logtest 2>/dev/null && docker exec "$M" pgrep -x wazuh-authd >/dev/null 2>&1; }
for _ in $(seq 1 90); do ready && break; sleep 2; done
# the vulnerability scanner of the image is turned off: it downloads its feeds and writes gigabytes an hour to the
# host's disk, and the tests count events only
docker cp -q "$(dv "$SRC/wazuh/eset-syslogger-rules.xml")" "$M:/var/ossec/etc/rules/eset-syslogger-rules.xml" || exit 2
docker exec "$M" bash -c "chown root:wazuh /var/ossec/etc/rules/eset-syslogger-rules.xml && chmod 0660 /var/ossec/etc/rules/eset-syslogger-rules.xml &&
  sed -i 's|<use_password>no</use_password>|<use_password>yes</use_password>|; s|<logall_json>no</logall_json>|<logall_json>yes</logall_json>|' /var/ossec/etc/ossec.conf &&
  sed -i '/<vulnerability-detection>/,/<\/vulnerability-detection>/ s|<enabled>yes</enabled>|<enabled>no</enabled>|' /var/ossec/etc/ossec.conf &&
  echo '$PASSWORD' > /var/ossec/etc/authd.pass && chown root:wazuh /var/ossec/etc/authd.pass && chmod 0640 /var/ossec/etc/authd.pass &&
  /var/ossec/bin/wazuh-control restart" >/dev/null 2>&1
sleep 10; for _ in $(seq 1 90); do ready && break; sleep 2; done
ready || { echo "the manager container $M is not ready (do the rules load? docker logs $M)"; exit 2; }
# the long scenarios send millions of test events: the archive counts them, no alert each (level 3) is written
case "$SCEN" in load|outage) docker exec "$M" bash -c "sed -i 's|<log_alert_level>3</log_alert_level>|<log_alert_level>4</log_alert_level>|' /var/ossec/etc/ossec.conf && /var/ossec/bin/wazuh-control restart" >/dev/null 2>&1
  sleep 10; for _ in $(seq 1 90); do ready && break; sleep 2; done; ready || { echo "the manager container $M is not ready"; exit 2; } ;; esac
# the agent group the appliances enroll into (wazuh/README.md, "Agent group and enrollment")
docker exec "$M" /var/ossec/bin/agent_groups -a -g eset-syslogger -q >/dev/null 2>&1 || { echo "the agent group could not be made on the manager"; exit 2; }
MIP=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NET\").IPAddress}}" "$M")
MV=$(docker exec "$M" /var/ossec/bin/wazuh-control info -v 2>/dev/null)

# --- the machines' container ------------------------------------------------------------------------------------
docker run -d --init --name "$C" --network "$NET" --device /dev/kvm --device /dev/net/tun --cap-add NET_ADMIN --sysctl net.ipv4.ip_forward=1 \
  -v "$(dv "$SRC"):/src:ro" "$IMG" sleep infinity >/dev/null || exit 2
# the files go in with docker cp (a large file read through a shared folder fails on some hosts)
docker cp -q "$(dv "$ISO")" "$C:/iso/installer.iso" || exit 2
for f in update-this update-next update-other update-removed update-broken test-key; do
  [ ! -f "$B/$f.pgp" ] || docker cp -q "$(dv "$B/$f.pgp")" "$C:/pkg/$f.pgp" || exit 2
done
vm net "$MIP" "$PASSWORD" "$RUN" || { echo "the test network could not be made"; exit 2; }
echo "the Wazuh manager $MV and the machines' container are up"

fi

# --- what the tests ask -----------------------------------------------------------------------------------------
arrived(){ # arrived <marker>: the marker's events in the manager's archive, one line for each archived event
  # (the archive of the day, which archives.json names as well, and those of earlier days, packed or not yet)
  docker exec "$M" sh -c "cur=\$(readlink -f /var/ossec/logs/archives/archives.json)
    { find /var/ossec/logs/archives -type f '(' -name 'ossec-archive-*.json' -o -name 'ossec-archive-*.json.gz' ')' ! -samefile \"\$cur\" -exec zcat -f {} + 2>/dev/null; cat \"\$cur\"; } | sed -n 's/.*\\($1-[0-9]\\{7\\}\\).*/\\1/p'"; }
written(){ # written "<node> ..." <marker>: the marker's events in the event files of these appliances
  # (also in the files of earlier days, which the retention packs once the manager has confirmed them)
  local n; for n in $1; do T=300 g "$n" "{ cat /var/log/eset/eset-*.json; zcat -f /var/log/eset/eset-*.json.gz 2>/dev/null; } | sed -n 's/.*\\($2-[0-9]\\{7\\}\\).*/\\1/p'"; done; }
in_files(){ # in_files <node> <marker> <count> <seconds>: until that many of the marker's events are in the event files;
  # sets IN_FILES (the receiver writes what it has read with a delay when much comes at once)
  local t0; t0=$(date +%s); IN_FILES=0
  while :; do
    IN_FILES=$(written "$1" "$2" | LC_ALL=C sort -u | wc -l); [ "$IN_FILES" -lt "$3" ] || return 0
    [ $(( $(date +%s) - t0 )) -lt "$4" ] || return 1; sleep 5
  done; }
settled(){ # settled <node> <seconds>: until the guard has fed everything and the manager has confirmed it
  local t0 s=""; t0=$(date +%s)
  while [ $(( $(date +%s) - t0 )) -lt "$2" ]; do
    s=$(g "$1" 'esetlog status --json | jq -r ".collector_state | \"\(.unfed_bytes) \(.unconfirmed_bytes) agent \(.agent_status), feeding \(.feeding)\""' 2>/dev/null)
    case "$s" in "0 0 "*) return 0 ;; esac
    sleep 5
  done
  echo "       not settled after $2 s: unfed and unconfirmed bytes ${s:-(no answer)}"; return 1; }
fed_up(){ # fed_up <node> <bytes> <seconds>: until no more than <bytes> wait to be fed (a backlog is gone, a stream goes on)
  local t0 u=""; t0=$(date +%s)
  while [ $(( $(date +%s) - t0 )) -lt "$3" ]; do
    u=$(g "$1" 'esetlog status --json | jq -r .collector_state.unfed_bytes' 2>/dev/null)
    case "$u" in ""|*[!0-9]*) ;; *) [ "$u" -gt "$2" ] || return 0 ;; esac
    sleep 10
  done
  echo "       still ${u:-?} bytes wait to be fed after $3 s"; return 1; }
sent(){ # sent <sender's output>: the number of its last event
  local n; n=$(sed -n 's/^sent [0-9]* events ([A-Za-z0-9]*-[0-9]* to [A-Za-z0-9]*-\([0-9]*\)).*/\1/p' <<< "$1" | tail -n 1); echo $(( 10#${n:-0} )); }
counted(){ # counted <what> <marker> <last> [seconds] [twice]: every event 1..<last> in the manager's archive, and
  # none twice (twice: after a break some may come again)
  local t0 out=""; t0=$(date +%s)
  [ "$3" -gt 0 ] || { bad "$1: the sender sent nothing"; return 1; }
  while :; do
    out=$(arrived "$2" | sh tests/load/count.sh "$2" 1 "$3") && break
    [ $(( $(date +%s) - t0 )) -lt "${4:-90}" ] || { bad "$1: events are missing at the manager"; sed 's/^/       /' <<< "$out"; return 1; }
    sleep 5
  done
  if grep -q '^  more than once: 0$' <<< "$out"; then ok "$1: all $3 events at the manager, none twice"
  elif [ "${5:-}" = twice ]; then ok "$1: all $3 events at the manager ($(sed -n 's/^  more than once: \([0-9]*\).*/\1/p' <<< "$out") of them twice)"
  else bad "$1: all $3 events at the manager, but some twice with nothing that broke"; sed 's/^/       /' <<< "$out"; fi
}
after_break(){ # after_break <what> <sender> <node> <marker> <last> <before> <most twice>: see the head of this file
  local what=$1 name=$2 node=$3 mark=$4 last=$5 before=$6 most=$7 n lo hi broke twice
  [ "$last" -gt 0 ] || { bad "$what: the sender did not end in time, there is no count of what it sent"; return; }
  written "$node" "$mark" | LC_ALL=C sort -u > "$OUT/$name-written.txt"
  arrived "$mark" | LC_ALL=C sort > "$OUT/$name-arrived.txt"
  seq -f "$mark-%07.0f" 1 "$last" | LC_ALL=C sort > "$OUT/$name-sent.txt"
  # what the sender counted as sent and the receiver never wrote
  LC_ALL=C comm -23 "$OUT/$name-sent.txt" "$OUT/$name-written.txt" > "$OUT/$name-not-received.txt"
  n=$(wc -l < "$OUT/$name-not-received.txt"); broke=$(vm send-broke "$name")
  if [ "$n" = 0 ]; then ok "$what: the receiver wrote all $last events the sender sent"
  else
    lo=$(( 10#$(head -n 1 "$OUT/$name-not-received.txt" | sed 's/.*-//') )); hi=$(( 10#$(tail -n 1 "$OUT/$name-not-received.txt" | sed 's/.*-//') ))
    if [ "$lo" -gt "$before" ] && [ "$broke" -gt 0 ] && [ "$hi" -lt "$broke" ]; then
      ok "$what: everything sent before the break is in the event files (up to number $before) and everything after it (from $broke); $n events in between were in a connection that ended (numbers $lo to $hi)"
    else bad "$what: $n events are not in the event files outside the break (numbers $lo to $hi; sent before the break: up to $before; the sender met its last error at $broke)"; fi
  fi
  # what the receiver wrote and the manager never got
  n=$(LC_ALL=C comm -23 "$OUT/$name-written.txt" <(LC_ALL=C sort -u "$OUT/$name-arrived.txt") | tee "$OUT/$name-lost.txt" | wc -l)
  if [ "$n" = 0 ]; then ok "$what: every event the receiver wrote reached the manager ($(wc -l < "$OUT/$name-written.txt"))"
  else bad "$what: $n events the receiver wrote did not reach the manager: $(head -n 5 "$OUT/$name-lost.txt" | tr '\n' ' ')"; fi
  twice=$(uniq -d "$OUT/$name-arrived.txt" | wc -l)
  if [ "$twice" -le "$most" ]; then ok "$what: $twice events arrived twice (fed again from the confirmed positions; at most $most expected)"
  else bad "$what: $twice events arrived twice, more than the $most the guard should feed again"; fi
}
doctor(){ # doctor <node> <what>
  local out; out=$(T=180 g "$1" 'esetlog doctor; echo "rc=$?"' 2>&1)
  if grep -q '^rc=0$' <<< "$out"; then ok "$2: the health check passes ($(grep -c '^OK' <<< "$out") checks)"
  else bad "$2: the health check does not pass"; grep -E '^(FAIL|     |rc=)' <<< "$out" | sed 's/^/       /'; [ -n "$out" ] || echo "       (no answer)"; fi; }
helpers(){ # helpers <node> <what>: the timers' helpers run once more by their own units, and no unit has failed
  local out
  out=$(T=300 g "$1" 'for u in esetlog-precreate esetlog-cleanup esetlog-selfcheck esetlog-state; do systemctl start "$u.service" || echo "$u.service did not run"; done
systemctl --failed --no-legend --plain | cut -d" " -f1' 2>&1)
  if [ -z "$out" ]; then ok "$2: the helpers of the event store run in their units, no unit has failed"
  else bad "$2: $(tr '\n' ' ' <<< "$out")"; fi; }
installed(){ # installed <node> <variant>: what the machine and the installed system say
  local info failed want_fw=bios want_sb=none
  case "$2" in pve-uefi-sb) want_fw=uefi; want_sb=1 ;; libvirt-uefi|nvme-uefi|vmware-sata) want_fw=uefi; want_sb=0 ;; esac
  info=$(g "$1" '
f=$(ls /sys/firmware/efi/efivars/SecureBoot-* 2>/dev/null | head -n 1)
echo "firmware=$([ -d /sys/firmware/efi ] && echo uefi || echo bios) secureboot=$([ -n "$f" ] && od -An -t u1 -j 4 -N 1 "$f" | tr -d " " || echo none)"
echo "version=$(cat /etc/esetlog/version)"
echo "failed=$(systemctl --failed --no-legend --plain | cut -d" " -f1 | tr "\n" " ")"
echo "detail: kernel $(uname -r), lockdown $(cat /sys/kernel/security/lockdown 2>/dev/null | grep -o "\[[a-z]*\]"), agent $(/var/ossec/bin/wazuh-control info -v 2>/dev/null), $(systemd-detect-virt), disk $(lsblk -dn -o NAME,SIZE,TRAN | head -n 1 | tr -s " "), memory $(awk "/^MemTotal:/ {print int(\$2 / 1024)}" /proc/meminfo) MB"
echo "listens: $(ss -Hlntu | awk "{print \$1 \" \" \$5}" | sort -u | tr "\n" ";" | sed "s/;\$//; s/;/; /g")"
echo "mailserver=$(dpkg-query -W -f "\${db:Status-Abbrev}\${Package}\n" "exim4*" bsd-mailx postfix 2>/dev/null | sed -n "s/^ii *//p" | tr "\n" " ")"
echo "cache=$(find /var/cache/esetlog 2>/dev/null | head -n 5 | tr "\n" " ")"')
  if grep -q "^firmware=$want_fw secureboot=$want_sb\$" <<< "$info"; then ok "node $1 runs on the firmware asked for ($(sed -n 's/^firmware=//p' <<< "$info" | sed 's/ secureboot=/, Secure Boot variable /'))"
  else bad "node $1: firmware $want_fw with Secure Boot variable $want_sb expected, found: $(sed -n 1p <<< "$info")"; fi
  IVER=$(sed -n 's/^version=//p' <<< "$info"); failed=$(sed -n 's/^failed=//p' <<< "$info")
  # a release before 1.2.0 came with the mail server that cron recommends: with IPv6 off its daemon gives up about
  # five minutes after its start and its unit shows as failed from then on; 1.2.0 removes the mail server
  if [ "$IVER" != "$V" ] && [ "$IVER" != "$NEXT" ]; then failed=${failed//exim4.service/}; fi
  if [ -z "${failed// /}" ]; then ok "node $1: no failed unit"; else bad "node $1: failed units: $failed"; fi
  echo "       $(sed -n 's/^detail: //p' <<< "$info")"
  echo "       listening sockets: $(sed -n 's/^listens: //p' <<< "$info")"
  # from 1.2.0 on no mail server comes with cron (an appliance of an earlier release still has it until its upgrade);
  # what the installer of this tree puts into /var/cache/esetlog (the agent's package, the nftables packages) is gone
  # once the first start has finished (not asked of an earlier release)
  if [ "$IVER" = "$V" ] || [ "$IVER" = "$NEXT" ]; then
    grep -q '^mailserver=$' <<< "$info" && ok "node $1: no mail server installed" || bad "node $1: a mail server is installed: $(sed -n 's/^mailserver=//p' <<< "$info")"
    grep -q '^cache=$' <<< "$info" && ok "node $1: the first start left nothing of the installer medium (/var/cache/esetlog)" ||
      bad "node $1: the first start left $(sed -n 's/^cache=//p' <<< "$info")"
  fi
  # the packages of the installed appliance with their versions, as the first start took them from the mirrors: those
  # dpkg has installed (one that was removed, as chrony removes systemd-timesyncd, keeps a line with its configuration)
  g "$1" 'dpkg-query -W -f="\${db:Status-Status}\t\${Package}\t\${Version}\n" | sed -n "s/^installed\t//p"' \
    > "$OUT/appliance-$1.packages" 2>/dev/null
  if [ ! -s "$OUT/appliance-$1.packages" ]; then bad "node $1: no list of its installed packages"
  elif grep -q '^systemd-timesyncd[[:space:]]' "$OUT/appliance-$1.packages"; then
    bad "node $1: its list of installed packages names systemd-timesyncd, which the first start removes"
  else ok "node $1: its package list names installed packages only, $(wc -l < "$OUT/appliance-$1.packages") of them"; fi
}
stream(){ # stream <what> <sender> <target> <marker> <rate> <seconds>: a stream with nothing breaking; sets LAST
  # (a sender ends in order: it waits up to 300 s until the receiver has read everything, so every wait for a
  # sender in this file is longer than that)
  local out n
  vm send "$2" "$3" "$4" --rate "$5" --seconds "$6" --ca /w/ca.pem --name syslog.vm.test
  out=$(vm send-wait "$2" $(( $6 + 330 ))); LAST=$(sent "$out"); echo "       $(tail -n 1 <<< "$out")"
  for n in $NODES; do settled "$n" 180 || true; done
  counted "$1" "$4" "$LAST"
}
hastate(){ # hastate <node>: paired, role, the other node's role, settings and certificate in step, as the state says
  g "$1" 'esetlog status --json | jq -r ".collector_state | \"\(.ha_paired) \(.ha_role) \(.ha_peer_role) \(.ha_settings) \(.ha_certificate)\""' 2>/dev/null; }
role(){ g "$1" 'esetlog ha role --short' 2>/dev/null; }
ha_diag(){ # ha_diag <what esetlog said to the change>: why a shared setting did not reach the other node: the end of
  # esetlog's answer, then the clock and the settings version of each node beside the host's clock, and its pair log
  echo "       esetlog said: $(printf '%s' "$1" | tail -n 2 | tr '\n' ' ' | cut -c1-400)"
  for n in a b; do
    echo "       node $n (host clock $(date +%s.%N)):"
    g "$n" 'echo "clock $(date +%s.%N), settings version $(cat /var/lib/esetlog/ha/settings.version 2>/dev/null)"; esetlog-ha log 20' 2>/dev/null \
      | cut -c1-300 | sed 's/^/         /'
  done
}
connected(){ # connected <node> <seconds>: until the appliance's agent is connected to the manager
  local t0; t0=$(date +%s)
  while [ $(( $(date +%s) - t0 )) -lt "$2" ]; do
    [ "$(g "$1" "grep -c \"^status='connected'\" /var/ossec/var/run/wazuh-agentd.state" 2>/dev/null)" != 1 ] || return 0; sleep 10; done
  return 1; }
upgrade_refused(){ # upgrade_refused <node> <package> <what> <words of the refusal>
  local out
  vm put "$1" "/pkg/$2.pgp" "$2.pgp" || { bad "$3: the package could not be copied to the appliance"; return; }
  out=$(g "$1" "esetlog upgrade /home/vmadmin/$2.pgp; echo \"rc=\$?\"; rm -f /home/vmadmin/$2.pgp" 2>&1)
  if grep -q '^rc=1$' <<< "$out" && grep -q -i -e "$4" <<< "$out" && [ "$(g "$1" 'cat /etc/esetlog/version; ls /var/lib/esetlog/upgrade/staged.pgp 2>/dev/null')" = "$IVER" ]; then
    ok "$3: refused ($(grep -i -m 1 -e "$4" <<< "$out" | cut -c1-110))"
  else bad "$3: not refused as expected"; sed 's/^/       /' <<< "$out"; fi
}
version_is(){ # version_is <node> <version> <seconds>: until the appliance runs that version
  local t0 v=""; t0=$(date +%s)
  while [ $(( $(date +%s) - t0 )) -lt "$3" ]; do v=$(g "$1" 'cat /etc/esetlog/version' 2>/dev/null); [ "$v" != "$2" ] || return 0; sleep 10; done
  echo "       version ${v:-(no answer)} after $3 s, not $2; the end of the node's update log and of the pair's log:"
  g "$1" 'tail -n 12 /var/log/esetlog/update.log 2>/dev/null; esetlog-ha log 12 2>/dev/null' 2>/dev/null | cut -c1-300 | sed 's/^/       /'
  return 1; }
kept(){ # kept <node> <version> <seconds>: until the appliance has found itself healthy after the restart of the upgrade
  # to that version and kept it (the line of an earlier upgrade in the log does not count)
  local n=0 t0; t0=$(date +%s)
  while [ $(( $(date +%s) - t0 )) -lt "$3" ]; do
    n=$(g "$1" "grep -cF 'to $2 finished: healthy after the restart' /var/log/esetlog/upgrade.log" 2>/dev/null)
    [ "${n:-0}" = 0 ] || return 0; sleep 10; done
  g "$1" 'tail -n 5 /var/log/esetlog/upgrade.log' 2>/dev/null | sed 's/^/       /'; return 1; }
agent_state(){ # agent_state <node>: "<agent version> <held|not-held> <wazuh-agent lines in dpkg's log>", read before an
  # upgrade of the appliance, which keeps the agent it runs: a reinstallation adds lines (rotated logs counted too)
  g "$1" 'echo "$(/var/ossec/bin/wazuh-control info -v 2>/dev/null) $(apt-mark showhold 2>/dev/null | grep -qx wazuh-agent && echo held || echo not-held) $(zcat -f /var/log/dpkg.log* 2>/dev/null | grep -c " wazuh-agent:")"' 2>/dev/null; }
agent_kept(){ # agent_kept <node> <agent_state before the upgrade>
  local now; now=$(agent_state "$1")
  if [ -n "$2" ] && [ "$now" = "$2" ]; then ok "node $1: the upgrade kept the agent (${now% *}, ${now##* } lines of it in dpkg's log, as before)"
  else bad "node $1: the agent before the upgrade: ${2:-no answer}; after it: ${now:-no answer} (version, hold, lines in dpkg's log)"; fi; }
upgrade_under_stream(){ # upgrade_under_stream <package> <version> <sender> <marker>: node a, a stream of 10 events a second
  local out boot now before ag
  ag=$(agent_state a); boot=$(g a 'cat /proc/sys/kernel/random/boot_id')
  vm put a "/pkg/$1.pgp" "$1.pgp" || { bad "the package could not be copied to the appliance"; return; }
  vm send "$3" "$WANA" "$4" --rate 10 --seconds 900 --ca /w/ca.pem --name syslog.vm.test
  sleep 15; now=$(vm now); out=$(g a "esetlog upgrade /home/vmadmin/$1.pgp" 2>&1); echo "       $(head -n 1 <<< "$out")"
  if version_is a "$2" 600 && vm wait-up a 300 "$boot"; then ok "version $2 installed, the appliance restarted"; else bad "version $2 was not installed"; fi
  kept a "$2" 300 && ok "the upgrade was kept: healthy after the restart" || bad "the appliance did not find itself healthy after the upgrade"
  agent_kept a "$ag"
  vm send-stop "$3" >/dev/null; out=$(vm send-wait "$3" 330); LAST=$(sent "$out"); echo "       $(tail -n 1 <<< "$out")"
  before=$(vm sent-before "$3" $(( now - 2 )))
  settled a 240 || true
  after_break "upgrade" "$3" a "$4" "$LAST" "$before" 400
  doctor a "after the upgrade"
}
restarts(){ # restarts <node>: how often its machines have restarted, by QEMU's RESET events (qmp.py events: H:M:S, no
  # date, all machines of the node; none when QEMU is killed). pve-bios reports a restart twice in the same second:
  # RESETs less than 2 s apart count once
  docker exec "$C" cat "/out/$1/qmp-events.log" 2>/dev/null | awk '$2 == "RESET" { split($1, t, ":"); s = t[1] * 3600 + t[2] * 60 + t[3]
    if (!n || (s - p + 86400) % 86400 >= 2) n++; p = s } END { print n + 0 }'; }
stays_up(){ # stays_up <node> <restarts before its installation>: cloud-init restarts the machine only after a first
  # start that finished: after one that failed the installer's restart is the last, and QEMU still runs
  local n q=ended; n=$(restarts "$1")
  docker exec "$C" sh -c "kill -0 \"\$(cat /w/$1/pid)\"" 2>/dev/null && q=runs
  if [ "$n" = $(( $2 + 1 )) ] && [ "$q" = runs ]; then ok "the machine stays up without a restart (QEMU's RESET events: only the installer's)"
  else bad "the machine did not stay up after a first start that failed: $(( n - $2 )) restarts since its installation began (1 expected), QEMU $q"; fi; }
console_said(){ # console_said <node> <marker>: what a command typed on the machine's console wrote to its serial port
  # after a line ending in ==<marker>== (the login prompt can stand before it) up to the next marker, the last time
  docker exec "$C" cat "/out/$1/serial.log" 2>/dev/null | tr -d '\r' | awk -v m="==$2==" '
    length($0) >= length(m) && substr($0, length($0) - length(m) + 1) == m { f = 1; b = ""; next }
    f && /==[a-z-]+==$/ { f = 0 } f { b = b $0 "\n" } END { printf "%s", b }'; }
redrawn(){ # redrawn <node> <marker>: the login screen redrawn after the first start failed, by the banner's state that
  # a command typed on the console wrote out: .redraw (systemd took the restart of getty@tty1) and what .shown holds
  local out; out=$(console_said "$1" "$2")
  if grep -q 'FIRST BOOT FAILED at ' <<< "$out" && grep -q 'cause fixed: sudo esetlog firstboot-retry' <<< "$out"; then
    ok "the login screen on the console was redrawn: FIRST BOOT FAILED and the way back (sudo esetlog firstboot-retry)"
  else bad "the login screen on the console was not redrawn with FIRST BOOT FAILED and the way back (the banner's state: $(tr '\n' ' ' <<< "${out:-nothing}" | sed 's/ *$//'))"; fi; }
console_count(){ # console_count <node> <pattern>: the lines of the node's serial console with the pattern (grep -E)
  docker exec "$C" sh -c 'tr -d "\r" < "/out/$1/serial.log" | grep -a -c -E -- "$2"' sh "$1" "$2" 2>/dev/null; }
console_mark(){ # console_mark <node>: "<lines> <login prompts>" of the node's serial console so far
  docker exec "$C" sh -c 'tr -d "\r" < "/out/$1/serial.log" | awk "/ login: / { p++ } END { print NR, p + 0 }"' \
    sh "$1" 2>/dev/null; }
login_screen(){ # login_screen <node> <console_mark before a start>: the login screen (/etc/issue) as the getty of the
  # serial console printed it first after that mark, once its login prompt is there: what the banner wrote for that
  # start (or the first start's notice), without the terminal's control sequences
  local l p; read -r l p <<< "$2"
  vm wait-console "$1" ' login: ' 180 $(( ${p:-0} + 1 )) >&2 || return 1
  docker exec "$C" cat "/out/$1/serial.log" 2>/dev/null | tr -d '\r' |
    sed 's/\x1b\[[!-?]*[ -\/]*[@-~]//g; s/\x1b\][^\x07]*\x07//g' |
    awk -v n="${l:-0}" 'NR > n && /^  eset-syslogger / { f = 1 } f && / login: / { exit } f'; }
start_banner(){ # start_banner <node> <console_mark before the start> <what>: the login screen of that start names the
  # time of the last event (a power cut can leave the end of the audit log as NUL bytes, which the banner reads past)
  # and no state of the agent while wazuh-agent is not active (the agent's state file outlives the agent)
  local s e w a
  s=$(login_screen "$1" "$2")
  [ -n "$s" ] || { bad "$3: the serial console of node $1 shows no login screen after the start"; return; }
  e=$(grep -o 'last event: .*' <<< "$s" | head -n 1)
  if grep -qE '^last event: 20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}' <<< "$e"; then
    ok "$3: the login screen of node $1 names the time of the last event (${e#last event: })"
  else bad "$3: the login screen of node $1 names no time of the last event (${e:-no such line})"; fi
  w=$(sed -n 's/.*wazuh-agent: \([a-z]*\).*/\1/p' <<< "$s" | head -n 1)
  a=$(grep -m 1 '^  agent: ' <<< "$s" | sed 's/^ *//')
  if [ "$w" = active ]; then ok "$3: the login screen of node $1 was drawn with wazuh-agent active (${a:-no agent})"
  elif grep -q '^agent: [a-z]' <<< "$a"; then bad "$3: the login screen of node $1 shows '$a' while wazuh-agent is $w"
  else ok "$3: the login screen of node $1 shows no state of the agent while wazuh-agent is ${w:-?}"; fi; }
refused(){ # refused <sender> <node> <unix time>: "<seconds> <H:M:S>": how long before the node's first reset after that
  # time (QEMU's RESET event; the events and the sender's lines have UTC times) the sender met its first send error
  # after that time; "none" without such a reset
  docker exec "$C" sh -c 'cat "/out/$2/qmp-events.log"; echo ==; cat "/out/send-$1.log"' sh "$1" "$2" 2>/dev/null |
    awk -v c="$(( $3 % 86400 ))" '
      function s(t, a) { split(t, a, ":"); return (a[1] * 3600 + a[2] * 60 + a[3] - c + 86400) % 86400 }
      $0 == "==" { q = 1; next }
      !q && $2 == "RESET" && r == "" && s($1) < 600 { r = s($1); rt = $1 }
      q && / send error at / && e == "" && s($1) < 600 { e = s($1) }
      END { if (r == "") { print "none"; exit } d = (e == "" || e > r) ? 0 : r - e; print d, rt }'; }
getty_kept(){ # getty_kept <node>: the first start of an HA node keeps its notice and its steps on the console (tty1):
  # no restart of getty@tty1 on the serial console from its HA step to its last step (keepalived, which its package
  # starts at once, reports its first state meanwhile)
  local n
  n=$(docker exec "$C" cat "/out/$1/serial.log" 2>/dev/null | tr -d '\r' | awk '
    /\[firstboot [0-9:]+\] HA pair: node / { f = 1; h = 1 } f && /\[firstboot [0-9:]+\] done: / { f = 0; d = 1 }
    f && /Stopp(ing|ed) .*getty@tty1\.service/ { n++ } END { if (h && d) print n + 0; else print "none" }')
  case "$n" in
    0) ok "node $1: getty@tty1 ran on from the HA step to the end of the first start (its notice stays on screen)" ;;
    none) bad "node $1: the serial console shows no HA step and no end of a first start" ;;
    *) bad "node $1: getty@tty1 restarted during the first start, after its HA step ($n lines): its notice is gone" ;;
  esac; }
forget_agent(){ # forget_agent <node>: the manager removes the agent of the node: an appliance installed again in its
  # place enrolls with the same name, which the manager refuses while it knows a recent agent of that name
  local id
  id=$(docker exec "$M" /var/ossec/bin/manage_agents -l 2>/dev/null |
    sed -n "s/^ *ID: \([0-9]*\), Name: vm-$RUN-$1,.*/\1/p" | head -n 1)
  [ -z "$id" ] || docker exec "$M" /var/ossec/bin/manage_agents -r "$id" > /dev/null 2>&1; }
dpkg_whole(){ # dpkg_whole <node> <what>: dpkg --audit finds nothing (no package left half-installed, unpacked or
  # half-configured)
  local out; out=$(g "$1" 'dpkg --audit 2>&1' 2>&1)
  if [ -z "$out" ]; then ok "$2: dpkg --audit finds nothing (no package half-installed, unpacked or half-configured)"
  else bad "$2: dpkg --audit: $(tr -s ' \n' ' ' <<< "$out" | cut -c1-300)"; fi; }
silent(){ # silent <when>: node a answers no ping and no TCP SYN to 22 and 6514, from the WAN side (the test source,
  # which its own firewall lets through to 6514) and from the LAN side (the SSH source and the manager)
  local s want="echo: no reply; 22: filtered; 6514: filtered"
  s=$(vm probe "$WANA" "$SRC_OK"); [ "$s" = "$want" ] && ok "$1, WAN side: no answer to a ping, 22 and 6514 filtered" || bad "$1, WAN side: $s (expected: $want)"
  s=$(vm probe "$LANA" "$LAN_HOST"); [ "$s" = "$want" ] && ok "$1, LAN side: no answer to a ping, 22 and 6514 filtered" || bad "$1, LAN side: $s (expected: $want)"
}

# --- scenarios --------------------------------------------------------------------------------------------------
single(){
  local out boot now before s n iv x m

  phase "installation from the ISO, unattended, and the first start (variant $VARIANT)"
  vm install a "$VARIANT" single || { bad "the machine did not start"; return; }
  vm wait-ready a 1800 || { bad "the appliance did not finish its first start"; return; }
  ok "installed and started"
  installed a "$VARIANT"
  [ "$IVER" = "$V" ] && ok "version $IVER" || bad "version $IVER installed, $V expected"
  vm ca a || { bad "the appliance showed no root CA (esetlog show-ca)"; return; }
  connected a 300 || true; settled a 300 || true
  doctor a "after the first start"

  phase "a stream: 10 events a second for 30 seconds, the certificate verified as ESET verifies it"
  stream "stream" s1 "$WANA" "${R}A" 10 30
  out=$(g a "esetlog trace-event '${R}A-0000150'" 2>&1)
  grep -q 'confirmed by the manager' <<< "$out" && ok "trace-event finds an event of the stream: confirmed by the manager" || { bad "trace-event does not show the event as confirmed"; sed 's/^/       /' <<< "$out"; }
  grep -q 'data.collector_id:-\{0,1\}[0-9]' <<< "$out" && ok "trace-event names the field to find the event's alert by (data.collector_id)" || bad "trace-event names no data.collector_id to search for"
  # esetlog replay: that event sent once more reaches the manager with its collector_id (hash64 is signed) and the mark
  cid=$(sed -n 's/.*for example data.collector_id:\(-\{0,1\}[0-9]\{1,20\}\).*/\1/p' <<< "$out" | tail -n 1)
  out=$(g a "esetlog replay --from '$(date -u -d '-3 hours' '+%F %H:00')' --to '$(date -u '+%F %H:00')' --id '$cid' --rate 10" 2>&1)
  case "$out" in "replay "*" started: 1 to send"*) ok "esetlog replay started for one event of the stream" ;; *) bad "esetlog replay: $out" ;; esac
  n=0; for _ in $(seq 1 24); do n=$(docker exec "$M" grep -c '"collector_replay"' /var/ossec/logs/alerts/alerts.json 2>/dev/null); [ "${n:-0}" = 0 ] || break; sleep 5; done
  s=$(docker exec "$M" grep -m1 '"collector_replay"' /var/ossec/logs/alerts/alerts.json 2>/dev/null)
  if [ -n "$cid" ] && grep -q "\"collector_id\":\"$cid\"" <<< "$s"; then ok "the replayed event reached the manager with its collector_id and the replay mark ($(grep -o '"rule":{[^}]*}' <<< "$s" | grep -o '"id":"[0-9]*"' | head -n 1))"
  else bad "no replayed event with collector_id $cid at the manager (alerts with collector_replay: ${n:-0})"; fi
  out=$(g a 'esetlog replay status' 2>&1)
  case "$out" in *"1 of 1 events sent"*"; ended") ok "esetlog replay status: ${out#*: }" ;; *) bad "esetlog replay status: $out" ;; esac
  out=$(g a 'esetlog status --json | jq -r ".collector_state | \"version \(.version), agent \(.agent_status), feeding \(.feeding), store \(.store_mb) MB, warnings \(.warnings)\""' 2>&1)
  case "$out" in "version $V, agent connected, feeding on, "*) ok "the state as JSON: $out" ;; *) bad "the state as JSON: $out" ;; esac
  # the rates: the guard takes a sample a minute, so they are known a minute or two after its start
  for _ in $(seq 1 18); do
    out=$(g a 'esetlog status --json | jq -r ".collector_state | \"written \(.written_bytes_per_s), fed \(.fed_bytes_per_s), confirmed \(.confirmed_bytes_per_s) bytes a second, catches up \(.catches_up)\""' 2>&1)
    case "$out" in "written -1"*) sleep 10 ;; *) break ;; esac
  done
  case "$out" in "written "[0-9]*", catches up yes") ok "the rates in the state: $out" ;; *) bad "the rates in the state: $out" ;; esac
  # what ESET sends, by sender and event type (seen.sh): the self-check keeps the summary; the stream came from the
  # test source, as events of type Test
  g a 'esetlog selfcheck-now' >/dev/null 2>&1
  out=$(g a 'grep "^ev test " /var/lib/esetlog/seen' 2>&1)
  if grep -q '^ev test - ' <<< "$out" && grep -q '^ev test Test ' <<< "$out"; then ok "the summary of what ESET sends counts the stream: from the test source, type Test"
  else bad "the summary of what ESET sends: $(tr '\n' '|' <<< "$out")"; fi
  # the seals of the event store (seal.sh): an empty hourly file of an hour long past (closed) is sealed by esetlog-seal
  # (the current hour's file is not, it is still written); the seal reaches the manager like an event (rule 100628), and
  # esetlog verify-store finds the files as sealed
  out=$(g a 'f=/var/log/eset/eset-20261201-00.json; : > "$f"; chown esetlog:esetlog "$f"; chmod 0640 "$f"; touch -d "2026-12-01 01:00" "$f"; /usr/local/sbin/esetlog-seal | tail -n 1' 2>&1)
  case "$out" in "seals sent to the receiver: "[1-9]*) ok "the hourly seal made and sent: ${out#seals sent to the receiver: }" ;; *) bad "the seal: $out" ;; esac
  n=0; for _ in $(seq 1 24); do n=$(docker exec "$M" grep -c '"id":"100628"' /var/ossec/logs/alerts/alerts.json 2>/dev/null); [ "${n:-0}" = 0 ] || break; sleep 5; done
  [ "${n:-0}" -gt 0 ] && ok "the seal arrived at the manager (rule 100628)" || bad "no seal at the manager (rule 100628)"
  out=$(g a 'esetlog verify-store | tail -n 1' 2>&1)
  case "$out" in *"chain intact"*", 0 changed, "*) ok "esetlog verify-store: $out" ;; *) bad "esetlog verify-store: $out" ;; esac
  g a 'systemctl start esetlog-state.service' >/dev/null 2>&1; n=0
  for _ in $(seq 1 12); do n=$(docker exec "$M" grep -c "\"id\":\"100627\"" /var/ossec/logs/alerts/alerts.json 2>/dev/null); [ "${n:-0}" = 0 ] || break; sleep 5; done
  [ "${n:-0}" -gt 0 ] && ok "the state of the appliance arrived at the manager (rule 100627)" || bad "no state of the appliance at the manager (rule 100627)"
  if out=$(vm bundle a 2>&1); then ok "support bundle without this run's passwords and without private keys ($(head -n 1 <<< "$out"))"
  else bad "support bundle"; sed 's/^/       /' <<< "$out"; fi
  # the receiver's log in the bundle begins with a start that had its files (the receiver that the rsyslog package
  # starts in cloud-init's package stage cannot read them yet), and its package list names installed packages only:
  # for each, "<file> <its lines> <the lines that must not be there>"
  out=$(docker exec "$C" sh -c 'f=$(ls -t /out/a/eset-syslogger-support-*.tar.gz 2>/dev/null | head -n 1)
    [ -n "$f" ] || exit 0
    l=$(tar -xzOf "$f" --wildcards "*/logs/rsyslogd.log" 2>/dev/null)
    echo "rsyslogd.log $(printf "%s" "$l" | grep -c .)" \
      "$(printf "%s\n" "$l" | grep -c -e "Permission denied" -e "Could not create tcp listener")"
    l=$(tar -xzOf "$f" --wildcards "*/packages.txt" 2>/dev/null)
    echo "packages.txt $(printf "%s" "$l" | grep -c .)" \
      "$(printf "%s\n" "$l" | grep -c "^systemd-timesyncd[[:space:]]")"' 2>&1)
  read -r _ n x <<< "$(grep '^rsyslogd.log ' <<< "$out")"
  if [ "${n:-0}" = 0 ]; then bad "the support bundle holds no receiver's log (logs/rsyslogd.log)"
  elif [ "$x" = 0 ]; then ok "the receiver's log in the bundle: no Permission denied, no Could not create tcp listener"
  else bad "the receiver's log in the bundle: $x lines with Permission denied or Could not create tcp listener"; fi
  read -r _ n x <<< "$(grep '^packages.txt ' <<< "$out")"
  if [ "${n:-0}" = 0 ]; then bad "the support bundle holds no package list (packages.txt)"
  elif [ "$x" = 0 ]; then ok "the package list in the bundle names installed packages only (no systemd-timesyncd)"
  else bad "the package list in the bundle names systemd-timesyncd, which the first start removed"; fi

  phase "port scan: every TCP port, from the allowed test source, from a foreign source and from the LAN side"
  s=$(vm scan "$WANA" "$SRC_OK"); [ "$s" = "open: 6514" ] && ok "WAN side, allowed source: only 6514 is open" || bad "WAN side, allowed source: $s (expected: open: 6514)"
  s=$(vm scan "$WANA" "$SRC_FOREIGN"); [ "$s" = "open: none" ] && ok "WAN side, foreign source: nothing is open" || bad "WAN side, foreign source: $s (expected: open: none)"
  s=$(vm scan "$LANA" "$LAN_HOST"); [ "$s" = "open: 22" ] && ok "LAN side, the SSH source: only 22 is open" || bad "LAN side, the SSH source: $s (expected: open: 22)"
  doctor a "after the scans"

  phase "restart under a stream"
  boot=$(g a 'cat /proc/sys/kernel/random/boot_id')
  vm send s2 "$WANA" "${R}B" --rate 10 --seconds 150 --ca /w/ca.pem --name syslog.vm.test
  sleep 20; now=$(vm now); g a 'systemctl reboot' >/dev/null 2>&1
  vm wait-up a 300 "$boot" && ok "up again after the restart" || bad "not up after the restart"
  out=$(vm send-wait s2 480); LAST=$(sent "$out"); echo "       $(tail -n 1 <<< "$out")"
  # the receiver stops only after the agent, whose stop waits for the manager to confirm what was fed: until then it
  # takes what comes. 1.5.1 refused connections for 30 s before the reset here (24 s at an upgrade's restart), while the
  # agent's stop waited for 23 to 29 s of it; what the shutdown does after the agent's stop takes a second or two
  read -r n x <<< "$(refused s2 a "$now")"
  if [ "${n:-none}" = none ]; then bad "restart: no reset of the machine in QEMU's events after the restart command"
  elif [ "$n" -le 10 ]; then ok "restart: the receiver refused connections for $n s before the reset at $x (at most 10)"
  else bad "restart: the receiver refused connections for $n s before the reset (at $x), more than 10 s:" \
    "it stopped before the agent"; fi
  before=$(vm sent-before s2 $(( now - 2 )))
  settled a 240 || true
  # an orderly stop waits for the manager to confirm what was fed: next to nothing comes a second time
  after_break "restart" s2 a "${R}B" "$LAST" "$before" 50

  phase "power cut under a stream"
  vm send s3 "$WANA" "${R}C" --rate 10 --seconds 150 --ca /w/ca.pem --name syslog.vm.test
  sleep 20; m=$(console_mark a); now=$(vm now); vm cut a
  vm start a && vm wait-up a 300 && ok "up again after the power cut" || bad "not up after the power cut"
  start_banner a "$m" "power cut"
  out=$(vm send-wait s3 480); LAST=$(sent "$out"); echo "       $(tail -n 1 <<< "$out")"
  before=$(vm sent-before s3 $(( now - 2 )))
  settled a 240 || true
  after_break "power cut" s3 a "${R}C" "$LAST" "$before" 400
  out=$(g a 'for f in /var/log/eset/eset-*.json; do jq -c . "$f" > /dev/null 2>&1 || echo "$f"; done; grep -l -a -P "\x00" /var/log/eset/eset-*.json')
  [ -z "$out" ] && ok "power cut: every line of the event files is whole" || bad "power cut: damaged event files: $out"
  doctor a "after the power cut"

  phase "the manager cut off for three minutes under a stream"
  vm send s4 "$WANA" "${R}D" --rate 10 --seconds 240 --ca /w/ca.pem --name syslog.vm.test
  sleep 20; vm manager-cut; sleep 60
  out=$(g a 'esetlog status --json | jq -r ".collector_state | \"feeding \(.feeding), agent \(.agent_status), unfed \(.unfed_bytes) bytes, held: \(.held_reason)\""' 2>&1)
  case "$out" in "feeding held, "*) ok "the guard holds the events back while the manager is away ($out)" ;; *) bad "the guard does not hold the events back: $out" ;; esac
  out=$(g a 'esetlog status --json | jq -r ".collector_state | \"catches up \(.catches_up), the event store full in \(.store_limit_s) s\""' 2>&1)
  case "$out" in "catches up held, the event store full in "[0-9]*) ok "while the manager is away the state says how long the store holds what comes in ($out)" ;; *) bad "while the manager is away: $out" ;; esac
  out=$(g a 'esetlog status --json | jq -r ".collector_state | \"\(.oldest_unconfirmed) \(.oldest_unconfirmed_age_s)\""' 2>&1)
  case "$out" in 20[0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:00:00Z\ [0-9]*) ok "the state names the hour of the oldest event that waits for the manager ($out s)" ;;
    *) bad "the state names no oldest waiting event while the manager is away: $out" ;; esac
  sleep 120; vm manager-back
  out=$(vm send-wait s4 400); LAST=$(sent "$out"); echo "       $(tail -n 1 <<< "$out")"
  settled a 300 && ok "everything fed and confirmed after the manager came back" || bad "not everything fed and confirmed after the manager came back"
  out=$(g a 'esetlog status --json | jq -r ".collector_state | \"\(.oldest_unconfirmed)|\(.oldest_unconfirmed_age_s)\""' 2>&1)
  [ "$out" = "|-1" ] && ok "once everything is confirmed no event waits (oldest_unconfirmed empty, age -1)" || bad "the state still names a waiting event after everything was confirmed: $out"
  after_break "manager cut off" s4 a "${R}D" "$LAST" "$LAST" 400

  if [ -f "$B/update-next.pgp" ]; then
    phase "upgrade packages the appliance must refuse"
    upgrade_refused a update-other "a package signed with a foreign key" "does not verify"
    upgrade_refused a update-broken "a signed package with one byte changed" "does not verify"
    upgrade_refused a update-this "a package of the installed version" "nothing to do"

    phase "upgrade to $NEXT under a stream"
    upgrade_under_stream update-next "$NEXT" s5 "${R}E"
    # a key the new version no longer trusts (a lost or compromised release key: RELEASING.md, "Release keys")
    if [ -f "$B/update-removed.pgp" ]; then
      iv=$IVER; IVER=$NEXT
      upgrade_refused a update-removed "a package signed with the key $NEXT took away" "does not verify"
      IVER=$iv
    fi

    phase "rollback to $V"
    boot=$(g a 'cat /proc/sys/kernel/random/boot_id')
    out=$(g a 'esetlog upgrade rollback' 2>&1); echo "       $(grep . <<< "$out" | tail -n 1)"
    if version_is a "$V" 300 && vm wait-up a 300 "$boot"; then ok "version $V is back, the appliance restarted"; else bad "version $V did not come back"; fi
    settled a 240 || true
    # the trusted keys do not go back with a rollback: the key stays away although version $V trusted it
    [ ! -f "$B/update-removed.pgp" ] || upgrade_refused a update-removed "after the rollback, a package signed with that key" "does not verify"
    doctor a "after the rollback"
    stream "stream after the rollback" s6 "$WANA" "${R}F" 10 20
  fi

  helpers a "at the end"

  phase "the power button of the hypervisor"
  out=$(vm powerdown a 180) && ok "${out#*] }" || bad "$out"
}

pair(){
  local out now before act="" sby="" t0 ra="" rb="" n x aga agb m
  NODES="a b"

  phase "installation of both nodes at the same time, unattended (variant $VARIANT); they pair at their first start"
  vm install a "$VARIANT" a && vm install b "$VARIANT" b || { bad "the machines did not start"; return; }
  vm wait-ready a 1800 || { bad "node a did not finish its first start"; return; }
  vm wait-ready b 900 || { bad "node b did not finish its first start"; return; }
  ok "both nodes installed and started"
  installed a "$VARIANT"; installed b "$VARIANT"
  getty_kept a; getty_kept b
  # the installer of node b shows no test sources of its own in its summary: node a sends them after the pairing
  n=$(docker exec "$C" grep -a -c 'Test sources:  settings from node A after the pairing' /out/b/serial.log)
  [ "${n:-0}" -ge 1 ] && ok "node b's installation summary: test sources from node A after the pairing" ||
    bad "node b's installation summary: $(docker exec "$C" grep -a -m 1 'Test sources:' /out/b/serial.log | tr -d '\r')"
  t0=$(date +%s)
  while [ $(( $(date +%s) - t0 )) -lt 600 ]; do
    ra=$(hastate a); rb=$(hastate b)
    case "$ra|$rb" in
      "yes MASTER BACKUP same same|yes BACKUP MASTER same same") act=a; sby=b; break ;;
      "yes BACKUP MASTER same same|yes MASTER BACKUP same same") act=b; sby=a; break ;;
    esac
    sleep 10
  done
  if [ -n "$act" ]; then ok "paired: node $act is active and holds the shared address, node $sby is standby, settings and certificate are in step"
  else bad "the nodes did not pair as expected (node a: ${ra:-no answer}; node b: ${rb:-no answer})"; g a 'esetlog ha status' 2>&1 | sed 's/^/       /'; return; fi
  vm ca a || { bad "node a showed no root CA (esetlog show-ca)"; return; }
  connected a 300 && connected b 300 && ok "the agents of both nodes are connected to the manager" || bad "an agent is not connected to the manager"
  # node b has no enrollment password until node a sends it after the pairing: its agent does not ask for a key before
  n=$(manager_log | grep -c 'Invalid password')
  [ "${n:-0}" = 0 ] && ok "the manager refused no enrollment for a wrong password (Invalid password)" ||
    bad "the manager refused $n enrollments for a wrong password (Invalid password in its log)"
  for n in a b; do settled "$n" 300 || true; doctor "$n" "node $n after the pairing"; done

  phase "a stream to the shared address: 10 events a second for 30 seconds"
  stream "stream to the shared address" s1 "$VIP" "${R}A" 10 30

  phase "a setting changed on one node reaches the other"
  said=$(g "$sby" 'esetlog set-test-sources "198.51.100.1 198.51.100.7"' 2>&1); x=""
  for _ in $(seq 1 12); do x=$(g "$act" 'esetlog show-config | grep TEST_SOURCES' 2>/dev/null); case "$x" in *198.51.100.7*) break ;; esac; sleep 5; done
  case "$x" in *198.51.100.7*) ok "set on the standby node, in the configuration of the active node: $x" ;; *) bad "a setting of the standby node did not reach the active node: ${x:-no answer}"; ha_diag "$said" ;; esac
  said=$(g "$act" 'esetlog set-test-sources "198.51.100.1"' 2>&1); x=""
  for _ in $(seq 1 12); do x=$(g "$sby" 'esetlog show-config | grep TEST_SOURCES' 2>/dev/null); case "$x" in *198.51.100.7*|"") ;; *) break ;; esac; sleep 5; done
  case "$x" in *198.51.100.7*|"") bad "a setting of the active node did not reach the standby node: ${x:-no answer}"; ha_diag "$said" ;; *) ok "set back on the active node, in the configuration of the standby node: $x" ;; esac
  said=$(g "$act" 'esetlog set-state-report off' 2>&1); x=""
  for _ in $(seq 1 12); do x=$(g "$sby" 'esetlog show-config | grep STATE_REPORT' 2>/dev/null); case "$x" in *no*) break ;; esac; sleep 5; done
  case "$x" in *no*) ok "the state report turned off on the active node is off on the standby node ($x)" ;; *) bad "the state report turned off on the active node: the standby node has ${x:-no answer}"; ha_diag "$said" ;; esac
  said=$(g "$act" 'esetlog set-state-report on' 2>&1); x=""
  for _ in $(seq 1 12); do x=$(g "$sby" 'esetlog show-config | grep STATE_REPORT' 2>/dev/null); case "$x" in *yes*) break ;; esac; sleep 5; done
  case "$x" in *yes*) ok "and on again on both ($x)" ;; *) bad "the state report turned on again on the active node: the standby node has ${x:-no answer}"; ha_diag "$said" ;; esac

  phase "power cut of the active node (node $act) under a stream of 20 events a second to the shared address"
  vm send s2 "$VIP" "${R}B" --rate 20 --seconds 200 --ca /w/ca.pem --name syslog.vm.test
  sleep 20; m=$(console_mark "$act"); now=$(vm now); vm cut "$act"; t0=$(date +%s)
  while [ "$(role "$sby")" != MASTER ] && [ $(( $(date +%s) - t0 )) -lt 60 ]; do sleep 1; done
  if [ "$(role "$sby")" = MASTER ]; then ok "node $sby took the shared address (seen $(( $(date +%s) - t0 )) s after the cut)"; else bad "node $sby did not take the shared address within a minute"; fi
  vm start "$act" && vm wait-up "$act" 300 && ok "node $act is up again" || bad "node $act is not up after the power cut"
  start_banner "$act" "$m" "power cut of the active node"
  out=$(vm send-wait s2 530); LAST=$(sent "$out"); echo "       $(tail -n 1 <<< "$out")"
  before=$(vm sent-before s2 $(( now - 2 )))
  x=""; for _ in $(seq 1 12); do x="$(role "$act") $(role "$sby")"; [ "$x" != "BACKUP MASTER" ] || break; sleep 5; done
  [ "$x" = "BACKUP MASTER" ] && ok "the node that came back stays standby" || bad "roles after the return of node $act: $x (node $act, node $sby)"
  for n in a b; do connected "$n" 300 || true; settled "$n" 300 || true; done
  after_break "power cut of the active node" s2 "a b" "${R}B" "$LAST" "$before" 800
  x=$act; act=$sby; sby=$x

  if [ -f "$B/update-next.pgp" ]; then
    phase "upgrade of the pair to $NEXT under a stream of 20 events a second to the shared address"
    aga=$(agent_state a); agb=$(agent_state b)
    vm put "$act" /pkg/update-next.pgp update-next.pgp || bad "the package could not be copied to node $act"
    vm send s3 "$VIP" "${R}C" --rate 20 --seconds 2700 --ca /w/ca.pem --name syslog.vm.test
    sleep 15; now=$(vm now); out=$(g "$act" 'esetlog upgrade /home/vmadmin/update-next.pgp' 2>&1); sed 's/^/       /' <<< "$out"
    if version_is "$sby" "$NEXT" 900 && kept "$sby" "$NEXT" 600; then ok "the standby node (node $sby) runs $NEXT and found itself healthy"; else bad "the standby node (node $sby) was not upgraded"; fi
    if version_is "$act" "$NEXT" 1200 && kept "$act" "$NEXT" 600; then ok "the node that was active (node $act) runs $NEXT and found itself healthy"; else bad "the node that was active (node $act) was not upgraded"; fi
    t0=$(date +%s); x=""
    while [ $(( $(date +%s) - t0 )) -lt 300 ]; do
      x="$(hastate a)|$(hastate b)"
      case "$x" in "yes MASTER BACKUP same same|yes BACKUP MASTER same same"|"yes BACKUP MASTER same same|yes MASTER BACKUP same same") break ;; esac
      sleep 10
    done
    case "$x" in "yes MASTER BACKUP same same|yes BACKUP MASTER same same"|"yes BACKUP MASTER same same|yes MASTER BACKUP same same") ok "after the upgrade one node is active, the other standby, settings and certificate in step" ;;
      *) bad "the pair after the upgrade (node a|node b): $x" ;; esac
    vm send-stop s3 >/dev/null; out=$(vm send-wait s3 330); LAST=$(sent "$out"); echo "       $(tail -n 1 <<< "$out")"
    before=$(vm sent-before s3 $(( now - 2 )))
    for n in a b; do connected "$n" 300 || true; settled "$n" 300 || true; done
    after_break "upgrade of the pair" s3 "a b" "${R}C" "$LAST" "$before" 800
    for n in a b; do doctor "$n" "node $n after the upgrade"; done
    agent_kept a "$aga"; agent_kept b "$agb"
  fi

  for n in a b; do helpers "$n" "node $n at the end"; done

  phase "the power button of the hypervisor, both nodes"
  for n in a b; do out=$(vm powerdown "$n" 180) && ok "${out#*] }" || bad "$out"; done
}

store(){
  local out cap=40 h i n w smb=0 scap=0 listen="" gone="" left=""

  phase "installation with an event store of $cap MB (variant $VARIANT)"
  # the update window lies an hour behind this run: the hours the run moves the clock over do not reach it
  h=$(( (10#$(date -u +%H) + 23) % 24 ))
  vm install a "$VARIANT" single "EVENTS_MAX_MB=\"$cap\"" "UPDATE_HOUR=\"$h\"" || { bad "the machine did not start"; return; }
  vm wait-ready a 1800 || { bad "the appliance did not finish its first start"; return; }
  ok "installed and started"
  installed a "$VARIANT"
  vm ca a || { bad "the appliance showed no root CA (esetlog show-ca)"; return; }
  connected a 300 || true; settled a 300 || true
  doctor a "after the first start"

  phase "the manager is cut off; events of four hours come in, 15 MB each (the appliance's clock moves on an hour between them)"
  vm manager-cut
  for i in 1 2 3 4; do
    [ "$i" = 1 ] || g a 'date -u -s "$(date -u -d "+1 hour" "+%F %T")"' >/dev/null 2>&1
    vm send "h$i" "$WANA" "${R}H$i" --rate 200 --count 2150 --size 7000 --ca /w/ca.pem --name syslog.vm.test
    out=$(vm send-wait "h$i" 400); echo "       hour $i: $(tail -n 1 <<< "$out")"
    # the receiver has read them all (the sender ended in order); the hour moves on once they are in its file
    in_files a "${R}H$i" 2150 300 || bad "hour $i: only $IN_FILES of 2150 events are in the event files"
  done
  out=$(g a 'esetlog status --json | jq -r ".collector_state | \"\(.store_mb) MB in \(.store_files) files, limit \(.store_cap_mb) MB, feeding \(.feeding)\""' 2>&1)
  echo "       the store before the retention runs: $out"

  phase "the retention runs: the oldest hours go, the store is within its limit again, the appliance keeps receiving"
  T=180 g a 'systemctl start esetlog-cleanup.service' >/dev/null 2>&1    # the retention's own unit, as its timer starts it every 15 minutes
  n=$(g a 'journalctl -t esetlog-cleanup --no-pager -o cat | grep -c "deleting the oldest file"' 2>/dev/null)
  [ "${n:-0}" -ge 1 ] && ok "the retention deleted $n of the oldest hour files early and logged a warning for each" || bad "the retention deleted nothing (journalctl -t esetlog-cleanup)"
  read -r smb scap listen <<< "$(g a 'esetlog status --json | jq -r ".collector_state | \"\(.store_mb) \(.store_cap_mb) \(.receiver_listens)\""' 2>/dev/null)"
  [ "${smb:-999999}" -le "${scap:-0}" ] && ok "the store holds $smb MB (limit $scap MB)" || bad "the store holds ${smb:-?} MB, above its limit of ${scap:-?} MB"
  for i in 1 2 3 4; do
    w=$(written a "${R}H$i" | LC_ALL=C sort -u | wc -l)
    case "$w" in 0) gone="$gone $i"; [ -z "$left" ] || bad "hour $i is gone although an older hour is still there" ;; 2150) left="$left $i" ;; *) bad "hour $i: $w of 2150 events are in the event files" ;; esac
  done
  case "$gone" in " 1"*) ok "the oldest hours went first (gone:$gone; still there:${left:- none})" ;; *) bad "hour 1 is still there (gone:${gone:- none}; still there:$left)" ;; esac
  case "$left" in *" 4") ;; *) bad "the events of the last hour are not in the event files" ;; esac
  vm send h5 "$WANA" "${R}H5" --rate 20 --count 100 --ca /w/ca.pem --name syslog.vm.test
  out=$(vm send-wait h5 400)
  [ "$listen" = yes ] && in_files a "${R}H5" 100 60 && ok "the appliance keeps receiving: 100 more events written" || bad "the appliance does not receive as before (listens: ${listen:-?}; $IN_FILES of 100 more events written)"

  phase "the manager is back: what the store still holds arrives"
  vm manager-back
  connected a 300 || true
  settled a 900 && ok "everything fed and confirmed" || bad "not everything fed and confirmed"
  for i in $left; do counted "hour $i" "${R}H$i" 2150 120 twice; done
  counted "the events after the retention" "${R}H5" 100 120 twice
  for i in $gone; do
    n=$(arrived "${R}H$i" | wc -l)
    [ "$n" = 0 ] && ok "hour $i never reached the manager: deleted before it was confirmed, as the warning said" || bad "hour $i: $n events at the manager although its file was deleted while the manager was away"
  done
  n=0; for _ in $(seq 1 12); do n=$(docker exec "$M" grep -c "\"id\":\"100594\"" /var/ossec/logs/alerts/alerts.json 2>/dev/null); [ "${n:-0}" = 0 ] || break; sleep 5; done
  [ "${n:-0}" -gt 0 ] && ok "the manager shows the early deletion (rule 100594, $n alerts)" || bad "no alert of rule 100594 (early deletion) at the manager"
  doctor a "at the end"

  helpers a "at the end"

  phase "the power button of the hypervisor"
  out=$(vm powerdown a 180) && ok "${out#*] }" || bad "$out"
}

no_mail_server(){ # no_mail_server <node>: an upgrade to 1.2.0 or later removes the mail server that came with cron
  local out; out=$(g "$1" 'dpkg-query -W -f "\${db:Status-Abbrev}\${Package}\n" "exim4*" bsd-mailx 2>/dev/null | sed -n "s/^ii *//p" | tr "\n" " "')
  [ -z "$out" ] && ok "node $1: the mail server earlier versions installed with cron is gone" || bad "node $1: still installed after the upgrade: $out"; }
released(){ # released <installed version>: the package that upgrades it and the version it brings (PKG, TARGET): this
  # tree's version, or the later one when the release already is this version (the tree between two releases)
  if [ "$1" = "$V" ]; then PKG=update-next; TARGET=$NEXT; else PKG=update-this; TARGET=$V; fi
  [ -f "$B/$PKG.pgp" ] || { bad "$B holds no $PKG.pgp to upgrade version $1 with"; return 1; }; }
test_key(){ # test_key <node>: the appliance trusts the test key from now on, when the directory holds one (a published
  # release trusts the release keys only, and they sign releases only; without a test key the package must be signed
  # with a release key)
  [ -f "$B/test-key.pgp" ] || { echo "       no test key in $B: the package has to be signed with a key the installed release trusts"; return 0; }
  vm put "$1" /pkg/test-key.pgp test-key.pgp && g "$1" 'install -m 0644 -o root -g root /home/vmadmin/test-key.pgp /usr/local/lib/esetlog/release-key.pgp && rm -f /home/vmadmin/test-key.pgp' \
    && ok "node $1: release-key.pgp replaced by the test key" || { bad "node $1: the test key could not be put on the appliance"; return 1; }; }

from_release(){
  local out n prev boot ag lp x v want what since inst order mta

  phase "installation of the published release from its ISO, unattended (variant $VARIANT)"
  vm install a "$VARIANT" single || { bad "the machine did not start"; return; }
  vm wait-ready a 1800 || { bad "the appliance did not finish its first start"; return; }
  installed a "$VARIANT"; prev=$IVER
  [ -n "$prev" ] && ok "version $prev installed" || { bad "the installed version is not known"; return; }
  released "$prev" || return
  vm ca a || { bad "the appliance showed no root CA (esetlog show-ca)"; return; }
  connected a 300 || true
  doctor a "version $prev after the first start"
  test_key a || return

  if [ "${BROKEN:-}" = packages ]; then
    # who installs them: from 1.5.0 on, the update window the upgrade runs in installs the missing packages before it
    # applies the new version (esetlog-update, in update.log; cron with what it recommends, the mail server, which the
    # upgrade removes again); an older release leaves them to the apply step of this version (installer/update-apply.sh,
    # in upgrade.log; cron without the mail server), which only such a run tests
    if [ "$(printf '%s\n' "$prev" 1.5.0 | sort -V | head -n 1)" = 1.5.0 ]; then
      x=update.log; want="installed the missing packages: rsyslog-openssl jq cron"
      what="the update window of $prev installed the missing packages before the upgrade"
      phase "jq, rsyslog-openssl and cron removed by hand from version $prev (its first start installs them all)"
    else
      x=upgrade.log; want="installed the packages the appliance needs that were missing: rsyslog-openssl jq cron"
      what="the upgrade installed the missing packages before its restart"
      phase "jq, rsyslog-openssl and cron removed from version $prev: as after a first start no Debian mirror answered"
    fi
    g a 'DEBIAN_FRONTEND=noninteractive apt-get -y -q purge jq rsyslog-openssl cron > /dev/null 2>&1
      systemctl restart rsyslog' > /dev/null 2>&1
    sleep 15
    out=$(g a 'dpkg-query -W -f "\${Package} \${db:Status-Status}\n" jq rsyslog-openssl cron 2>/dev/null
      echo "listening: $(ss -Hltn "sport = :6514" | wc -l)"' 2>&1)
    if ! grep -q ' installed$' <<< "$out" && grep -q '^listening: 0$' <<< "$out"
    then ok "all three removed: the receiver runs without listening on 6514"
    else bad "the packages could not be removed as planned"; sed 's/^/       /' <<< "$out"; fi
    phase "upgrade from $prev to $TARGET (no stream: the receiver does not listen before it)"
    ag=$(agent_state a); boot=$(g a 'cat /proc/sys/kernel/random/boot_id'); since=$(g a "date '+%F %T'")
    vm put a "/pkg/$PKG.pgp" "$PKG.pgp" || { bad "the package could not be copied to the appliance"; return; }
    out=$(g a "esetlog upgrade /home/vmadmin/$PKG.pgp" 2>&1); echo "       $(head -n 1 <<< "$out")"
    if version_is a "$TARGET" 600 && vm wait-up a 300 "$boot"; then ok "version $TARGET installed, the appliance restarted"; else bad "version $TARGET was not installed"; return; fi
    kept a "$TARGET" 300 && ok "the upgrade was kept: healthy after the restart, not taken back" || bad "the upgrade was not kept"
    # the lines of the installation and of the upgrade in both logs (the rotated part first: update.log rotates
    # daily), what dpkg installed since the upgrade began, and the state of the three packages
    out=$(g a "S='$since'"'
      for f in update.log upgrade.log; do
        cat "/var/log/esetlog/$f.1" "/var/log/esetlog/$f" 2>/dev/null |
          grep -E "packages the appliance needs|missing packages|installing the appliance upgrade" | sed "s|^|$f: |"
      done
      zcat -f /var/log/dpkg.log* 2>/dev/null |
        awk -v s="$S" "\$1 \" \" \$2 >= s && \$3 == \"install\" {print \"dpkg: install \" \$4}"
      dpkg-query -W -f "\${Package} \${db:Status-Status}\n" jq rsyslog-openssl cron' 2>&1)
    inst=$(grep -c -E '^(jq|rsyslog-openssl|cron) installed$' <<< "$out")
    if [ "$x" = update.log ]; then # the line of the installation before the line of the upgrade
      order=$(awk -v w="$want" -v t="installing the appliance upgrade to version $TARGET" \
        'index($0, "update.log: ") == 1 && index($0, w) && !u {r=1} index($0, t) {u=1} END {print r+0}' <<< "$out")
    else order=$(grep -c -F "upgrade.log: $want" <<< "$out"); fi
    if [ "$order" -ge 1 ] && [ "$inst" = 3 ]; then ok "$what"
    else bad "the missing packages were not installed as an upgrade from $prev installs them (expected in $x: $want)"
      sed 's/^/       /' <<< "$out"; fi
    if [ "$x" = upgrade.log ]; then
      mta=$(grep -E '^dpkg: install (exim4|bsd-mailx)' <<< "$out" | sed 's/^dpkg: install //' | tr '\n' ' ')
      [ -z "$mta" ] && ok "cron came without the mail server it recommends (dpkg installed no exim4 or bsd-mailx)" ||
        bad "cron came with the mail server it recommends: $mta"
    fi
    no_mail_server a
    agent_kept a "$ag"
    V=$TARGET
    connected a 300 || true; settled a 300 || true
    doctor a "after the upgrade"
    stream "stream after the upgrade" s2 "$WANA" "${R}B" 10 30
    return
  fi

  # what 1.5.1 and earlier leave on some appliances, put right by the upgrade (installer/update-apply.sh): WAZUH_VERSION
  # naming another agent than the one installed (an agent chosen at the installation), and chrony's leap second zone
  # right/UTC, which Debian 13 no longer ships (lp: its lines and those of the leap second list, which takes the place
  # of each of them)
  lp=$(g a 'sed -i "s/^WAZUH_VERSION=.*/WAZUH_VERSION=\"4.14.11-1\"/" /etc/esetlog/config
c=/etc/chrony/chrony.conf; echo "leapsectz right/UTC" >> $c
grep -c -x -e "leapsectz right/UTC" -e "leapseclist /usr/share/zoneinfo/leap-seconds.list" $c' 2>/dev/null)
  phase "upgrade from $prev to $TARGET under a stream"
  upgrade_under_stream "$PKG" "$TARGET" s1 "${R}A"
  V=$TARGET
  out=$(g a 'c=/etc/chrony/chrony.conf; l="leapseclist /usr/share/zoneinfo/leap-seconds.list"
echo "$(grep "^WAZUH_VERSION=" /etc/esetlog/config) installed $(dpkg-query -W -f "\${Version}" wazuh-agent)"
echo "leapsectz $(grep -c -x "leapsectz right/UTC" $c), leapseclist $(grep -c -x "$l" $c)"' 2>/dev/null)
  x=$(sed -n 1p <<< "$out"); v=${x##* }
  [ "$x" = "WAZUH_VERSION=\"$v\" installed $v" ] && ok "the upgrade set WAZUH_VERSION to the agent installed ($v)" ||
    bad "after the upgrade ${x:-no answer} (the agent installed expected as WAZUH_VERSION, not 4.14.11-1)"
  x=$(sed -n 2p <<< "$out")
  [ "$x" = "leapsectz 0, leapseclist ${lp:-?}" ] && ok "the upgrade put the leap second list in chrony.conf ($x)" ||
    bad "chrony.conf after the upgrade: ${x:-no answer} (leapsectz 0, leapseclist ${lp:-?} expected)"

  phase "what $V adds works on the upgraded appliance"
  out=$(g a "esetlog trace-event '${R}A-0000020'" 2>&1)
  grep -q 'confirmed by the manager' <<< "$out" && ok "trace-event finds an event sent before the upgrade: confirmed by the manager" || { bad "trace-event does not show the event as confirmed"; sed 's/^/       /' <<< "$out"; }
  out=$(g a 'esetlog status --json | jq -r ".collector_state | \"version \(.version), agent \(.agent_status), feeding \(.feeding)\""' 2>&1)
  [ "$out" = "version $V, agent connected, feeding on" ] && ok "the state as JSON: $out" || bad "the state as JSON: $out"
  g a 'systemctl start esetlog-state.service' >/dev/null 2>&1; n=0
  for _ in $(seq 1 12); do n=$(docker exec "$M" grep -c "\"id\":\"100627\"" /var/ossec/logs/alerts/alerts.json 2>/dev/null); [ "${n:-0}" = 0 ] || break; sleep 5; done
  [ "${n:-0}" -gt 0 ] && ok "the state of the appliance arrived at the manager (rule 100627)" || bad "no state of the appliance at the manager (rule 100627)"
  n=$(g a 'systemctl is-enabled esetlog-state.timer; systemctl is-active esetlog-state.timer' 2>/dev/null | tr '\n' ' ')
  [ "$n" = "enabled active " ] && ok "the timer of the state report is enabled and active" || bad "the timer of the state report: $n"
  no_mail_server a
  stream "stream after the upgrade" s2 "$WANA" "${R}B" 10 30

  helpers a "at the end"

  phase "the power button of the hypervisor"
  out=$(vm powerdown a 180) && ok "${out#*] }" || bad "$out"
}

sample(){ # sample <node>: "<unfed bytes> <unconfirmed bytes> <store MB> <memory available, kB>"
  g "$1" 'esetlog status --json | jq -r ".collector_state | \"\(.unfed_bytes) \(.unconfirmed_bytes) \(.store_mb)\""; awk "/^MemAvailable:/ {print \$2}" /proc/meminfo' 2>/dev/null | tr '\n' ' '; }
cpu(){ # cpu <node>: the processor's counters since the start, "<busy> <all>"
  g "$1" 'awk "/^cpu / {print \$2 + \$3 + \$4 + \$7 + \$8 + \$9, \$2 + \$3 + \$4 + \$5 + \$6 + \$7 + \$8 + \$9}" /proc/stat' 2>/dev/null; }
rq(){ # rq <node>: the receiver's queue by its own counters (written every 5 minutes, counted since its start)
  g "$1" 'f=/var/log/esetlog/rsyslog-stats.log
m=$(grep -a " eset: origin=core.queue" $f | tail -n 1); d=$(grep -a " eset.DA.: origin=core.queue" $f | tail -n 1)
echo "at most $(printf "%s" "$m" | sed -n "s/.*maxqsize=\([0-9]*\).*/\1/p") events waiting in memory, $(printf "%s" "$d" | sed -n "s/.* enqueued=\([0-9]*\).*/\1/p") through its queue on the disk, $(printf "%s %s" "$m" "$d" | tr " " "\n" | awk -F= "/^discarded/ {s += \$2} END {print s + 0}") discarded"' 2>/dev/null; }
busy(){ # busy "<busy> <all>" "<busy> <all>": the processor's share between two looks, in percent
  awk -v a="$1" -v b="$2" 'BEGIN { split(a, x, " "); split(b, y, " "); d = y[2] - x[2]; if (d > 0) printf("%.0f", 100 * (y[1] - x[1]) / d); else printf("?") }'; }
measure(){ # measure <sender> <marker> <what> <seconds to wait for the stream> <send.py arguments>: one line of the table
  # ($OUT/load.txt): the stream runs, what waits and the memory left are looked at every 20 s; sets LAST
  local name=$1 mark=$2 what=$3 wait=$4 out="" c0 c1 t0 lag wrote q peak=0 low=99999999 s n=0 rate sp; shift 4
  c0=$(cpu a)
  vm send "$name" "$WANA" "$mark" "$@" --ca /w/ca.pem --name syslog.vm.test
  until out=$(vm send-wait "$name" 20 2>&1); do
    n=$((n + 1)); [ "$n" -lt $(( wait / 20 + 30 )) ] || { bad "$what: the sender did not end in time"; out=$(vm send-stop "$name" 2>&1); break; }
    s=$(sample a)
    # shellcheck disable=SC2086  # four numbers
    set -- $s
    case "${1:-}" in ""|*[!0-9]*) ;; *) [ "$1" -le "$peak" ] || peak=$1 ;; esac
    case "${4:-}" in ""|*[!0-9]*) ;; *) [ "$4" -ge "$low" ] || low=$4 ;; esac
  done
  c1=$(cpu a); LAST=$(sent "$out"); rate=$(sed -n 's/.* in [0-9]* s (\([0-9.]*\) a second).*/\1/p' <<< "$out" | tail -n 1)
  t0=$(date +%s)
  # what came faster than the disk takes it waits in the receiver's queue first: until all of it is in the event files
  n=0; while [ "$(g a "cat /var/log/eset/eset-*.json 2>/dev/null | grep -c -a '$mark-'" 2>/dev/null)" != "$LAST" ]; do
    n=$((n + 1)); [ "$n" -lt $(( LAST / 1000 + 120 )) ] || break; sleep 10; done
  wrote=$(( $(date +%s) - t0 ))
  [ "$MANAGER_AWAY" = no ] || { vm manager-back; connected a 900 || true; }
  settled a $(( LAST / 200 + 900 )) || true; lag=$(( $(date +%s) - t0 ))
  q=$(rq a); s=$(sample a)
  sp=$(g a 'esetlog status --json | jq -r .collector_state.feed_speed_bytes_per_s' 2>/dev/null)
  # shellcheck disable=SC2086
  set -- $s
  printf '%s: %d events, %s a second taken, all in the event files %d s after the stream, most waiting to be fed %d KB, all confirmed %d s after the stream%s, processor %s %% during the stream, least memory available %d MB, event store %s MB, feed speed %s bytes a second; the receiver since its start: %s\n' \
    "$what" "$LAST" "${rate:-?}" "$wrote" $(( peak / 1024 )) "$lag" "$([ "$MANAGER_AWAY" = no ] || echo " (the manager came back once they were in the files)")" "$(busy "$c0" "$c1")" $(( low / 1024 )) "${3:-?}" "${sp:-?}" "$q" | tee -a "$OUT/load.txt" | sed 's/^/       /'
  counted "$what" "$mark" "$LAST" 600 "$([ "$MANAGER_AWAY" = no ] || echo twice)"
}
max_lines(){ # max_lines <node>: with MAX_LINES set, the agent reads that many lines of a file in one go and the guard
  # feeds doses of a quarter of it (delivery.sh, ESETLOG_MAX_LINES in the guard's environment): larger doses measured
  [ -n "${MAX_LINES:-}" ] || return 0
  local out
  out=$(g "$1" "mkdir -p /etc/systemd/system/esetlog-watchdog.service.d
printf '[Service]\nEnvironment=ESETLOG_MAX_LINES=$MAX_LINES\n' > /etc/systemd/system/esetlog-watchdog.service.d/90-measure-max-lines.conf
( . /etc/esetlog/config; . /usr/local/lib/esetlog/nodes.sh; ESETLOG_MAX_LINES=$MAX_LINES; . /usr/local/lib/esetlog/delivery.sh; . /usr/local/lib/esetlog/agentconf.sh; agent_conf_write )
systemctl daemon-reload; systemctl restart wazuh-agent esetlog-watchdog; sleep 5
grep -h '^logcollector.max_lines=' /var/ossec/etc/local_internal_options.conf; systemctl show esetlog-watchdog -p Environment --value" 2>&1)
  if grep -qx "logcollector.max_lines=$MAX_LINES" <<< "$out" && grep -q "ESETLOG_MAX_LINES=$MAX_LINES" <<< "$out"; then
    ok "$1: doses of $(( MAX_LINES / 4 )) events (logcollector.max_lines $MAX_LINES)"
  else bad "$1: MAX_LINES $MAX_LINES not in effect: $(tr '\n' ' ' <<< "$out")"; fi
  connected "$1" 300 || true; settled "$1" 300 || true
}
load(){
  local i=0 step rate secs size out
  MANAGER_AWAY=no

  phase "installation (variant $VARIANT, ${CPUS:-1} CPU, ${MEM:-1024} MB)"
  vm install a "$VARIANT" single || { bad "the machine did not start"; return; }
  vm wait-ready a 1800 || { bad "the appliance did not finish its first start"; return; }
  ok "installed and started"
  installed a "$VARIANT"
  vm ca a || { bad "the appliance showed no root CA (esetlog show-ca)"; return; }
  connected a 300 || true; settled a 300 || true
  doctor a "after the first start"
  max_lines a
  echo "variant $VARIANT, ${CPUS:-1} CPU, ${MEM:-1024} MB, version $V, run $RUN, logcollector.max_lines ${MAX_LINES:-2000} (doses of $(( ${MAX_LINES:-2000} / 4 )))" > "$OUT/load.txt"

  for step in ${LOAD:-10:1800:500 100:1800:500 250:1800:500 500:300:500 1000:300:500 100:600:7000}; do
    i=$((i + 1)); IFS=: read -r rate secs size <<< "$step"
    phase "$rate events a second for $secs seconds${size:+, $size bytes each}"
    if [ -n "$size" ]; then measure "l$i" "${R}L$i" "$rate a second for $secs s, $size bytes each" "$secs" --rate "$rate" --seconds "$secs" --size "$size"
    else measure "l$i" "${R}L$i" "$rate a second for $secs s" "$secs" --rate "$rate" --seconds "$secs"; fi
  done

  phase "${BACKLOG:-1000000} events sent as fast as the receiver takes them, the manager away"
  vm manager-cut; sleep 30; MANAGER_AWAY=yes
  measure lb "${R}LB" "${BACKLOG:-1000000} events of 500 bytes at once, the manager away" 7200 --rate 20000 --count "${BACKLOG:-1000000}" --size 500
  doctor a "at the end"
  echo; echo "the measurements ($OUT/load.txt):"; sed 's/^/  /' "$OUT/load.txt"

  helpers a "at the end"

  phase "the power button of the hypervisor"
  out=$(vm powerdown a 180) && ok "${out#*] }" || bad "$out"
}

outage(){
  local mins=${OUTAGE_MINUTES:-1440} rate=${OUTAGE_RATE:-5} out t0 t1 secs s

  secs=$(( mins * 60 ))
  if [ -z "${RESUME:-}" ]; then
    phase "installation (variant $VARIANT)"
    vm install a "$VARIANT" single || { bad "the machine did not start"; return; }
    vm wait-ready a 1800 || { bad "the appliance did not finish its first start"; return; }
    ok "installed and started"
    installed a "$VARIANT"
    vm ca a || { bad "the appliance showed no root CA (esetlog show-ca)"; return; }
    connected a 300 || true; settled a 300 || true
    doctor a "after the first start"
    max_lines a

    phase "the manager away for $mins minutes under $rate events a second"
    vm send o1 "$WANA" "${R}O" --rate "$rate" --seconds $(( secs + 900 )) --ca /w/ca.pem --name syslog.vm.test
    sleep 60; vm manager-cut; docker exec "$C" sh -c 'date +%s > /w/outage-cut'
    [ -z "${KEEP:-}" ] || echo "       should this script end early: RESUME=$RUN KEEP=1 $0 outage <directory> takes the run up again"
  else
    phase "the manager away for $mins minutes under $rate events a second (taken up again)"
  fi
  t0=$(docker exec "$C" cat /w/outage-cut)
  while [ $(( $(vm now) - t0 )) -lt "$secs" ]; do
    s=$(( secs - ($(vm now) - t0) )); [ "$s" -le 1800 ] || s=1800; [ "$s" -lt 1 ] || sleep "$s"
    s=$(g a 'esetlog status --json | jq -r ".collector_state | \"store \(.store_mb) MB in \(.store_files) files, \(.unfed_bytes) bytes wait, feeding \(.feeding), agent \(.agent_status), receiver listens: \(.receiver_listens), warnings: \(.warning_keys), catches up \(.catches_up), the event store full in \(.store_limit_s) s\""' 2>&1)
    echo "       [$(date -u +%T)] after $(( ($(vm now) - t0) / 60 )) minutes: $s"
  done
  case "$s" in *"feeding held"*"receiver listens: yes"*) ok "at the end of the outage the events wait and the receiver listens" ;; *) bad "at the end of the outage: $s" ;; esac
  case "$s" in *", catches up held, the event store full in "[0-9]*) ok "at the end of the outage the state says how long the store holds what comes in (${s##*full in })" ;; *) bad "at the end of the outage, what follows for what waits: ${s##*warnings: }" ;; esac
  out=$(g a 'journalctl --list-boots --no-pager | grep -cE "[0-9a-f]{32}"' 2>/dev/null); echo "       starts of the appliance so far: ${out:-?}"

  phase "the manager is back"
  vm manager-back; t1=$(date +%s)
  connected a 900 && ok "the agent is connected again $(( $(date +%s) - t1 )) s after the manager came back" || bad "the agent did not connect again within 15 minutes"
  # the stream goes on, so something always waits for its turn: the backlog counts as fed once no more waits than
  # half a minute of the stream brings
  fed_up a $(( rate * 30 * 400 )) $(( secs * rate / 200 + 1800 )) && ok "the backlog of the outage was fed $(( $(date +%s) - t1 )) s after the manager came back" || bad "the backlog of the outage was not fed"
  out=$(vm send-wait o1 1500); LAST=$(sent "$out"); echo "       $(tail -n 1 <<< "$out")"
  settled a 600 && ok "everything fed and confirmed" || bad "not everything fed and confirmed"
  s=$(g a 'esetlog status --json | jq -r ".collector_state | \"catches up \(.catches_up), feed speed \(.feed_speed_bytes_per_s) bytes a second\""' 2>&1)
  case "$s" in "catches up yes, feed speed "[0-9]*) ok "after the outage: $s" ;; *) bad "after the outage: $s" ;; esac
  after_break "outage of $mins minutes" o1 a "${R}O" "$LAST" "$LAST" $(( rate * 40 + 50 ))
  doctor a "after the outage"
  s=$(g a 'esetlog status --json | jq -r ".collector_state | \"store \(.store_mb) MB in \(.store_files) files, warnings: \(.warning_keys)\""' 2>&1); echo "       $s"
  helpers a "at the end"

  phase "the power button of the hypervisor"
  out=$(vm powerdown a 180) && ok "${out#*] }" || bad "$out"
}

pair_from_release(){
  local out now before act="" sby="" t0 ra="" rb="" n x prev aga agb
  NODES="a b"

  phase "installation of both nodes from the ISO of the published release (variant $VARIANT)"
  vm install a "$VARIANT" a && vm install b "$VARIANT" b || { bad "the machines did not start"; return; }
  vm wait-ready a 1800 || { bad "node a did not finish its first start"; return; }
  vm wait-ready b 900 || { bad "node b did not finish its first start"; return; }
  installed a "$VARIANT"; prev=$IVER; installed b "$VARIANT"
  [ -n "$prev" ] && [ "$prev" = "$IVER" ] && ok "version $prev on both nodes" || { bad "versions ${prev:-?} and ${IVER:-?} installed"; return; }
  released "$prev" || return
  # paired, by what every version shows: the mark of the pairing and the role of each node
  t0=$(date +%s)
  while [ $(( $(date +%s) - t0 )) -lt 600 ]; do
    ra=$(g a 'test -f /var/lib/esetlog/ha/paired && esetlog ha role --short' 2>/dev/null); rb=$(g b 'test -f /var/lib/esetlog/ha/paired && esetlog ha role --short' 2>/dev/null)
    case "$ra $rb" in "MASTER BACKUP") act=a; sby=b; break ;; "BACKUP MASTER") act=b; sby=a; break ;; esac
    sleep 10
  done
  [ -n "$act" ] && ok "paired: node $act is active, node $sby is standby" || { bad "the nodes did not pair (node a: ${ra:-no answer}; node b: ${rb:-no answer})"; return; }
  vm ca a || { bad "node a showed no root CA (esetlog show-ca)"; return; }
  connected a 300 && connected b 300 && ok "the agents of both nodes are connected to the manager" || bad "an agent is not connected to the manager"
  for n in a b; do doctor "$n" "node $n, version $prev"; done
  test_key a && test_key b || return

  phase "upgrade of the pair from $prev to $TARGET under a stream of 20 events a second to the shared address"
  aga=$(agent_state a); agb=$(agent_state b)
  vm put "$act" "/pkg/$PKG.pgp" "$PKG.pgp" || bad "the package could not be copied to node $act"
  vm send s1 "$VIP" "${R}A" --rate 20 --seconds 2700 --ca /w/ca.pem --name syslog.vm.test
  sleep 15; now=$(vm now); out=$(g "$act" "esetlog upgrade /home/vmadmin/$PKG.pgp" 2>&1); sed 's/^/       /' <<< "$out"
  if version_is "$sby" "$TARGET" 900 && kept "$sby" "$TARGET" 600; then ok "the standby node (node $sby) runs $TARGET and found itself healthy"; else bad "the standby node (node $sby) was not upgraded"; fi
  if version_is "$act" "$TARGET" 1200 && kept "$act" "$TARGET" 600; then ok "the node that was active (node $act) runs $TARGET and found itself healthy"; else bad "the node that was active (node $act) was not upgraded"; fi
  t0=$(date +%s); x=""
  while [ $(( $(date +%s) - t0 )) -lt 300 ]; do
    x="$(hastate a)|$(hastate b)"
    case "$x" in "yes MASTER BACKUP same same|yes BACKUP MASTER same same"|"yes BACKUP MASTER same same|yes MASTER BACKUP same same") break ;; esac
    sleep 10
  done
  case "$x" in "yes MASTER BACKUP same same|yes BACKUP MASTER same same"|"yes BACKUP MASTER same same|yes MASTER BACKUP same same") ok "after the upgrade one node is active, the other standby, settings and certificate in step" ;;
    *) bad "the pair after the upgrade (node a|node b): $x" ;; esac
  vm send-stop s1 >/dev/null; out=$(vm send-wait s1 330); LAST=$(sent "$out"); echo "       $(tail -n 1 <<< "$out")"
  before=$(vm sent-before s1 $(( now - 2 )))
  for n in a b; do connected "$n" 300 || true; settled "$n" 300 || true; done
  after_break "upgrade of the pair" s1 "a b" "${R}A" "$LAST" "$before" 800
  for n in a b; do doctor "$n" "node $n after the upgrade"; no_mail_server "$n"; done
  agent_kept a "$aga"; agent_kept b "$agb"

  phase "a setting the new version adds, changed on one node, reaches the other"
  case "$(role a) $(role b)" in "MASTER BACKUP") act=a; sby=b ;; *) act=b; sby=a ;; esac
  g "$act" 'esetlog set-state-report off' >/dev/null 2>&1; x=""
  for _ in $(seq 1 12); do x=$(g "$sby" 'esetlog show-config | grep STATE_REPORT' 2>/dev/null); case "$x" in *no*) break ;; esac; sleep 5; done
  case "$x" in *no*) ok "the state report turned off on the active node is off on the standby node ($x)" ;; *) bad "the state report turned off on the active node: the standby node has ${x:-no answer}" ;; esac
  g "$sby" 'esetlog set-state-report on' >/dev/null 2>&1; x=""
  for _ in $(seq 1 12); do x=$(g "$act" 'esetlog show-config | grep STATE_REPORT' 2>/dev/null); case "$x" in *yes*) break ;; esac; sleep 5; done
  case "$x" in *yes*) ok "and turned on again on the standby node, on on the active node ($x)" ;; *) bad "the state report turned on again on the standby node: the active node has ${x:-no answer}" ;; esac
  stream "stream to the shared address after the upgrade" s2 "$VIP" "${R}B" 10 30

  if [ "$TARGET" != "$NEXT" ] && [ -f "$B/update-next.pgp" ]; then
    phase "an upgrade of the pair that stopped half-way (to $NEXT) is finished by running it again, under a stream"
    case "$(role a) $(role b)" in "MASTER BACKUP") act=a; sby=b ;; *) act=b; sby=a ;; esac
    aga=$(agent_state a); agb=$(agent_state b)
    for n in a b; do vm put "$n" /pkg/update-next.pgp update-next.pgp || bad "the package could not be copied to node $n"; done
    vm send s3 "$VIP" "${R}C" --rate 20 --seconds 2700 --ca /w/ca.pem --name syslog.vm.test
    sleep 15; now=$(vm now); out=$(g "$act" 'esetlog upgrade /home/vmadmin/update-next.pgp' 2>&1); sed 's/^/       /' <<< "$out"
    # the window of the active node ends early, as a restart of the node or an administrator would end it, once it
    # has asked the standby node to go first: the standby node upgrades, the active node does not
    x=0; for _ in $(seq 1 30); do x=$(g "$act" "grep -c 'to upgrade to $NEXT first' /var/log/esetlog/update.log" 2>/dev/null); [ "${x:-0}" = 0 ] || break; sleep 2; done
    g "$act" 'systemctl stop esetlog-update.service' >/dev/null 2>&1
    if version_is "$sby" "$NEXT" 900 && kept "$sby" "$NEXT" 600; then ok "the standby node (node $sby) runs $NEXT; the window of the active node was ended meanwhile"; else bad "the standby node (node $sby) was not upgraded"; fi
    x=$(g "$act" 'cat /etc/esetlog/version; systemctl is-active esetlog-update.service' 2>/dev/null | tr '\n' ' ')
    case "$x" in "$TARGET inactive "|"$TARGET failed ") ok "the active node (node $act) still runs $TARGET and its window has ended: the pair runs two versions" ;; *) bad "the active node after its window was ended: $x" ;; esac
    # the node that runs the new version says where the command belongs, and its self-check warns once the two
    # versions have lasted a quarter of an hour (the time is set back here)
    out=$(g "$sby" 'esetlog upgrade /home/vmadmin/update-next.pgp' 2>&1)
    if grep -q "node $(tr ab AB <<< "$act") runs version $TARGET: run this command there" <<< "$out"; then ok "on the node that runs $NEXT the command names the node it belongs on"
    else bad "the command on the node that runs $NEXT does not name the other node"; sed 's/^/       /' <<< "$out"; fi
    out=$(g "$sby" 'echo $(( $(date +%s) - 1000 )) > /run/esetlog/ha-versions-since; /usr/local/sbin/esetlog-selfcheck; tail -n 3 /var/log/esetlog/selfcheck.log' 2>&1)
    if grep -q "an upgrade of the pair stopped half-way" <<< "$out"; then ok "the self-check of that node warns of the two versions"
    else bad "no warning of the two versions of the pair"; sed 's/^/       /' <<< "$out" | cut -c1-300; fi
    # again, on the node with the older version
    out=$(g "$act" 'esetlog upgrade /home/vmadmin/update-next.pgp' 2>&1); sed 's/^/       /' <<< "$out"
    grep -q "version $NEXT runs on this node already" <<< "$out" || bad "node $sby did not answer that it runs $NEXT already"
    if version_is "$act" "$NEXT" 1200 && kept "$act" "$NEXT" 600; then ok "run again on node $act, the upgrade finished: it runs $NEXT and found itself healthy"; else bad "the second run did not upgrade node $act"; fi
    t0=$(date +%s); x=""
    while [ $(( $(date +%s) - t0 )) -lt 300 ]; do
      x="$(hastate a)|$(hastate b)"
      case "$x" in "yes MASTER BACKUP same same|yes BACKUP MASTER same same"|"yes BACKUP MASTER same same|yes MASTER BACKUP same same") break ;; esac
      sleep 10
    done
    case "$x" in "yes MASTER BACKUP same same|yes BACKUP MASTER same same"|"yes BACKUP MASTER same same|yes MASTER BACKUP same same") ok "after the second run one node is active, the other standby, settings and certificate in step" ;;
      *) bad "the pair after the second run (node a|node b): $x" ;; esac
    vm send-stop s3 >/dev/null; out=$(vm send-wait s3 330); LAST=$(sent "$out"); echo "       $(tail -n 1 <<< "$out")"
    before=$(vm sent-before s3 $(( now - 2 )))
    for n in a b; do connected "$n" 300 || true; settled "$n" 300 || true; done
    after_break "upgrade of the pair in two runs" s3 "a b" "${R}C" "$LAST" "$before" 800
    for n in a b; do doctor "$n" "node $n after the second run"; done
    agent_kept a "$aga"; agent_kept b "$agb"
    out=$(g "$sby" '/usr/local/sbin/esetlog-selfcheck; ls /run/esetlog/selfcheck/ha-version /run/esetlog/ha-versions-since 2>/dev/null')
    [ -z "$out" ] && ok "the warning of the two versions is gone" || bad "the warning of the two versions stays: $out"
  fi
  for n in a b; do helpers "$n" "node $n at the end"; done

  phase "the power button of the hypervisor, both nodes"
  for n in a b; do out=$(vm powerdown "$n" 180) && ok "${out#*] }" || bad "$out"; done
}

firstboot(){
  local out n boot r r0 m s w

  phase "installation from the ISO with the way out to the Debian mirrors refused (variant $VARIANT)"
  vm mirror-cut || { bad "the way out could not be refused"; return; }
  r0=$(restarts a)
  vm install a "$VARIANT" single || { bad "the machine did not start"; return; }
  if vm wait-console a '\[firstboot [0-9:]+\] FAILED \(exit' 1800; then ok "the first start stopped: '[firstboot <time>] FAILED (exit' on the serial console"
  else bad "the first start did not stop: no '[firstboot <time>] FAILED (exit' on the serial console"; vm mirror-back; return; fi
  n=$(docker exec "$C" grep -a -c 'nftables installed from the installer medium' /out/a/serial.log)
  [ "${n:-0}" -ge 1 ] && ok "the first start installed nftables from the installer medium" || bad "the first start did not install nftables from the installer medium"
  n=$(docker exec "$C" grep -a -c 'ERROR: the base packages could not be installed: rsyslog rsyslog-openssl chrony jq' /out/a/serial.log)
  [ "${n:-0}" -ge 1 ] && ok "the first start names the packages it could not install" || bad "the first start does not name the packages it could not install"
  n=$(docker exec "$C" grep -a -c 'WITHOUT its firewall: a fallback ruleset drops all inbound traffic except loopback and replies' /out/a/serial.log)
  [ "${n:-0}" -ge 1 ] && ok "the first start says its fallback ruleset is loaded" || bad "the first start does not say its fallback ruleset is loaded"
  # a restart, were there one, would follow within half a minute (cloud-init's power_state)
  sleep 60
  stays_up a "$r0"
  vm shot a firstboot-failed

  phase "the failed state: the fallback ruleset from both networks, the console's login screen and what listens, a restart"
  silent "the failed state"
  # typed on the console (SSH stays masked until a first start has finished): the banner's state and the listening
  # sockets to the serial port, then a restart, which empties /run
  n=$(docker exec "$C" grep -a -c ' login: ' /out/a/serial.log); m=$(console_mark a)
  vm console-run a "sh -c '{ echo ==fb-banner==; test -s /run/esetlog-banner.redraw && grep -h -e FIRST.BOOT.FAILED -e cause.fixed /run/esetlog-banner.shown; echo ==fb-ss==; ss -Hlntup | cat; echo ==fb-end==; } > /dev/ttyS0; systemctl reboot'" ||
    { bad "the commands could not be typed on the console"; vm mirror-back; return; }
  vm wait-console a '==fb-end==$' 60 || bad "the commands typed on the console wrote nothing to its serial port"
  redrawn a fb-banner
  # systemd-timesyncd runs until the first start masks it: its NTP client socket (unconnected UDP on a random port,
  # which ss -l lists) is no service
  out=$(console_said a fb-ss | awk '/^(tcp|udp) / && !/"systemd-timesyn"/ {print $1 " " $5}' | sort -u)
  if [ -n "$out" ] && ! grep -q -v -E '^(tcp|udp) 127\.0\.0\.5[34](%lo)?:53$' <<< "$out"; then ok "only the local resolver listens, the NTP client's socket aside ($(tr '\n' ';' <<< "$out" | sed 's/;$//; s/;/; /g'))"
  else bad "listening in the failed state: $(tr '\n' ';' <<< "${out:-nothing}" | sed 's/;$//; s/;/; /g') (only 127.0.0.53 and 127.0.0.54 on 53 expected)"; fi
  # cloud-init does not run the first start again at this start: nftables.service loads the fallback ruleset
  if vm wait-console a ' login: ' 300 $(( ${n:-0} + 1 )); then
    r=$(restarts a)
    [ "$r" = $(( r0 + 2 )) ] && ok "restarted from its console in the failed state (QEMU's RESET events)" || bad "$(( r - r0 )) restarts since the installation began, 2 expected (the installer's, the one typed on the console)"
  else bad "the machine did not come up again after the restart typed on its console"; vm mirror-back; return; fi
  vm shot a firstboot-restarted
  # the banner that the failed first start drew, as the getty of the serial console prints it after the restart
  # (nothing draws it again before a first start has finished): the fallback ruleset's unit was started with it
  s=$(login_screen a "$m"); out=$(grep -o 'nftables: [a-z]*' <<< "$s" | head -n 1)
  [ "$out" = "nftables: active" ] && ok "the banner the failed first start drew names nftables active" ||
    bad "the banner the failed first start drew names ${out:-no state of nftables}, not nftables: active"
  silent "the failed state after a restart"

  phase "the way out open again, the first start run again from the machine's console (esetlog firstboot-retry)"
  vm mirror-back
  vm console-run a 'esetlog firstboot-retry' || { bad "the command could not be typed on the console"; return; }
  vm wait-ready a 1800 || { bad "the appliance did not finish its first start after esetlog firstboot-retry"; return; }
  ok "the first start ran again and finished, the appliance restarted"
  installed a "$VARIANT"
  [ "$IVER" = "$V" ] && ok "version $IVER" || bad "version $IVER installed, $V expected"
  out=$(g a 'grep -E "base packages|FAILED|every package the appliance needs|^\[firstboot [0-9:]+\] done" /var/log/esetlog/firstboot.log' 2>&1)
  if grep -q 'ERROR: the base packages could not be installed' <<< "$out" && grep -q 'FAILED (exit 1)' <<< "$out" &&
     grep -q 'base packages installed: rsyslog rsyslog-openssl chrony jq' <<< "$out" &&
     grep -q 'every package the appliance needs is installed' <<< "$out"; then
    ok "the first start's log: the run that failed, then the run again, which installed the base packages"
  else bad "the first start's log does not show the run that failed and the run again"; sed 's/^/       /' <<< "$out"; fi
  # cloud-init's package stage found no mirror: the run again brought the Debian updates of the image as well, so
  # apt's package lists (the first start's) leave nothing to upgrade; one the mirror published during the run shows too
  out=$(g a 'apt-get -s -o Debug::NoLocking=1 dist-upgrade < /dev/null 2>&1; echo "rc=$?"' 2>&1)
  n=$(grep -c '^Inst ' <<< "$out")
  if [ "$n" = 0 ] && grep -qx 'rc=0' <<< "$out"; then
    ok "after the run again nothing of the Debian image is left to upgrade (apt-get -s dist-upgrade)"
  else bad "after the run again apt would still upgrade $n packages of the Debian image (apt-get -s dist-upgrade):"
    grep -e '^Inst ' -e '^E: ' -e '^rc=' <<< "$out" | head -n 5 | cut -c1-120 | sed 's/^/       /'
    [ -n "$out" ] || echo "       (no answer)"; fi
  vm ca a || { bad "the appliance showed no root CA (esetlog show-ca)"; return; }
  connected a 300 || true; settled a 300 || true
  doctor a "after the first start run again"
  stream "stream after the first start run again" s1 "$WANA" "${R}F" 10 30

  phase "jq and rsyslog-openssl removed from the running appliance: what says so, and the update window"
  g a 'DEBIAN_FRONTEND=noninteractive apt-get -y -q purge jq rsyslog-openssl > /dev/null 2>&1; systemctl restart rsyslog' > /dev/null 2>&1
  # the self-check speaks of a receiver without its listener once it has run for a minute
  sleep 75
  out=$(T=180 g a 'esetlog selfcheck-now > /dev/null 2>&1; grep -E "packages the appliance needs are missing|does not listen on 6514" /var/log/esetlog/selfcheck.log
/usr/local/sbin/esetlog-banner --no-redraw; grep -E "PACKAGES MISSING|NOT listening" /etc/issue; esetlog doctor > /tmp/doctor.txt 2>&1; echo "doctor rc=$?"; grep -E "^FAIL (packages|not listening)" /tmp/doctor.txt' 2>&1)
  grep -q 'packages the appliance needs are missing: rsyslog-openssl jq' <<< "$out" && ok "the self-check names the missing packages" || bad "the self-check does not name the missing packages"
  grep -q 'does not listen on 6514' <<< "$out" && ok "the self-check finds the receiver running without its listener" || bad "the self-check does not see the receiver without its listener"
  grep -q 'PACKAGES MISSING: rsyslog-openssl jq' <<< "$out" && grep -q 'active, NOT listening on 6514' <<< "$out" && ok "the banner shows the missing packages and the receiver without its listener" || bad "the banner does not show both"
  grep -q '^doctor rc=1$' <<< "$out" && grep -q '^FAIL packages the appliance needs are missing: rsyslog-openssl jq' <<< "$out" && ok "doctor fails and names the packages" || bad "doctor does not fail on the missing packages"
  for r in 100686 100687; do
    n=0; for _ in $(seq 1 24); do n=$(docker exec "$M" grep -c "\"id\":\"$r\"" /var/ossec/logs/alerts/alerts.json 2>/dev/null); [ "${n:-0}" = 0 ] || break; sleep 5; done
    [ "${n:-0}" -ge 1 ] && ok "the manager alerts with rule $r" || bad "no alert of rule $r at the manager"
  done
  boot=$(g a 'cat /proc/sys/kernel/random/boot_id'); m=$(console_mark a)
  g a 'systemctl start --no-block esetlog-update.service' > /dev/null 2>&1
  vm wait-up a 1200 "$boot" && ok "the update window restarted the appliance" || bad "the update window did not restart the appliance"
  # the login screen of the start that follows names the result of the window's update ("updated:" or "no new
  # packages", not the packages it installed because they were missing), not the restart it ended with
  s=$(login_screen a "$m" | grep -m 1 'last update window: ' | sed 's/^ *//')
  w="after the update window's restart the login screen"
  case "$s" in
    *" rebooting: "*|"") bad "$w names ${s:-no update window}, not the result of the window's update" ;;
    *" updated:"*|*" no new packages"*) ok "$w names the result of the window's update (${s#last update window: })" ;;
    *) bad "$w names $s, not the result of the window's update" ;;
  esac
  out=$(g a 'grep -E "packages the appliance needs|missing packages" /var/log/esetlog/update.log | tail -n 3
dpkg-query -W -f "\${Package} \${db:Status-Status}\n" jq rsyslog-openssl' 2>&1)
  if grep -q 'installed the missing packages: rsyslog-openssl jq' <<< "$out" && grep -q '^jq installed$' <<< "$out" && grep -q '^rsyslog-openssl installed$' <<< "$out"; then
    ok "the update window installed the missing packages"
  else bad "the update window did not install the missing packages"; sed 's/^/       /' <<< "$out"; fi
  connected a 300 || true; settled a 300 || true
  doctor a "after the update window"
  stream "stream after the update window" s2 "$WANA" "${R}G" 10 30
  r=$(g a 'systemctl --failed --no-legend --plain | cut -d" " -f1 | tr "\n" " "' 2>/dev/null)
  [ -z "${r// /}" ] && ok "no failed unit at the end" || bad "failed units at the end: $r"

  first_start_cut
  first_start_cut_packages
}

first_start_cut(){ # firstboot: a new installation, the way out open, and a power cut as its first start begins the
  # agent's step, before the package is unpacked: the first start ends without a marker of its own, and cloud-init
  # does not run it again
  local out n m r s
  phase "installed again, the way out open, and a power cut as its first start begins the agent's step"
  # the appliance of the steps above is lost: the manager forgets its agent (the new one enrolls with its name)
  vm cut a > /dev/null 2>&1; forget_agent a
  n=$(console_count a '\[firstboot [0-9:]+\] (Wazuh agent |FAILED \(exit)')
  vm install a "$VARIANT" single || { bad "the machine did not start"; return; }
  out=$(vm cut-at a '\[firstboot [0-9:]+\] (Wazuh agent |FAILED \(exit)' 1800 $(( ${n:-0} + 1 ))); echo "$out"
  case "$out" in
    *"power cut"*"FAILED (exit"*) bad "the first start failed before its agent's step"; return ;;
    *"power cut"*) ;;
    *) bad "the first start did not begin the agent's step"; return ;;
  esac
  m=$(console_mark a)
  vm start a || { bad "the machine did not start again after the power cut"; return; }
  s=$(login_screen a "$m")
  if grep -q 'FIRST BOOT FAILED at ' <<< "$s" && grep -q 'cause fixed: sudo esetlog firstboot-retry' <<< "$s"; then
    ok "the next start shows FIRST BOOT FAILED and the way back (sudo esetlog firstboot-retry) on the login screen"
  else s=$(grep -v '^ *-*$' <<< "${s:-nothing}" | head -n 3 | sed 's/^ *//' | tr '\n' '|')
    bad "the login screen of the next start shows no FIRST BOOT FAILED with the way back: $s"; fi
  vm shot a first-start-cut
  r=$(restarts a)
  vm console-run a 'esetlog firstboot-retry' || { bad "the command could not be typed on the console"; return; }
  vm wait-ready a 1800 || { bad "the appliance did not finish its first start after esetlog firstboot-retry"; return; }
  n=$(restarts a)
  if [ "$n" = $(( r + 1 )) ]; then
    ok "esetlog firstboot-retry typed on the console finished the first start, and the appliance restarted by itself"
  else bad "esetlog firstboot-retry finished the first start: $(( n - r )) restarts (RESET events, 1 expected)"; fi
  installed a "$VARIANT"
  [ "$IVER" = "$V" ] && ok "version $IVER" || bad "version $IVER installed, $V expected"
  vm ca a || { bad "the appliance showed no root CA (esetlog show-ca)"; return; }
  connected a 300 || true; settled a 300 || true
  doctor a "after the first start cut off and run again"
  dpkg_whole a "after the first start cut off and run again"
  stream "stream after the first start cut off and run again" s3 "$WANA" "${R}H" 10 30
}

first_start_cut_packages(){ # firstboot: a new installation whose package stage (cloud-init) a power cut ends while it
  # unpacks: dpkg was interrupted, and at the next start cloud-init runs the first start, which must finish dpkg's run
  local out n d m r
  phase "installed again, and a power cut while cloud-init's package stage unpacks"
  vm cut a > /dev/null 2>&1; forget_agent a
  n=$(console_count a 'cloud-init\[[0-9]+\]: Unpacking ')
  d=$(console_count a '\[firstboot [0-9:]+\] (done: |FAILED \(exit)')
  vm install a "$VARIANT" single || { bad "the machine did not start"; return; }
  out=$(vm cut-at a 'cloud-init\[[0-9]+\]: Unpacking ' 1800 $(( ${n:-0} + 1 ))); echo "$out"
  case "$out" in *"power cut"*) ;; *) bad "cloud-init's package stage unpacked nothing"; return ;; esac
  m=$(console_mark a); r=$(restarts a)
  vm start a || { bad "the machine did not start again after the power cut"; return; }
  vm wait-console a '\[firstboot [0-9:]+\] (done: |FAILED \(exit)' 1800 $(( ${d:-0} + 1 )) ||
    { bad "the first start after the power cut did not end"; return; }
  out=$(docker exec "$C" cat /out/a/serial.log 2>/dev/null | tr -d '\r' | awk -v n="${m%% *}" 'NR > n' |
    sed 's/^\[ *[0-9.]*\] //')
  if grep -qE '\[firstboot [0-9:]+\] done: ' <<< "$out"; then
    ok "the first start at the next start finished dpkg's interrupted run and went on to its end"
  else out=$(grep -E ': (E: |dpkg: error)|ERROR|FAILED \(exit' <<< "$out" | head -n 4 | cut -c1-200)
    bad "the first start after the power cut in the package stage failed: $(tr '\n' '|' <<< "$out")"; return; fi
  vm wait-ready a 900 || { bad "the appliance did not come up after its first start"; return; }
  n=$(restarts a)
  [ "$n" = $(( r + 1 )) ] && ok "the appliance restarted by itself after its first start" ||
    bad "$(( n - r )) restarts after the power cut (QEMU's RESET events; 1 expected, the first start's)"
  installed a "$VARIANT"
  doctor a "after the power cut in cloud-init's package stage"
  # a package whose unpacking the cut ended is left half-installed: dpkg --configure -a does not finish it, and apt
  # does not always install it again by itself (apt-get install --reinstall does)
  dpkg_whole a "after the power cut in cloud-init's package stage"
}

restore(){
  local out t0 dt id cmds

  phase "an appliance with settings changed after its installation (variant $VARIANT)"
  vm install a "$VARIANT" single || { bad "the machine did not start"; return; }
  vm wait-ready a 1800 || { bad "the appliance did not finish its first start"; return; }
  installed a "$VARIANT"
  # the tenant pinned is the one the test sender sends as (tests/load/send.py): the restored appliance keeps it; a
  # network among the test sources, beside the test sender's address: the installer takes it from the export
  out=$(T=180 g a 'esetlog set-retention 9 && esetlog set-update-hour 5 && esetlog set-tenant 00000000-0000-4000-8000-000000000005 &&
esetlog set-task-type "Nightly scan" "Run command" && esetlog set-state-report off &&
esetlog set-test-sources "198.51.100.1 198.51.100.4/30"' 2>&1) && ok "settings changed with esetlog" ||
    { bad "the settings could not be changed"; sed 's/^/       /' <<< "$out"; }
  g a 'esetlog config-export > /home/vmadmin/answers.env && chown vmadmin /home/vmadmin/answers.env' > /dev/null 2>&1
  vm get a /home/vmadmin/answers.env /w/restore.env && docker cp -q "$C:/w/restore.env" "$(dv "$OUT")/restore-answers.env" ||
    { bad "the export could not be fetched from the appliance"; return; }
  if grep -qx "ADMIN_PASSWORD=''" "$OUT/restore-answers.env" && grep -qx "WAZUH_ENROLL_PASSWORD=''" "$OUT/restore-answers.env" &&
     grep -qx "CA_PASSPHRASE=''" "$OUT/restore-answers.env" && grep -qx "RETENTION_DAYS='9'" "$OUT/restore-answers.env" &&
     grep -qx "TEST_SOURCES='198.51.100.1 198.51.100.4/30'" "$OUT/restore-answers.env" &&
     grep -q "^#   esetlog set-task-type 'Nightly scan' 'Run command'$" "$OUT/restore-answers.env"; then
    ok "the export holds the settings (a test source network too), the passwords empty, the task type as a command"
  else bad "the export is not as expected"; sed 's/^/       /' "$OUT/restore-answers.env" | head -n 60; fi

  phase "the appliance lost: a new one installed from the ISO with the exported settings, the passwords filled in"
  out=$(vm powerdown a 180) && ok "${out#*] }" || bad "$out"
  # the manager still knows the agent of the lost appliance: removed, as the export says
  id=$(docker exec "$M" /var/ossec/bin/manage_agents -l 2>/dev/null | sed -n "s/^ *ID: \([0-9]*\), Name: vm-$RUN-a,.*/\1/p" | head -n 1)
  [ -n "$id" ] && docker exec "$M" /var/ossec/bin/manage_agents -r "$id" > /dev/null 2>&1 && ok "the agent of the lost appliance removed on the manager ($id)" ||
    bad "the agent of the lost appliance could not be removed on the manager"
  t0=$(date +%s)
  vm install a "$VARIANT" answers=/w/restore.env || { bad "the machine did not start"; return; }
  vm wait-ready a 1800 || { bad "the appliance installed from the export did not finish its first start"; return; }
  dt=$(( $(date +%s) - t0 ))
  ok "installed from the exported settings and ready in $dt s ($(( dt / 60 )) min $(( dt % 60 )) s, from the start of the installation)"
  installed a "$VARIANT"
  # what the installer does not take: the commands at the end of the export
  cmds=$(sed -n 's/^#   \(esetlog [a-z-]* .*\)$/\1/p' "$OUT/restore-answers.env" | sed 's/   (.*$//' | grep -v -e '^esetlog edr-install' -e '^esetlog set-manager-ca')
  out=$(T=180 g a "$cmds" 2>&1) && ok "the commands of the export ran: $(tr '\n' ';' <<< "$cmds" | sed 's/;$//; s/;/; /g')" ||
    { bad "the commands of the export failed"; sed 's/^/       /' <<< "$out"; }
  g a 'esetlog config-export' > "$OUT/restore-after.env" 2>&1
  if diff <(sed 1d "$OUT/restore-answers.env") <(sed 1d "$OUT/restore-after.env") > "$OUT/restore.diff"; then
    ok "the new appliance has the settings of the lost one (the same export)"
  else bad "the settings of the new appliance differ"; sed 's/^/       /' "$OUT/restore.diff" | head -n 20; fi
  vm ca a || { bad "the appliance showed no root CA (esetlog show-ca)"; return; }
  connected a 300 || true; settled a 300 || true
  doctor a "after the restore"
  stream "stream after the restore" s1 "$WANA" "${R}R" 10 30
}

agent_choice(){
  local out n na r r0 ag boot h

  phase "installation with a Wazuh agent version that does not exist (WAZUH_AGENT_VERSION=4.99.0, variant $VARIANT)"
  r0=$(restarts a)
  vm install a "$VARIANT" single 'WAZUH_AGENT_VERSION="4.99.0"' || { bad "the machine did not start"; return; }
  if vm wait-console a '\[firstboot [0-9:]+\] FAILED \(exit' 1800; then ok "the first start stopped: '[firstboot <time>] FAILED (exit' on the serial console"
  else bad "the first start did not stop: no '[firstboot <time>] FAILED (exit' on the serial console"; return; fi
  n=$(docker exec "$C" grep -a -c 'ERROR: the Wazuh agent 4.99.0-1 could not be installed from packages.wazuh.com' /out/a/serial.log)
  [ "${n:-0}" -ge 1 ] && ok "the first start names the agent version it could not install" || bad "the first start does not name the agent version it could not install"
  # a restart, were there one, would follow within half a minute (cloud-init's power_state)
  sleep 60
  stays_up a "$r0"
  vm shot a agent-choice-failed
  vm cut a > /dev/null 2>&1

  phase "installation with an older agent for an older manager (WAZUH_AGENT_VERSION=4.9.2), packages.wazuh.com alone refused"
  r0=$(restarts a)
  # the resolver has put the addresses of packages.wazuh.com into the set as it answered the machine before: none
  # there, and the first start would not stop
  na=$(vm wazuh-cut) || { bad "the way to packages.wazuh.com could not be refused"; return; }
  [ "${na:-0}" -gt 0 ] || { bad "no address of packages.wazuh.com to refuse (the resolver's nftset, dnsmasq.log)"; vm wazuh-back > /dev/null; return; }
  # the update window lies an hour behind this run: it does not open during the upgrades below (apt, the mirror set)
  h=$(( (10#$(date -u +%H) + 23) % 24 ))
  vm install a "$VARIANT" single 'WAZUH_AGENT_VERSION="4.9.2"' "UPDATE_HOUR=\"$h\"" || { bad "the machine did not start"; vm wazuh-back > /dev/null; return; }
  # the node's serial console goes on from the machine before, which stopped once already
  if vm wait-console a '\[firstboot [0-9:]+\] FAILED \(exit' 1800 2; then ok "the first start stopped again: a second '[firstboot <time>] FAILED (exit' on the serial console"
  else bad "the first start did not stop: no second '[firstboot <time>] FAILED (exit' on the serial console"; vm wazuh-back > /dev/null; return; fi
  n=$(docker exec "$C" grep -a -c 'ERROR: packages.wazuh.com could not be read (apt update)' /out/a/serial.log)
  [ "${n:-0}" -ge 1 ] && ok "the first start names the repository it could not read, after the steps the Debian mirrors served" ||
    bad "the first start does not name packages.wazuh.com as the repository it could not read"
  sleep 60
  stays_up a "$r0"
  vm shot a agent-choice-refused
  n=$(vm wazuh-back)
  [ "${n:-0}" -gt 0 ] && ok "the way to packages.wazuh.com ($na addresses) was refused ($n packets), and is open again" ||
    bad "nothing on the way to packages.wazuh.com was refused (${n:-no answer})"

  phase "the first start run again from the machine's console (esetlog firstboot-retry), in the login that reads the banner's state"
  vm console-run a "sh -c '{ echo ==ac-banner==; test -s /run/esetlog-banner.redraw && grep -h -e FIRST.BOOT.FAILED -e cause.fixed /run/esetlog-banner.shown; echo ==ac-end==; } > /dev/ttyS0; esetlog firstboot-retry'" ||
    { bad "the command could not be typed on the console"; return; }
  vm wait-console a '==ac-end==$' 60 || bad "the command typed on the console wrote nothing to its serial port"
  redrawn a ac-banner
  vm wait-ready a 1800 || { bad "the appliance did not finish its first start after esetlog firstboot-retry"; return; }
  ok "the first start ran again and finished, the appliance restarted"
  installed a "$VARIANT"
  [ "$IVER" = "$V" ] && ok "version $IVER" || bad "version $IVER installed, $V expected"
  out=$(g a 'dpkg-query -W -f "\${Version}\n" wazuh-agent; apt-mark showhold; grep -E "^WAZUH_(AGENT_)?VERSION=" /etc/esetlog/config; ls /etc/apt/sources.list.d' 2>&1)
  # WAZUH_VERSION: the installer wrote the medium's agent there, the first start the one it installed
  if grep -qx '4.9.2-1' <<< "$out" && grep -qx 'wazuh-agent' <<< "$out" && grep -qx "WAZUH_AGENT_VERSION='4.9.2-1'" <<< "$out" &&
     grep -qxF -e "WAZUH_VERSION='4.9.2-1'" -e 'WAZUH_VERSION="4.9.2-1"' <<< "$out"; then
    ok "the agent 4.9.2-1 installed from packages.wazuh.com, pinned, named in the configuration (WAZUH_VERSION)"
  else bad "the agent is not 4.9.2-1, pinned, named in the configuration (WAZUH_VERSION)"; sed 's/^/       /' <<< "$out"; fi
  grep -q 'wazuh.list' <<< "$out" && bad "the Wazuh repository stayed in apt's sources" || ok "the Wazuh repository is not left in apt's sources"
  out=$(g a 'grep -E "packages.wazuh.com could not be read|FAILED \(exit|Wazuh agent [0-9.-]+ installed" /var/log/esetlog/firstboot.log' 2>&1)
  if grep -q 'packages.wazuh.com could not be read' <<< "$out" && grep -q 'FAILED (exit 1)' <<< "$out" && grep -q 'Wazuh agent 4.9.2-1 installed' <<< "$out"; then
    ok "the first start's log: the run that could not read packages.wazuh.com, then the run again, which installed the agent 4.9.2-1"
  else bad "the first start's log does not show the refused download and the run again"; sed 's/^/       /' <<< "$out"; fi
  vm ca a || { bad "the appliance showed no root CA (esetlog show-ca)"; return; }
  connected a 300 || true; settled a 300 || true
  out=$(g a 'esetlog status' 2>&1)
  grep -q 'Wazuh agent 4.9.2, a version this release was tested with' <<< "$out" && ok "esetlog status: the agent 4.9.2, a version this release was tested with" ||
    { bad "esetlog status does not name the agent 4.9.2 as tested"; grep -i 'agent' <<< "$out" | sed 's/^/       /'; }
  doctor a "with the agent 4.9.2"
  stream "stream through the agent 4.9.2" s1 "$WANA" "${R}V" 10 30
  out=$(g a 'esetlog config-export' 2>&1)
  grep -qx "WAZUH_AGENT_VERSION='4.9.2'" <<< "$out" && ok "esetlog config-export names the agent 4.9.2" || bad "esetlog config-export does not name the agent 4.9.2"

  # the only appliance of the scenarios whose agent is not the one of its medium; update-next.pgp of a test build names
  # no agent (tests/vm/build.sh makes it with --update-only), while a release's package names the medium's
  if [ -f "$B/update-next.pgp" ]; then
    phase "upgrade to $NEXT: the appliance keeps the agent 4.9.2"
    ag=$(agent_state a); boot=$(g a 'cat /proc/sys/kernel/random/boot_id')
    vm put a /pkg/update-next.pgp update-next.pgp || { bad "the package could not be copied to the appliance"; return; }
    out=$(g a 'esetlog upgrade /home/vmadmin/update-next.pgp' 2>&1); echo "       $(head -n 1 <<< "$out")"
    if version_is a "$NEXT" 600 && vm wait-up a 300 "$boot"; then ok "version $NEXT installed, the appliance restarted"; else bad "version $NEXT was not installed"; return; fi
    kept a "$NEXT" 300 && ok "the upgrade was kept: healthy after the restart" || bad "the upgrade was not kept"
    agent_kept a "$ag"
  fi

  phase "esetlog agent-upgrade to the manager's version (${MV#v}), from packages.wazuh.com"
  out=$(T=600 g a "esetlog agent-upgrade '${MV#v}'; echo \"rc=\$?\"" 2>&1)
  if grep -q '^rc=0$' <<< "$out" && grep -q "Wazuh agent ${MV#v}-1 installed (pinned again)" <<< "$out"; then ok "esetlog agent-upgrade: Wazuh agent ${MV#v}-1 installed (pinned again)"
  else bad "esetlog agent-upgrade ${MV#v} did not finish"; tail -n 12 <<< "$out" | sed 's/^/       /'; fi
  out=$(g a 'dpkg-query -W -f "\${Version}\n" wazuh-agent; apt-mark showhold; grep "^WAZUH_VERSION=" /etc/esetlog/config
echo "sources: $(ls /etc/apt/sources.list.d | tr "\n" " ")"; echo "mirror set: $(nft list set inet filter mirror | grep -c "elements = ")"
echo "pinned in /etc/hosts: $(grep -c " # esetlog-mirror\$" /etc/hosts)"' 2>&1)
  if grep -qx "${MV#v}-1" <<< "$out" && grep -qx 'wazuh-agent' <<< "$out" &&
     grep -qxF -e "WAZUH_VERSION='${MV#v}-1'" -e "WAZUH_VERSION=\"${MV#v}-1\"" <<< "$out"; then ok "the agent ${MV#v}-1 installed, pinned, in the configuration (WAZUH_VERSION)"
  else bad "the agent is not ${MV#v}-1, pinned, in the configuration (WAZUH_VERSION)"; sed 's/^/       /' <<< "$out"; fi
  # what the command opened for its run (its trap): the repository, the firewall's set for it, the names pinned
  if ! grep -q 'wazuh.list' <<< "$out" && grep -qx 'mirror set: 0' <<< "$out" && grep -qx 'pinned in /etc/hosts: 0' <<< "$out"; then
    ok "closed again: no Wazuh repository in apt's sources, the firewall's set mirror empty, no name pinned in /etc/hosts"
  else bad "esetlog agent-upgrade left open what it opened"; grep -e '^sources:' -e '^mirror set:' -e '^pinned in' <<< "$out" | sed 's/^/       /'; fi
  connected a 300 && ok "the agent ${MV#v} is connected to the manager" || bad "the agent ${MV#v} is not connected to the manager"
  settled a 300 || true
  out=$(g a 'esetlog status' 2>&1)
  grep -q "Wazuh agent ${MV#v}, a version this release was tested with" <<< "$out" && ok "esetlog status: the agent ${MV#v}, a version this release was tested with" ||
    { bad "esetlog status does not name the agent ${MV#v} as tested"; grep -i 'agent' <<< "$out" | sed 's/^/       /'; }
  out=$(g a 'esetlog config-export' 2>&1)
  grep -qx "WAZUH_AGENT_VERSION='${MV#v}'" <<< "$out" && ok "esetlog config-export names the agent ${MV#v}" || bad "esetlog config-export does not name the agent ${MV#v}"
  doctor a "with the agent ${MV#v}"
  stream "stream through the agent ${MV#v}" s2 "$WANA" "${R}W" 10 30
  r=$(g a 'systemctl --failed --no-legend --plain | cut -d" " -f1 | tr "\n" " "' 2>/dev/null)
  [ -z "${r// /}" ] && ok "no failed unit at the end" || bad "failed units at the end: $r"
}

NODES=a
echo
case "$SCEN" in
  single) single ;;
  restore) restore ;;
  firstboot) firstboot ;;
  agent-choice) agent_choice ;;
  pair) pair ;;
  store) store ;;
  from-release) from_release ;;
  pair-from-release) pair_from_release ;;
  load) load ;;
  outage) outage ;;
esac
echo
if [ "$fails" = 0 ]; then echo "===== $SCEN ($VARIANT): passed"; exit 0; fi
echo "===== $SCEN ($VARIANT): FAILED ($fails checks)"; exit 1
