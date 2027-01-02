#!/usr/bin/env bash
# tests/agent-contract/run.sh - the appliance's delivery of the ESET events through real Wazuh agents of any version
# For each agent version a Debian 13 container gets that agent from packages.wazuh.com, the appliance's agent
# configuration written for that version and the appliance's own delivery guard (tests/agent-contract/inside.sh); it
# reports to a Wazuh manager container whose archive (logall_json) tells what arrived. Every event must arrive, through:
# the agent's start, an event file whose writer stopped in the middle of its last line, a state report written while
# the agent was stopped (from agent 4.2 on: an older agent keeps no read positions and opens the appliance's own logs
# at their end at every start, so for it what arrived is only shown), a crash of its processes, a restart by its
# control script outside the service, a manager frozen for a minute, a backlog of 5000 events at once (the agents
# before 4.12 drop a line after a full batch: the doses are smaller), messages the agent drops, and another agent
# version installed under the running appliance.
# Needs Docker and the internet (agent packages).
#   tests/agent-contract/run.sh [<agent version> ...]   default: the versions in guard.sh (ESETLOG_AGENT_TESTED)
#   MANAGER_IMAGE     the manager image (default wazuh/wazuh-manager:4.14.12 by digest, never older than the newest agent)
#   MANAGER           an existing manager container instead (enrollment password MANAGER_PASSWORD, logall_json on)
#   MANAGER_NAME      the name of the manager container this run makes (default esetlog-contract-manager), and NET
#                     the network: two runs side by side need their own
#   AGENT_IMAGE       the agents' container (default debian:trixie)
#   CHANGE_TO         the version each agent is changed to at the end (default: the newest of ESETLOG_AGENT_TESTED; for
#                     that one the one before it)
#   KEEP=1            keep the containers for a look
# GitHub Actions runs it for each version of ESETLOG_AGENT_TESTED and weekly for the newest agent and manager
# (.github/workflows/agent-contract.yml), so a Wazuh release that changes what the appliance relies on shows up there.
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 2
SRC=$(pwd)
NET=${NET:-esetlog-contract}
MANAGER_IMAGE=${MANAGER_IMAGE:-wazuh/wazuh-manager:4.14.12@sha256:f7886406c49da4aa4fe3636f3e9e2d564c8b97c45e72c28d6c73f011114a2290}
AGENT_IMAGE=${AGENT_IMAGE:-debian:trixie}
PASSWORD=${MANAGER_PASSWORD:-esetlog-contract-pass}
command -v docker >/dev/null || { echo "needs docker"; exit 2; }
VERSIONS=("$@")
read -r -a TESTED <<< "$(sed -n 's/^ESETLOG_AGENT_TESTED="\(.*\)"$/\1/p' rootfs/usr/local/lib/esetlog/guard.sh)"
[ ${#VERSIONS[@]} -gt 0 ] || VERSIONS=("${TESTED[@]}")
[ ${#VERSIONS[@]} -gt 0 ] || { echo "no agent version to test"; exit 2; }
NEWEST=${TESTED[${#TESTED[@]}-1]}; BEFORE=${TESTED[${#TESTED[@]}-2]:-$NEWEST}
SRCV=$SRC; case "$(uname -s)" in MINGW*|MSYS*) SRCV=$(cygpath -m "$SRC"); export MSYS_NO_PATHCONV=1 ;; esac

docker network inspect "$NET" >/dev/null 2>&1 || docker network create "$NET" >/dev/null || exit 2
ready(){ docker exec "$M" test -S /var/ossec/queue/sockets/logtest 2>/dev/null && docker exec "$M" pgrep -x wazuh-authd >/dev/null 2>&1; }
if [ -n "${MANAGER:-}" ]; then
  M=$MANAGER; docker network connect "$NET" "$M" 2>/dev/null || true
else
  M=${MANAGER_NAME:-esetlog-contract-manager}; docker rm -f "$M" >/dev/null 2>&1
  docker run -d --name "$M" --network "$NET" "$MANAGER_IMAGE" >/dev/null || exit 2
  for _ in $(seq 1 90); do ready && break; sleep 2; done
  # enrollment with a password, as the appliance enrolls, and every event in the archive
  docker exec "$M" bash -c "sed -i 's|<use_password>no</use_password>|<use_password>yes</use_password>|; s|<logall_json>no</logall_json>|<logall_json>yes</logall_json>|' /var/ossec/etc/ossec.conf &&
    echo '$PASSWORD' > /var/ossec/etc/authd.pass && chown root:wazuh /var/ossec/etc/authd.pass && chmod 0640 /var/ossec/etc/authd.pass &&
    /var/ossec/bin/wazuh-control restart" >/dev/null 2>&1
  sleep 10; for _ in $(seq 1 90); do ready && break; sleep 2; done
fi
ready || { echo "the manager container $M is not ready"; exit 2; }
MIP=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NET\").IPAddress}}" "$M")
MV=$(docker exec "$M" /var/ossec/bin/wazuh-control info -v 2>/dev/null)
echo "manager $M ($MV) at $MIP; agent versions: ${VERSIONS[*]}"

declare -A RESULT
for V in "${VERSIONS[@]}"; do
  case "$V" in *-*) PKG=$V ;; *) PKG=$V-1 ;; esac
  TO=${CHANGE_TO:-$NEWEST}; [ "${PKG%-*}" != "${TO%-*}" ] || TO=$BEFORE
  case "$TO" in *-*) ;; *) TO=$TO-1 ;; esac
  name="c$(printf '%s' "${PKG%-*}" | tr -d '.')t$(date +%H%M%S)"
  A=esetlog-contract-$name; fails=0
  echo; echo "===== Wazuh agent $PKG (container $A, agent name $name; changed to $TO at the end)"
  docker rm -f "$A" >/dev/null 2>&1
  # --init: a process 1 that reaps ended processes, as systemd does on the appliance; SYS_PTRACE: root on the appliance
  # may look at every process's sockets and files (ss -p, /proc/<pid>/fd), root in a container may not without it
  docker run -d --init --cap-add SYS_PTRACE --name "$A" --network "$NET" -v "$SRCV:/src:ro" "$AGENT_IMAGE" sleep infinity >/dev/null || { RESULT[$V]="FAIL (no container)"; continue; }
  step(){ echo "-- $*"; docker exec "$A" bash /src/tests/agent-contract/inside.sh "$@" || fails=$((fails + 1)); }
  if ! docker exec "$A" bash /src/tests/agent-contract/inside.sh setup "$MIP" "$PKG" "$name" "$PASSWORD"; then
    RESULT[$V]="FAIL (setup)"; [ -n "${KEEP:-}" ] || docker rm -f "$A" >/dev/null 2>&1; continue
  fi
  if ! step start; then RESULT[$V]="FAIL (start)"; [ -n "${KEEP:-}" ] || docker rm -f "$A" >/dev/null 2>&1; continue; fi
  step read a 1 40
  step confirmed
  step cut c
  step state s
  step crash b
  step restart-outside r
  echo "-- the manager is frozen (docker pause) until the guard has paused feeding, and 30 s more"
  docker pause "$M" >/dev/null; step outage-start; sleep 30; docker unpause "$M" >/dev/null
  step outage-end
  step backlog k 5000
  step drops-start
  step drops-end
  step change "$TO" v
  step final
  # the manager's archive: every line of the test file at least once. The archive of the day (which archives.json
  # names as well) and those of the days before: at midnight (UTC) the manager moves the archive aside, packed or not
  sleep 20
  counts=$(docker exec "$M" sh -c 'cur=$(readlink -f /var/ossec/logs/archives/archives.json)
    [ -e "$cur" ] || cur=/dev/null
    { find /var/ossec/logs/archives -type f \( -name "ossec-archive-*.json" -o -name "ossec-archive-*.json.gz" \) \
        ! -samefile "$cur" -exec zcat -f {} + 2>/dev/null; cat "$cur"; }' 2>/dev/null |
    grep -oE '\\"contract-'"$name"'-[a-z]-[0-9]+' | sed 's/.*-\([a-z]-[0-9]*\)$/\1/' | sort | uniq -c)
  arrived(){ # arrived <tag> <from> <to> <what> [<note>]: every line of the tag at least once (one pass over the
    # counts); with a note, what arrived is only shown, with the note
    local r note=${5:-}
    r=$(awk -v t="$1" -v a="$2" -v b="$3" '$2 ~ "^" t "-" { split($2, p, "-"); c[p[2] + 0] = $1 }
      END { lo = 999999; hi = 0; n = 0; m = ""
            for (i = a; i <= b; i++) { v = (i in c) ? c[i] : 0; if (v < 1) { n++; if (n <= 12) m = m " " i } if (v < lo) lo = v; if (v > hi) hi = v }
            printf "%d %d %d%s\n", n, lo, hi, m }' <<< "$counts")
    set -- "$1" "$2" "$3" "$4" $r
    if [ -n "$note" ] && [ "$5" = 0 ]; then echo "  info $4: $1-$2..$3 arrived $6 to $7 times ($note)"
    elif [ -n "$note" ]; then echo "  info $4: $5 of $1-$2..$3 did not arrive ($note)"
    elif [ "$5" = 0 ]; then echo "  ok   $4: $1-$2..$3 arrived $6 to $7 times"
    else echo "  FAIL $4: $5 of $1-$2..$3 did not arrive:${*:8}"; fails=$((fails + 1)); fi
  }
  echo "-- what the manager received ($(echo "$counts" | awk '{s += $1} END {print s + 0}') lines of the test file)"
  arrived a 1 40 "the first events"
  arrived c 1 40 "events of a file whose writer stopped in the middle of its last line"
  # an agent before 4.2 keeps no read positions: at every start it opens the appliance's own logs at their end (its
  # logcollector seeks to the end of each file it opens), so the report is required from agent 4.2 on
  old=""; [ "$(printf '%s\n' 4.2.0 "${PKG%-*}" | sort -V | head -n 1)" = 4.2.0 ] ||
    old="not required of agent ${PKG%-*}: before 4.2 an agent starts at the end of state.log"
  arrived s 1 1 "a state report written while the agent was stopped" "$old"
  arrived b 1 300 "events while the agent crashed"
  arrived r 1 300 "events while the agent was restarted outside its service"
  arrived o 1 40 "events while the manager was silent"
  arrived k 1 5000 "a backlog of 5000 events at once"
  arrived p 1 600 "events while the agent dropped messages"
  arrived v 1 300 "events while another agent version was installed"
  if [ "$fails" = 0 ]; then RESULT[$V]="passed"; else RESULT[$V]="FAILED ($fails steps)"; fi
  [ -n "${KEEP:-}" ] || docker rm -f "$A" >/dev/null 2>&1
done
[ -n "${KEEP:-}" ] || [ -n "${MANAGER:-}" ] || docker rm -f "$M" >/dev/null 2>&1

echo; echo "===== agent contract against manager $MV"
rc=0; for V in "${VERSIONS[@]}"; do printf '  %-10s %s\n' "$V" "${RESULT[$V]:-not run}"; [ "${RESULT[$V]:-}" = passed ] || rc=1; done
exit $rc
