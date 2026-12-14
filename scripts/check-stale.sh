#!/usr/bin/env bash
# check-stale.sh - what the releases take from outside the repository, and what has moved on there since
#   scripts/check-stale.sh
# Run once a week by .github/workflows/stale.yml, and by hand before a release. It fails (exit 1) only for what
# would stop appliances in the field:
#   * the key of Wazuh's package repository that every appliance carries (rootfs/usr/local/lib/esetlog/wazuh.gpg)
#     expires within 90 days: "esetlog agent-upgrade" verifies Wazuh's repository with it, so a release with the
#     renewed key has to reach the appliances before that day
# Everything else is a note:
#   * the key Wazuh publishes now differs from the one in the tree
#   * a Wazuh agent newer than the newest this tree names as tested (the agent-contract workflow tests it weekly)
#   * the age of the pinned Debian image and package snapshot (installer/build.env), and an image that is gone
#     from cloud.debian.org: the pins move on with the next release (RELEASING.md, "Pinned build inputs")
#   * packages of the installer's live system, as the latest release lists them (RELEASE_URL names the releases'
#     download address, in the workflow that of this repository), that Debian has newer today. The live system runs
#     once, without any network; the appliance itself takes Debian's updates every day
# Needs gpg, curl and the internet; apt-cache of Debian 13 for the last check (skipped elsewhere).
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2
rc=0; now=$(date +%s)
ok(){ echo "OK   $*"; }; note(){ echo "note $*"; }; fail(){ echo "FAIL $*"; rc=1; }
day(){ date -u -d "@$1" +%F; }
keys(){ gpg --show-keys --with-colons "$@" 2>/dev/null | awk -F: '$1 == "pub" {print $5, ($7 == "" ? 0 : $7)}'; }   # key id, expiry (0: none)

echo "== the key of Wazuh's package repository"
K=rootfs/usr/local/lib/esetlog/wazuh.gpg; mine=$(keys "$K")
[ -n "$mine" ] || fail "$K holds no OpenPGP key (or gpg is missing)"
while read -r id exp; do
  [ -n "$id" ] || continue
  if [ "$exp" = 0 ]; then ok "key $id does not expire"
  elif [ "$exp" -le "$now" ]; then fail "key $id has expired ($(day "$exp")): appliances can no longer verify Wazuh's repository"
  elif [ $(( (exp - now) / 86400 )) -lt 90 ]; then fail "key $id expires in $(( (exp - now) / 86400 )) days ($(day "$exp")): a release with the renewed key has to reach the appliances before"
  else ok "key $id is valid until $(day "$exp") ($(( (exp - now) / 86400 )) days)"; fi
done <<< "$mine"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
if curl -fsS --retry 2 --max-time 60 -o "$T/wazuh.key" https://packages.wazuh.com/key/GPG-KEY-WAZUH; then
  theirs=$(keys "$T/wazuh.key")
  if [ "$theirs" = "$mine" ]; then ok "Wazuh publishes the same key with the same expiry"
  else note "Wazuh publishes another key or expiry now: $(while read -r id exp; do printf '%s until %s; ' "$id" "$([ "$exp" = 0 ] && echo "no expiry" || day "$exp")"; done <<< "$theirs")take it for the next release ($K)"; fi
else note "the key Wazuh publishes could not be fetched"; fi

echo "== Wazuh agent versions"
tested=$(sed -n 's/^ESETLOG_AGENT_TESTED="\(.*\)"$/\1/p' rootfs/usr/local/lib/esetlog/guard.sh | awk '{print $NF}')
newest=$(curl -fsS --retry 2 --max-time 180 https://packages.wazuh.com/4.x/apt/dists/stable/main/binary-amd64/Packages 2>/dev/null |
  awk '/^Package: wazuh-agent$/ {a = 1} a && /^Version: / {print $2; a = 0}' | sort -V | tail -n 1)
if [ -z "$newest" ]; then note "Wazuh's package index could not be read"
elif [ "${newest%-*}" = "$tested" ]; then ok "the newest Wazuh 4 agent ($newest) is the newest this tree names as tested"
else note "Wazuh agent ${newest%-*} is out; the newest this tree names as tested is $tested (ESETLOG_AGENT_TESTED in guard.sh)"; fi

echo "== pinned build inputs (installer/build.env)"
# shellcheck source=installer/build.env
. installer/build.env
if [[ "$DEBIAN_SNAPSHOT" =~ ^([0-9]{4})([0-9]{2})([0-9]{2})T ]]; then
  age=$(( (now - $(date -u -d "${BASH_REMATCH[1]}-${BASH_REMATCH[2]}-${BASH_REMATCH[3]}" +%s)) / 86400 ))
  note "the package snapshot is $age days old ($DEBIAN_SNAPSHOT); the image: $(basename "$DEBIAN_IMAGE_URL")"
fi
if curl -fsSI --retry 2 --max-time 60 -o /dev/null "$DEBIAN_IMAGE_URL"; then ok "the pinned Debian image is still on cloud.debian.org"
else note "the pinned Debian image is gone from cloud.debian.org (or unreachable): this tree no longer builds until the pins move on"; fi

echo "== packages of the installer's live system that Debian has newer today"
list="$T/packages"; V=""
if [ -n "${RELEASE_URL:-}" ]; then      # the page of the latest release leads on to its tag
  V=$(curl -fsS --max-time 60 -o /dev/null -w '%{redirect_url}' "${RELEASE_URL%/download}/latest"); V=${V##*/tag/v}
  case "$V" in */*) V="" ;; esac
fi
if [ -z "${RELEASE_URL:-}" ]; then note "skipped: RELEASE_URL is not set (the releases' download address, .../releases/download)"
elif ! command -v apt-cache >/dev/null || ! grep -q '^VERSION_CODENAME=trixie$' /etc/os-release 2>/dev/null; then note "skipped: needs apt-cache of Debian 13"
elif [ -z "$V" ] || ! curl -fsSL --retry 2 --max-time 120 -o "$T/published" "$RELEASE_URL/v$V/eset-syslogger-installer-$V.packages"; then note "skipped: no package list of the latest release at $RELEASE_URL"
else
  # the list names a library with its architecture (libc6:amd64), apt-cache names it without
  sed 's/:[a-z0-9]*\t/\t/' "$T/published" > "$list"
  # shellcheck disable=SC2046  # the package names, one argument each
  apt-cache policy $(cut -f1 "$list") 2>/dev/null | awk '/^[^ ]/ {p = $1; sub(/:$/, "", p)} /^  Candidate:/ {print p "\t" $2}' > "$T/now"
  newer=$(awk -F'\t' 'NR == FNR {have[$1] = $2; next} ($1 in have) && have[$1] != $2 {print $1 " " $2 " (" have[$1] " today)"}' "$T/now" "$list")
  unknown=$(awk -F'\t' 'NR == FNR {have[$1] = 1; next} !($1 in have) {n++} END {print n + 0}' "$T/now" "$list")
  [ "$unknown" = 0 ] || note "$unknown of the $(wc -l < "$list") packages of release $V are not known to this Debian by that name: not compared"
  if [ -z "$newer" ]; then ok "none of the $(( $(wc -l < "$list") - unknown )) packages of release $V that were compared"
  else note "$(grep -c . <<< "$newer") of the $(wc -l < "$list") packages of release $V: $(head -n 12 <<< "$newer" | tr '\n' ';' | sed 's/;$//; s/;/; /g')$([ "$(grep -c . <<< "$newer")" -le 12 ] || echo " ...")"; fi
fi
exit $rc
