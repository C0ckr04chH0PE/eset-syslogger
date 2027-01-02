#!/usr/bin/env bash
# rebuild-release.sh - builds a published release again from its tag and compares the result with the checksums the
# release was signed with: the ISO, the package list of its live system and the content of the signed upgrade
# package must come out bit for bit (RELEASING.md, "Pinned build inputs")
#   scripts/rebuild-release.sh <repository on GitHub> <tag|latest> [<work directory>]
#   e.g. scripts/rebuild-release.sh https://github.com/<owner>/eset-syslogger v1.1.1
#   AGENT=<version>   the Wazuh agent on the release's ISO (default: as the release names it, in its build-info file
#                     or, for the releases before 1.2.0, in its notes)
#   GH_TOKEN=<token>  sent with the one request to GitHub's API (the notes of a release before 1.2.0), which is
#                     limited to a few an hour for an address without one
#   GPG=<program>     the gpg to use (default gpg)
# What it does, in the work directory (default: a new one under ${TMPDIR:-/tmp}; several gigabytes while it runs):
#   1. clones the tag;
#   2. downloads SHA256SUMS, SHA256SUMS.asc and the signed upgrade package of the release;
#   3. checks the signature of SHA256SUMS with the keys in the tag's own tree (release-key.pgp) and names the key
#      that signed: compare it with the fingerprints in RELEASING.md;
#   4. builds with the tag's installer/build-iso.sh (its pinned inputs, not those of the environment, and the agent
#      named above);
#   5. compares: the ISO, its package list, its build-info and the list of its components (CycloneDX) with
#      SHA256SUMS, the list of an appliance's components made again from the published package list, the files for
#      the Wazuh manager in the tree with SHA256SUMS, and the package the build wrote with what the release's
#      signature covers. A file a release does not have (older releases) is said, not counted as a difference.
# The releases before 1.2.0 were built from a folder that Docker Desktop shared into the build container, where
# every file shows as executable, and their build carried the modes of a few files onto the medium: for them the
# files of the clone are made executable before the build, so the medium comes out the same on any host. From 1.2.0
# on the build sets the modes itself.
# Exit status: 0 everything is the same, 1 something differs, 2 could not run (a download or the build failed: a pin
# of an old release can be gone from cloud.debian.org, which keeps dated images for some months).
# Needs git, curl, gpg and Docker, and the internet.
set -uo pipefail
[ $# -ge 2 ] || { awk 'NR == 1 {next} !/^#/ {exit} {sub(/^# ?/, ""); print}' "$0"; exit 2; }
REPO=${1%/}; REPO=${REPO%.git}; TAG=$2; GPG=${GPG:-gpg}
case "$REPO" in https://github.com/*/*) ;; *) echo "the repository: https://github.com/<owner>/<name>"; exit 2 ;; esac
API="https://api.github.com/repos/${REPO#https://github.com/}"
for t in git curl docker "$GPG"; do command -v "$t" >/dev/null || { echo "missing tool: $t"; exit 2; }; done
dv(){ if command -v cygpath >/dev/null; then cygpath -m "$1"; else printf '%s' "$1"; fi; }   # a path Docker takes
if [ "$TAG" = latest ]; then
  # the page of the latest release leads on to its tag
  TAG=$(curl -fsS -o /dev/null -w '%{redirect_url}' "$REPO/releases/latest"); TAG=${TAG##*/tag/}
  case "$TAG" in ''|*/*) echo "the latest release could not be found ($REPO/releases/latest)"; exit 2 ;; esac
fi
W=${3:-$(mktemp -d "${TMPDIR:-/tmp}/esetlog-rebuild.XXXXXX")}; mkdir -p "$W" || exit 2
W=$(cd "$W" && pwd); [ ! -e "$W/src" ] || { echo "$W/src exists already: give an empty work directory"; exit 2; }
echo "== release $TAG of $REPO, in $W"
git -c advice.detachedHead=false clone -q --depth 1 --branch "$TAG" "$REPO" "$W/src" || { echo "the tag $TAG could not be cloned"; exit 2; }
V=$(cat "$W/src/VERSION"); DL="$REPO/releases/download/$TAG"
echo "   commit $(git -C "$W/src" rev-parse HEAD), version $V"
for f in SHA256SUMS SHA256SUMS.asc "eset-syslogger-update-$V.pgp"; do
  curl -fsSL --retry 2 -o "$W/$f" "$DL/$f" || { echo "$f could not be downloaded from the release"; exit 2; }
done

echo "== the signature of the release's checksums"
G=$(mktemp -d); trap 'rm -rf "$G"' EXIT
"$GPG" --homedir "$G" --no-autostart --quiet --import "$W/src/rootfs/usr/local/lib/esetlog/release-key.pgp" 2>/dev/null
if out=$("$GPG" --homedir "$G" --no-autostart --status-fd 1 --verify "$W/SHA256SUMS.asc" "$W/SHA256SUMS" 2>/dev/null) && grep -q '^\[GNUPG:\] VALIDSIG ' <<< "$out"; then
  echo "   good signature by the key $(sed -n 's/^\[GNUPG:\] VALIDSIG \([0-9A-F]*\) .*/\1/p' <<< "$out" | head -n 1) (one of the keys in the tag's release-key.pgp)"
else echo "   SHA256SUMS.asc is NOT a good signature of SHA256SUMS by a key of the tag's release-key.pgp"; exit 1; fi

if [ -z "${AGENT:-}" ]; then
  AGENT=$(curl -fsSL "$DL/eset-syslogger-installer-$V.build-info" 2>/dev/null | sed -n 's/^wazuh agent: *\([0-9][0-9.]*\(-[0-9]*\)\{0,1\}\).*/\1/p' | head -n 1)
  if [ -z "$AGENT" ]; then
    auth=(); [ -z "${GH_TOKEN:-}" ] || auth=(-H "Authorization: Bearer $GH_TOKEN")
    AGENT=$(curl -fsS ${auth[@]+"${auth[@]}"} "$API/releases/tags/$TAG" | grep -o 'with the Wazuh agent [0-9][0-9.]*[0-9]' | head -n 1 | awk '{print $NF}')
  fi
fi
[[ "${AGENT:-}" =~ ^4\.[0-9]+\.[0-9]+(-[0-9]+)?$ ]] || { echo "the release does not name its Wazuh agent (or GitHub's API did not answer): give AGENT=<version>"; exit 2; }

if ! grep -q 'includes.chroot -type f -exec chmod 0644' "$W/src/installer/build-iso.sh"; then
  echo "   a release before 1.2.0: the files of the clone are made executable, as its build host showed them"
  find "$W/src" -path "$W/src/.git" -prune -o -type f -exec chmod 0777 {} +
fi
echo "== the build, with the Wazuh agent $AGENT (several minutes)"
# the tag's pinned inputs only: a build variable of this shell (build.env and build-iso.sh let the environment win;
# SOURCE_DATE_EPOCH from nix-shell, a version left from trying an upgrade) would give other files
( cd "$W/src" && env -u SOURCE_DATE_EPOCH -u DEBIAN_SNAPSHOT -u DEBIAN_IMAGE_URL -u DEBIAN_IMAGE_SHA512 -u BUILD_IMAGE \
    -u ESETLOG_VERSION -u UPDATE_ONLY -u UPDATE_MIN_FROM -u ESETLOG_TEST_BUILD WAZUH_AGENT_VERSION="$AGENT" \
    bash installer/build-iso.sh ) > "$W/build.log" 2>&1; built=$?
# the build's container wrote its files as root: they go back to the user who runs this, who can then delete them
( unset BUILD_IMAGE
  # shellcheck source=/dev/null
  . "$W/src/installer/build.env"; MSYS_NO_PATHCONV=1 docker run --rm -v "$(dv "$W"):/w" "$BUILD_IMAGE" chown -R "$(id -u):$(id -g)" /w/src ) >/dev/null 2>&1 || true
[ "$built" = 0 ] || { tail -n 15 "$W/build.log"; echo "the build failed (log: $W/build.log)"; exit 2; }
tail -n 4 "$W/build.log" | sed 's/^/   /'

echo "== the comparison"
rc=0
same(){ # same <file as the release names it> <the file built or in the tree>
  local want have=""; want=$(awk -v f="$1" '$2 == f {print $1}' "$W/SHA256SUMS"); [ ! -f "$2" ] || have=$(sha256sum < "$2" | cut -d' ' -f1)
  if [ -z "$want" ]; then echo "   --   $1: not in SHA256SUMS of this release"
  elif [ "$want" = "$have" ]; then echo "   same $1 ($want)"
  else echo "   DIFF $1: the release has $want, the build ${have:-nothing}"; rc=1; fi; }
same "eset-syslogger-installer-$V.iso" "$W/src/out/eset-syslogger-installer-$V.iso"
same "eset-syslogger-installer-$V.packages" "$W/src/out/eset-syslogger-installer-$V.packages"
same "eset-syslogger-installer-$V.build-info" "$W/src/out/eset-syslogger-installer-$V.build-info"
same "eset-syslogger-installer-$V.cdx.json" "$W/src/out/eset-syslogger-installer-$V.cdx.json"
# the components of the appliance: made again from the published package list and the build-info of this build
if awk -v f="eset-syslogger-appliance-$V.cdx.json" '$2 == f {found = 1} END {exit !found}' "$W/SHA256SUMS" &&
   curl -fsSL -o "$W/appliance.packages" "$DL/eset-syslogger-appliance-$V.packages" 2>/dev/null; then
  ( cd "$W/src" && python3 scripts/sbom.py appliance "$V" "$W/appliance.packages" "out/eset-syslogger-installer-$V.build-info" ) > "$W/appliance.cdx.json"
  same "eset-syslogger-appliance-$V.cdx.json" "$W/appliance.cdx.json"
fi
for f in eset-syslogger-rules.xml eset-syslogger-dedup.sh eset-syslogger-dedup-pipeline.json eset-syslogger-check.sh; do same "$f" "$W/src/wazuh/$f"; done
# the signed package: the file as downloaded, and what its signature covers against the package of this build
same "eset-syslogger-update-$V.pgp" "$W/eset-syslogger-update-$V.pgp"
if "$GPG" --homedir "$G" --no-autostart --quiet --output "$W/signed-content" --decrypt "$W/eset-syslogger-update-$V.pgp" 2>/dev/null \
    && cmp -s "$W/signed-content" "$W/src/out/eset-syslogger-update-$V.tar.xz"; then
  echo "   same the content of the signed upgrade package ($(sha256sum < "$W/signed-content" | cut -d' ' -f1))"
else echo "   DIFF the content of the signed upgrade package is not the package this build wrote (or its signature does not verify)"; rc=1; fi
if [ "$rc" = 0 ]; then echo "== release $TAG: the build from its tag gives the published files"; else echo "== release $TAG: DIFFERENCES (see above)"; fi
exit $rc
