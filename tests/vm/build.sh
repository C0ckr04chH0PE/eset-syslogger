#!/usr/bin/env bash
# tests/vm/build.sh - a test build for tests/vm/run.sh: the installer ISO of this tree and upgrade packages for it,
# signed with a key that is made for this build and thrown away with it (the release keys sign releases only)
#   tests/vm/build.sh <directory>          a directory outside the tree; made when missing
# Copies the tree to <directory>/tree, puts the public part of a new OpenPGP key (user ID "eset-syslogger TEST
# key") into the copy's rootfs/usr/local/lib/esetlog/release-key.pgp and builds there as a test build
# (ESETLOG_TEST_BUILD=1). The results, in <directory>:
#   installer.iso       the installer ISO of this tree; appliances installed from it trust the test key
#   update-this.pgp     the upgrade package of this version, signed with the test key (for an appliance of an earlier
#                       release that was given the test key: tests/vm/run.sh from-release)
#   update-next.pgp     the same payload as a later version (the last number of VERSION plus one), signed with it
#   update-other.pgp    that package signed with another key: an appliance must refuse it
#   update-removed.pgp  that package signed with a third key, which the ISO trusts and the later version no longer
#                       (its release-key.pgp holds the test key only): after the upgrade an appliance must refuse it,
#                       also after a rollback (the trusted keys never go back with one: RELEASING.md, "Release keys")
#   update-broken.pgp   update-next.pgp with one byte changed: an appliance must refuse it
#   test-key.pgp        the public part of the keys the ISO trusts (the test key and the third key)
#   versions            two lines: this version, the later one
# An ISO built here runs any package signed with the test key: it is for tests only, and scripts/validate.sh refuses
# such a key in a build that is not marked as a test build.
# Needs Docker and the internet (the downloads of installer/build-iso.sh).
set -euo pipefail
[ $# = 1 ] || { echo "usage: $0 <directory>"; exit 2; }
mkdir -p "$1"; DIR=$(cd "$1" && pwd)
cd "$(dirname "$0")/../.."
SRC=$(pwd)
case "$DIR/" in "$SRC"/*) echo "the directory must lie outside the tree ($SRC)"; exit 2 ;; esac
command -v docker >/dev/null || { echo "needs docker"; exit 2; }
export MSYS_NO_PATHCONV=1                                   # Git Bash on Windows must not rewrite the container paths
dv(){ if command -v cygpath >/dev/null; then cygpath -m "$1"; else printf '%s' "$1"; fi; }   # a path Docker takes
# shellcheck source=installer/build.env
. installer/build.env
V=$(cat VERSION); BASE=${V%%[+~-]*}; NEXT="${BASE%.*}.$(( ${BASE##*.} + 1 ))"

# the copy of the tree: only a directory this script made is replaced
give_back(){ # the build's containers write as root: what lies in the directory goes back to the user who runs this
  docker run --rm -v "$(dv "$DIR"):/b" "$BUILD_IMAGE" chown -R "$(id -u):$(id -g)" /b > /dev/null 2>&1 || true; }
if [ -e "$DIR/tree" ]; then
  [ -f "$DIR/tree/.esetlog-test-build" ] || { echo "$DIR/tree exists and was not made by this script: not touched"; exit 2; }
  give_back; rm -rf "$DIR/tree"
fi
mkdir "$DIR/tree"; touch "$DIR/tree/.esetlog-test-build"
tar -C "$SRC" --exclude=./out --exclude=./work --exclude=./cache --exclude=./pki --exclude=./.git --exclude=./config.env -cf - . | tar -C "$DIR/tree" -xf -
# the Debian image an earlier build has downloaded
IMG="cache/$(basename "$DEBIAN_IMAGE_URL")"
if [ -f "$IMG" ]; then mkdir -p "$DIR/tree/cache"; cp "$IMG" "$DIR/tree/$IMG"; fi

echo "== the test keys"
docker run --rm -v "$(dv "$DIR"):/b" "$BUILD_IMAGE" bash -c '
  set -e; export DEBIAN_FRONTEND=noninteractive
  apt-get update -q > /dev/null; apt-get install -y -q --no-install-recommends gnupg > /dev/null
  export GNUPGHOME=/root/gnupg; mkdir -m 0700 "$GNUPGHOME"
  gpg --batch --quiet --passphrase "" --quick-generate-key "eset-syslogger TEST key (tests/vm, thrown away after the run)" ed25519 sign never
  gpg --batch --quiet --passphrase "" --quick-generate-key "eset-syslogger TEST other key (tests/vm, appliances must refuse it)" ed25519 sign never
  gpg --batch --quiet --passphrase "" --quick-generate-key "eset-syslogger TEST removed key (tests/vm, the later version takes it away)" ed25519 sign never
  gpg --batch --list-keys --with-colons | awk -F: "\$1 == \"fpr\" {print \$10}" > /b/keys.fpr
  [ "$(wc -l < /b/keys.fpr)" = 3 ]
  # the ISO and this version trust the test key and the third key, the later version the test key only
  gpg --batch --armor --export "$(sed -n 1p /b/keys.fpr)" "$(sed -n 3p /b/keys.fpr)" > /b/tree/rootfs/usr/local/lib/esetlog/release-key.pgp
  gpg --batch --armor --export "$(sed -n 1p /b/keys.fpr)" > /b/release-key-next.pgp
  gpg --batch --armor --export-secret-keys > /b/keys.asc; chmod 0600 /b/keys.asc
  gpg --batch --list-keys --with-colons | awk -F: "\$1 == \"uid\" {print \"   \" \$10}"'
cp "$DIR/tree/rootfs/usr/local/lib/esetlog/release-key.pgp" "$DIR/test-key.pgp"

echo "== the installer ISO and the upgrade package of version $V"
( cd "$DIR/tree" && ESETLOG_TEST_BUILD=1 bash installer/build-iso.sh )
echo "== the upgrade package of version $NEXT (its release-key.pgp without the third key)"
cp "$DIR/release-key-next.pgp" "$DIR/tree/rootfs/usr/local/lib/esetlog/release-key.pgp"
( cd "$DIR/tree" && ESETLOG_TEST_BUILD=1 ESETLOG_VERSION="$NEXT" bash installer/build-iso.sh --update-only )

echo "== signatures"
docker run --rm -v "$(dv "$DIR"):/b" "$BUILD_IMAGE" bash -c '
  set -e; export DEBIAN_FRONTEND=noninteractive
  apt-get update -q > /dev/null; apt-get install -y -q --no-install-recommends gnupg > /dev/null
  export GNUPGHOME=/root/gnupg; mkdir -m 0700 "$GNUPGHOME"; gpg --batch --quiet --import /b/keys.asc
  cd /b/tree
  for v in "$1" "$2"; do bash installer/sign-update.sh "$(sed -n 1p /b/keys.fpr)" "out/eset-syslogger-update-$v.tar.xz"; done
  cp "out/eset-syslogger-update-$1.pgp" /b/update-this.pgp; cp "out/eset-syslogger-update-$2.pgp" /b/update-next.pgp
  gpg --batch --yes --local-user "$(sed -n 2p /b/keys.fpr)" --compress-algo none --sign --output /b/update-other.pgp "out/eset-syslogger-update-$2.tar.xz"
  gpg --batch --yes --local-user "$(sed -n 3p /b/keys.fpr)" --compress-algo none --sign --output /b/update-removed.pgp "out/eset-syslogger-update-$2.tar.xz"
  # one byte in the middle of the signed package, changed
  cp /b/update-next.pgp /b/update-broken.pgp; at=$(( $(stat -c %s /b/update-broken.pgp) / 2 ))
  b=$(od -An -t u1 -j "$at" -N 1 /b/update-broken.pgp | tr -d " ")
  printf "$(printf "\\\\%03o" $(( (b + 1) % 256 )))" | dd of=/b/update-broken.pgp bs=1 seek="$at" conv=notrunc status=none
  ! cmp -s /b/update-next.pgp /b/update-broken.pgp
  rm -f /b/keys.asc' sh "$V" "$NEXT"
give_back
cp "$DIR/tree/out/eset-syslogger-installer-$V.iso" "$DIR/installer.iso"
printf '%s\n%s\n' "$V" "$NEXT" > "$DIR/versions"
echo "== done, in $DIR:"
( cd "$DIR" && ls -l installer.iso update-this.pgp update-next.pgp update-other.pgp update-removed.pgp update-broken.pgp test-key.pgp | awk '{printf "   %12d  %s\n", $5, $9}' )
echo "   the ISO installs version $V and trusts the test key and the third key; update-next.pgp upgrades it to $NEXT, which trusts the test key only"
