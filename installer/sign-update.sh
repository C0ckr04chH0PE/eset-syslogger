#!/usr/bin/env bash
# sign-update.sh - signs an upgrade package with the OpenPGP release key (which may sit on a smartcard)
#   installer/sign-update.sh <key id or fingerprint> [out/eset-syslogger-update-<version>.tar.xz]
# Writes <package>.pgp next to it (inline-signed, the form "esetlog upgrade" takes) and verifies it against
# rootfs/usr/local/lib/esetlog/release-key.pgp, the keys that appliances built from this tree trust.
# GPG names the gpg program (default gpg), for example Gpg4win's from Git Bash on Windows.
set -euo pipefail
cd "$(dirname "$0")/.."
KEY="${1:?usage: installer/sign-update.sh <key id> [out/eset-syslogger-update-<version>.tar.xz]}"
PKG="${2:-$(ls -t out/eset-syslogger-update-*.tar.xz 2>/dev/null | head -n 1)}"
GPG="${GPG:-gpg}"
[[ -f "$PKG" ]] || { echo "no upgrade package found (build the ISO first: installer/build-iso.sh)"; exit 1; }
SIG="${PKG%.tar.xz}.pgp"
"$GPG" --local-user "$KEY" --compress-algo none --sign --output "$SIG.new" "$PKG"
mv -f "$SIG.new" "$SIG"
# checked with the trusted keys only, in an empty keyring (no agent: nothing secret is needed); the signed content
# must be the package itself
G="$(mktemp -d)"; trap 'rm -rf "$G"' EXIT
"$GPG" --homedir "$G" --no-autostart --quiet --import rootfs/usr/local/lib/esetlog/release-key.pgp 2>/dev/null
if "$GPG" --homedir "$G" --no-autostart --quiet --output "$G/content" --decrypt "$SIG" 2>/dev/null \
    && cmp -s "$G/content" "$PKG"; then
  echo "signed and verified with release-key.pgp: $SIG"
  ( cd "$(dirname "$SIG")" && sha256sum "$(basename "$SIG")" > "$(basename "$SIG").sha256" )
else
  rm -f "$SIG"
  echo "the signature does not verify with rootfs/usr/local/lib/esetlog/release-key.pgp: wrong key?"; exit 1
fi
