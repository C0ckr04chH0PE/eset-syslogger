#!/usr/bin/env bash
# sign-release.sh - signs the checksums of a release with an OpenPGP release key (which may sit on a smartcard)
#   installer/sign-release.sh <key id or fingerprint> [version]
# Writes out/SHA256SUMS (the ISO with the package list of its live system, what it was built from and the list of
# its components, the package list of an appliance installed from it when the release tests left one and the list
# of the appliance's components made from it here (scripts/sbom.py), the signed upgrade package when there is one,
# the files for the Wazuh manager) and its detached signature out/SHA256SUMS.asc, and verifies it against
# rootfs/usr/local/lib/esetlog/release-key.pgp.
# GPG names the gpg program (default gpg), for example Gpg4win's from Git Bash on Windows.
set -euo pipefail
cd "$(dirname "$0")/.."
KEY="${1:?usage: installer/sign-release.sh <key id> [version]}"
VERSION="${2:-$(cat VERSION)}"
GPG="${GPG:-gpg}"
ISO="out/eset-syslogger-installer-$VERSION.iso"
[[ -f "$ISO" ]] || { echo "no $ISO (build it first: installer/build-iso.sh)"; exit 1; }
FILES=("$ISO")
[[ ! -f "out/eset-syslogger-installer-$VERSION.packages" ]] || FILES+=("out/eset-syslogger-installer-$VERSION.packages")
[[ ! -f "out/eset-syslogger-installer-$VERSION.build-info" ]] || FILES+=("out/eset-syslogger-installer-$VERSION.build-info")
[[ ! -f "out/eset-syslogger-installer-$VERSION.cdx.json" ]] || FILES+=("out/eset-syslogger-installer-$VERSION.cdx.json")
# the components of an installed appliance (CycloneDX), from its package list and the medium's build-info
if [[ -f "out/eset-syslogger-appliance-$VERSION.packages" ]]; then
  FILES+=("out/eset-syslogger-appliance-$VERSION.packages")
  python3 scripts/sbom.py appliance "$VERSION" "out/eset-syslogger-appliance-$VERSION.packages" \
    "out/eset-syslogger-installer-$VERSION.build-info" > "out/eset-syslogger-appliance-$VERSION.cdx.json"
  FILES+=("out/eset-syslogger-appliance-$VERSION.cdx.json")
fi
[[ ! -f "out/eset-syslogger-update-$VERSION.pgp" ]] || FILES+=("out/eset-syslogger-update-$VERSION.pgp")
FILES+=(wazuh/eset-syslogger-rules.xml wazuh/eset-syslogger-dedup.sh wazuh/eset-syslogger-dedup-pipeline.json wazuh/eset-syslogger-check.sh)
# one line per file, under the name it has on the releases page; written beside the old file and moved over it, and
# the old signature removed, so that a file of an earlier release that shares them by a hard link keeps its content
for f in "${FILES[@]}"; do printf '%s  %s\n' "$(sha256sum < "$f" | cut -d' ' -f1)" "$(basename "$f")"; done > out/SHA256SUMS.new
mv -f out/SHA256SUMS.new out/SHA256SUMS
rm -f out/SHA256SUMS.asc
"$GPG" --local-user "$KEY" --armor --detach-sign --output out/SHA256SUMS.asc out/SHA256SUMS
# checked with the trusted keys only, in an empty keyring (no agent: nothing secret is needed)
G="$(mktemp -d)"; trap 'rm -rf "$G"' EXIT
"$GPG" --homedir "$G" --no-autostart --quiet --import rootfs/usr/local/lib/esetlog/release-key.pgp 2>/dev/null
if "$GPG" --homedir "$G" --no-autostart --quiet --verify out/SHA256SUMS.asc out/SHA256SUMS 2>/dev/null; then
  echo "signed and verified with release-key.pgp: out/SHA256SUMS, out/SHA256SUMS.asc"
  cat out/SHA256SUMS
else
  rm -f out/SHA256SUMS.asc
  echo "the signature does not verify with rootfs/usr/local/lib/esetlog/release-key.pgp: wrong key?"; exit 1
fi
