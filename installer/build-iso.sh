#!/usr/bin/env bash
# build-iso.sh - builds the installer ISO (BIOS and UEFI hybrid) with Debian live-build
#
#   ./installer/build-iso.sh                 out/eset-syslogger-installer-<version>.iso (+ .sha256) and the upgrade
#                                            package out/eset-syslogger-update-<version>.tar.xz
#   ./installer/build-iso.sh --update-only   only the upgrade package (no ISO, no downloads)
#   ./installer/build-iso.sh --answers FILE  embeds FILE as /answers.env for unattended installs; the ISO is named
#                                            ...-unattended.iso and holds the passwords of that file
#
# Runs scripts/validate.sh first. Needs a Debian/Ubuntu host with live-build, or Docker: the script then runs itself
# in a privileged debian:trixie container (live-build needs chroot and mounts).
# The inputs are pinned in installer/build.env (a dated Debian image with its SHA-512, a snapshot.debian.org time
# for the build tools, the live system and the nftables packages on the medium, the container by digest, the Wazuh
# agent: the newest one or a version of your choice), and SOURCE_DATE_EPOCH (default: the snapshot time) dates every
# file the build writes; out/eset-syslogger-installer-<version>.packages lists the live system, BUILD-INFO on the
# medium the agent and the nftables packages taken;
# out/eset-syslogger-installer-<version>.cdx.json is the list of the medium's components (CycloneDX, scripts/sbom.py).
# The ISO holds a minimal live system with the wizard (no network services, firewall drops everything), the
# unmodified Debian cloud image as the appliance disk and the payload (rootfs/): everything the installation needs,
# so the installer never touches the network.
set -euo pipefail
ANSWERS=""; UPDATE_ONLY="${UPDATE_ONLY:-}"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --answers) [[ -n "${2:-}" && -f "$2" ]] || { echo "--answers needs an existing file"; exit 1; }; ANSWERS="$(realpath "$2")"; shift 2 ;;
    --update-only) UPDATE_ONLY=1; shift ;;
    -h|--help) awk 'NR == 1 {next} !/^#/ {exit} {sub(/^# ?/, ""); print}' "$0"; exit 0 ;;
    *) echo "unknown argument: $1 (see --help)"; exit 1 ;;
  esac
done
export UPDATE_ONLY
cd "$(dirname "$0")/.."
# ESETLOG_VERSION overrides VERSION (a test build of a later version, for trying an upgrade)
VERSION="${ESETLOG_VERSION:-$(cat VERSION)}"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.+~-][0-9A-Za-z.]+)?$ ]] || { echo "invalid version: $VERSION"; exit 1; }
# shellcheck source=installer/build.env
. installer/build.env
[[ "$DEBIAN_SNAPSHOT" == none || "$DEBIAN_SNAPSHOT" =~ ^[0-9]{8}T[0-9]{6}Z$ ]] || { echo "invalid DEBIAN_SNAPSHOT: $DEBIAN_SNAPSHOT (YYYYMMDDTHHMMSSZ or none)"; exit 1; }
[[ "$WAZUH_AGENT_VERSION" == latest || "$WAZUH_AGENT_VERSION" =~ ^4\.[0-9]+\.[0-9]+(-[0-9]+)?$ ]] || { echo "invalid WAZUH_AGENT_VERSION: $WAZUH_AGENT_VERSION (latest, or a Wazuh 4 version such as 4.12.0)"; exit 1; }
# one date for every timestamp the build writes (files of the archives and of the medium, BUILD-INFO): the snapshot's
if [[ -z "${SOURCE_DATE_EPOCH:-}" ]]; then
  if [[ "$DEBIAN_SNAPSHOT" =~ ^([0-9]{4})([0-9]{2})([0-9]{2})T([0-9]{2})([0-9]{2})([0-9]{2})Z$ ]]; then
    SOURCE_DATE_EPOCH=$(date -u -d "${BASH_REMATCH[1]}-${BASH_REMATCH[2]}-${BASH_REMATCH[3]} ${BASH_REMATCH[4]}:${BASH_REMATCH[5]}:${BASH_REMATCH[6]}" +%s)
  else SOURCE_DATE_EPOCH=$(date -u +%s); fi
fi
export DEBIAN_IMAGE_URL DEBIAN_IMAGE_SHA512 DEBIAN_SNAPSHOT BUILD_IMAGE SOURCE_DATE_EPOCH WAZUH_AGENT_VERSION
IMG_URL="$DEBIAN_IMAGE_URL"
IMG="$(basename "$IMG_URL")"
if ! command -v lb >/dev/null; then
  command -v docker >/dev/null || { echo "live-build (lb) not found and no docker available"; exit 1; }
  echo "== running inside a privileged container, $BUILD_IMAGE (live-build needs chroot and mounts)"
  export MSYS_NO_PATHCONV=1                                   # Git Bash on Windows must not rewrite the container paths
  host_pwd="$(pwd -W 2>/dev/null || pwd)"                     # Windows path for Docker Desktop, else as is
  extra=()
  if [[ -n "$ANSWERS" ]]; then a="$ANSWERS"; command -v cygpath >/dev/null && a="$(cygpath -w "$ANSWERS")"; extra=(--mount "type=bind,src=$a,dst=/answers.env,readonly"); fi
  exec docker run --rm --privileged -v "$host_pwd:/work" -w /work -e DEBIAN_IMAGE_URL -e DEBIAN_IMAGE_SHA512 -e DEBIAN_SNAPSHOT -e BUILD_IMAGE -e SOURCE_DATE_EPOCH -e WAZUH_AGENT_VERSION -e ESETLOG_VERSION -e UPDATE_MIN_FROM -e UPDATE_ONLY -e ESETLOG_TEST_BUILD ${extra[@]+"${extra[@]}"} "$BUILD_IMAGE" bash -c '
    set -e
    export DEBIAN_FRONTEND=noninteractive
    # the build tools from the pinned snapshot (its Release files are past their Valid-Until date by design)
    if [ "$DEBIAN_SNAPSHOT" != none ]; then
      printf "Types: deb\nURIs: http://snapshot.debian.org/archive/debian/%s/\nSuites: trixie trixie-updates\nComponents: main\nSigned-By: /usr/share/keyrings/debian-archive-keyring.gpg\n\nTypes: deb\nURIs: http://snapshot.debian.org/archive/debian-security/%s/\nSuites: trixie-security\nComponents: main\nSigned-By: /usr/share/keyrings/debian-archive-keyring.gpg\n" "$DEBIAN_SNAPSHOT" "$DEBIAN_SNAPSHOT" > /etc/apt/sources.list.d/debian.sources
      echo "Acquire::Check-Valid-Until \"false\";" > /etc/apt/apt.conf.d/80snapshot
    fi
    apt-get update -q >/dev/null
    apt-get install -y -q --no-install-recommends live-build xorriso curl ca-certificates qemu-utils dash nftables rsyslog rsyslog-openssl systemd shellcheck gnupg xz-utils python3 >/dev/null
    bash scripts/validate.sh || { echo "validation failed: fix the findings above before building the ISO"; exit 1; }
    args=(); [ -f /answers.env ] && args=(--answers /answers.env)
    ESETLOG_VALIDATED=1 exec bash ./installer/build-iso.sh "${args[@]}"'
fi
# on a Debian host with live-build the checks run here (inside the container they ran above)
if [[ "${ESETLOG_VALIDATED:-}" != 1 ]]; then
  bash scripts/validate.sh || { echo "validation failed: fix the findings above before building the ISO"; exit 1; }
fi

mkdir -p cache out work/iso
if [[ -z "$UPDATE_ONLY" ]]; then
echo "== [1/5] appliance image"
if [[ ! -f "cache/$IMG" ]]; then curl -fL --retry 3 -o "cache/$IMG" "$IMG_URL"; fi
curl -fsL --retry 3 -o cache/SHA512SUMS "$(dirname "$IMG_URL")/SHA512SUMS"
if ! ( cd cache && grep " $IMG\$" SHA512SUMS | sha512sum -c - ); then
  # "latest" moved on since the image was cached (Debian publishes a new build every few weeks): fetch it again
  echo "cache/$IMG does not match the current SHA512SUMS: downloading the current image"
  rm -f "cache/$IMG"; curl -fL --retry 3 -o "cache/$IMG" "$IMG_URL"
  ( cd cache && grep " $IMG\$" SHA512SUMS | sha512sum -c - ) || { echo "CHECKSUM MISMATCH of cache/$IMG"; exit 1; }
fi
if [[ -n "${DEBIAN_IMAGE_SHA512:-}" ]]; then   # optional pin of the exact image (reproducible builds)
  echo "$DEBIAN_IMAGE_SHA512  cache/$IMG" | sha512sum -c - >/dev/null || { echo "cache/$IMG does not match DEBIAN_IMAGE_SHA512"; exit 1; }
fi
IMG_SHA512="$(sha512sum "cache/$IMG" | cut -d' ' -f1)"
# the Wazuh agent goes on the medium, so the first boot installs it without any download: the newest Wazuh 4 agent
# (WAZUH_AGENT_VERSION=latest) or the version asked for, from Wazuh's repository, whose index apt verifies with the
# key the appliance ships (rootfs/usr/local/lib/esetlog/wazuh.gpg) and the package against the index
WA="$PWD/work/wazuh-apt"; rm -rf "$WA"; mkdir -p "$WA/lists/partial" "$WA/get"
echo "deb [signed-by=$PWD/rootfs/usr/local/lib/esetlog/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > "$WA/sources.list"
WAPT=(-o "Dir::Etc::SourceList=$WA/sources.list" -o Dir::Etc::SourceParts=- -o "Dir::State::Lists=$WA/lists" -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache=)
apt-get "${WAPT[@]}" -q -o APT::Update::Error-Mode=any update >/dev/null || { echo "Wazuh's repository could not be read or verified"; exit 1; }
avail=$(apt-cache "${WAPT[@]}" madison wazuh-agent | awk -F'|' '{gsub(/ /, "", $2); print $2}' | grep -E '^4\.[0-9]+\.[0-9]+-[0-9]+$' | sort -V)
if [[ "$WAZUH_AGENT_VERSION" == latest ]]; then WAZUH_VERSION=$(tail -n 1 <<< "$avail")
else WAZUH_VERSION=$WAZUH_AGENT_VERSION; [[ "$WAZUH_VERSION" == *-* ]] || WAZUH_VERSION="$WAZUH_VERSION-1"; fi
grep -qxF "$WAZUH_VERSION" <<< "$avail" || { echo "Wazuh agent ${WAZUH_VERSION:-?} is not in Wazuh's repository (newest there: $(tail -n 1 <<< "$avail"))"; exit 1; }
( cd "$WA/get" && apt-get "${WAPT[@]}" -q download "wazuh-agent=$WAZUH_VERSION" >/dev/null 2>&1 ) || { echo "the Wazuh agent $WAZUH_VERSION could not be downloaded"; exit 1; }
DEB="cache/wazuh-agent_${WAZUH_VERSION}_amd64.deb"
mv -f "$WA/get/wazuh-agent_${WAZUH_VERSION}_amd64.deb" "$DEB" || { echo "the Wazuh agent package is not where apt put it"; exit 1; }
WAZUH_DEB_SHA256=$(sha256sum "$DEB" | cut -d' ' -f1); rm -rf "$WA"
echo "Wazuh agent $WAZUH_VERSION ($( [[ "$WAZUH_AGENT_VERSION" == latest ]] && echo "the newest in Wazuh's repository" || echo "as asked for"); sha256 $WAZUH_DEB_SHA256)"
# nftables goes on the medium too (ESETLOG_MEDIUM_PACKAGES, packages.sh): a first boot that no Debian mirror answers
# installs it from there, so that its fallback ruleset loads. From the snapshot of build.env (the normal mirrors with
# DEBIAN_SNAPSHOT=none), whose indexes apt verifies with Debian's archive key; with an empty package status and no
# pins, so that the packages installed on the build host and its apt pins do not change the versions taken
# shellcheck source=rootfs/usr/local/lib/esetlog/packages.sh
. rootfs/usr/local/lib/esetlog/packages.sh
KR=/usr/share/keyrings/debian-archive-keyring.gpg
[[ -s "$KR" ]] || { echo "$KR not found (debian-archive-keyring): it verifies the nftables packages"; exit 1; }
DM=http://deb.debian.org/debian/; DS=http://security.debian.org/debian-security/; VU=true
if [[ "$DEBIAN_SNAPSHOT" != none ]]; then           # the snapshot's Release files are past their Valid-Until by design
  DM="http://snapshot.debian.org/archive/debian/$DEBIAN_SNAPSHOT/"
  DS="http://snapshot.debian.org/archive/debian-security/$DEBIAN_SNAPSHOT/"; VU=false
fi
DA="$PWD/work/debian-apt"; NFT_DIR="$PWD/work/nft"; rm -rf "$DA" "$NFT_DIR"
mkdir -p "$DA/lists/partial" "$DA/get" "$NFT_DIR"; : > "$DA/status"
cat > "$DA/sources.list" <<SRC
deb [signed-by=$KR] $DM trixie main
deb [signed-by=$KR] $DM trixie-updates main
deb [signed-by=$KR] $DS trixie-security main
SRC
DAPT=(-o "Dir::Etc::SourceList=$DA/sources.list" -o Dir::Etc::SourceParts=- -o "Dir::State::Lists=$DA/lists"
      -o "Dir::State::status=$DA/status" -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache=
      -o Dir::Etc::Preferences=/dev/null -o Dir::Etc::PreferencesParts=/dev/null -o APT::Default-Release=
      -o "Acquire::Check-Valid-Until=$VU" -o Acquire::Languages=none)
apt-get "${DAPT[@]}" -q -o APT::Update::Error-Mode=any update >/dev/null ||
  { echo "the Debian archive could not be read or verified ($DM, $DS)"; exit 1; }
# shellcheck disable=SC2086
( cd "$DA/get" && apt-get "${DAPT[@]}" -q download $ESETLOG_MEDIUM_PACKAGES >/dev/null 2>&1 ) ||
  { echo "$ESETLOG_MEDIUM_PACKAGES could not be downloaded"; exit 1; }
# the files (the appliance is amd64) in the order of the list, and their names and versions for BUILD-INFO
NFT_DEBS=(); NFT_INFO=""
for p in $ESETLOG_MEDIUM_PACKAGES; do
  got=("$DA/get/${p}_"*_amd64.deb)
  [[ ${#got[@]} == 1 && -f "${got[0]}" ]] || { echo "the package $p is not where apt put it"; exit 1; }
  n="${got[0]##*/}"; mv -f "${got[0]}" "$NFT_DIR/$n"; NFT_DEBS+=("$n")
  NFT_INFO+="${NFT_INFO:+, }$p $(dpkg-deb -f "$NFT_DIR/$n" Version)"
done
( cd "$NFT_DIR" && sha256sum "${NFT_DEBS[@]}" > SHA256SUMS ); rm -rf "$DA"
echo "nftables for the medium: $NFT_INFO"
fi

echo "== [2/5] appliance payload (rootfs/)"
STAGE="$(mktemp -d)"; trap 'rm -rf "$STAGE"' EXIT
cp -a rootfs/. "$STAGE/"
# a folder shared into a container can list a directory incompletely while its files change (seen with Docker
# Desktop): the copy has to match a second listing of the source
diff <(cd rootfs && find . | LC_ALL=C sort) <(cd "$STAGE" && find . | LC_ALL=C sort) >/dev/null \
  || { echo "appliance payload incomplete: the copy of rootfs/ does not match a second listing of it (did files change during the build?); build again"; exit 1; }
mkdir -p "$STAGE/usr/local/lib/esetlog"; cp VERSION "$STAGE/usr/local/lib/esetlog/VERSION"
# the agent package on the medium, for the first boot (an upgrade package alone carries none)
if [[ -z "$UPDATE_ONLY" ]]; then
  sed -i -e "s|^WAZUH_VERSION=.*|WAZUH_VERSION=\"$WAZUH_VERSION\"|" -e "s|^WAZUH_DEB_SHA256=.*|WAZUH_DEB_SHA256=\"$WAZUH_DEB_SHA256\"|" "$STAGE/usr/local/lib/esetlog/wazuh.env"
  grep -qx "WAZUH_VERSION=\"$WAZUH_VERSION\"" "$STAGE/usr/local/lib/esetlog/wazuh.env" || { echo "the agent version could not be written into the payload"; exit 1; }
fi
# the image's systemd-ssh-generator (SSH over AF_VSOCK from the hypervisor) warns at every daemon reload of the first
# boot until esetlog-firstboot masks it: masked here from the start
mkdir -p "$STAGE/etc/systemd/system-generators"; ln -sfn /dev/null "$STAGE/etc/systemd/system-generators/systemd-ssh-generator"
# the first-start status line (esetlog-firstboot-console): enabled here, stopped and disabled by esetlog-firstboot
mkdir -p "$STAGE/etc/systemd/system/multi-user.target.wants"
ln -sfn ../esetlog-firstboot-console.service "$STAGE/etc/systemd/system/multi-user.target.wants/esetlog-firstboot-console.service"
# files of this version, for a later upgrade (it removes what the next version no longer ships); /etc/issue and the
# first-start link are left out, the banner and the first boot own them
FBC=etc/systemd/system/multi-user.target.wants/esetlog-firstboot-console.service
(cd "$STAGE" && find . \( -type f -o -type l \) | sed 's#^\./##' | grep -vxF -e etc/issue -e "$FBC" | LC_ALL=C sort) \
  > "$STAGE/usr/local/lib/esetlog/payload.list"
find "$STAGE" -type d -exec chmod 0755 {} +; find "$STAGE" -type f -exec chmod 0644 {} +
chmod 0755 "$STAGE"/usr/local/sbin/*; chmod 0600 "$STAGE/etc/esetlog/nftables.nft.tpl"; chmod 0700 "$STAGE/etc/esetlog"
chmod 0440 "$STAGE"/etc/sudoers.d/*; chmod 0755 "$STAGE"/etc/update-motd.d/*; chmod 0640 "$STAGE"/etc/audit/rules.d/*
# archives in name order with one date: the same tree gives the same bytes
TAR=(--owner=0 --group=0 --numeric-owner --sort=name --mtime="@$SOURCE_DATE_EPOCH")
tar -C "$STAGE" "${TAR[@]}" -cf work/iso/rootfs.tar .
# the same payload as an upgrade package for installed appliances (unsigned: installer/sign-update.sh signs it)
UPD="$(mktemp -d)"
tar -C "$STAGE" "${TAR[@]}" --exclude="./$FBC" -cf "$UPD/payload.tar" .
printf 'version=%s\nmin_from=%s\nbuilt=%s\n' "$VERSION" "${UPDATE_MIN_FROM:-1.0.0}" "$(date -u -d "@$SOURCE_DATE_EPOCH" +%FT%TZ)" > "$UPD/meta"
install -m 0755 installer/update-apply.sh "$UPD/apply.sh"
tar -C "$UPD" "${TAR[@]}" -cJf "out/eset-syslogger-update-$VERSION.tar.xz" meta payload.tar apply.sh
rm -rf "$UPD"
if [[ -n "$UPDATE_ONLY" ]]; then
  ( cd out && sha256sum "eset-syslogger-update-$VERSION.tar.xz" > "eset-syslogger-update-$VERSION.tar.xz.sha256" )
  echo "== done: out/eset-syslogger-update-$VERSION.tar.xz (unsigned; installer/sign-update.sh signs it)"; exit 0
fi

echo "== [3/5] live-build configuration"
# live-build must run on a native Linux filesystem (debootstrap fails on bind-mounted Windows/macOS volumes)
REPO="$PWD"; LB="$(mktemp -d /var/tmp/eset-lb.XXXXXX)"; cd "$LB"
BOOTAPPEND="boot=live components nonetworking quiet loglevel=3 systemd.show_status=false ipv6.disable=1 init_on_alloc=1 init_on_free=1 slab_nomerge page_alloc.shuffle=1 randomize_kstack_offset=on vsyscall=none console=ttyS0,115200 console=tty1"
# the live system from the pinned snapshot; its own sources.list keeps the normal mirrors (it never uses them)
LBM=()
if [[ "$DEBIAN_SNAPSHOT" != none ]]; then
  LBM=(--mirror-bootstrap "http://snapshot.debian.org/archive/debian/$DEBIAN_SNAPSHOT/"
       --mirror-chroot "http://snapshot.debian.org/archive/debian/$DEBIAN_SNAPSHOT/"
       --mirror-chroot-security "http://snapshot.debian.org/archive/debian-security/$DEBIAN_SNAPSHOT/"
       --apt-options "--yes -o Acquire::Check-Valid-Until=false")
fi
lb config --distribution trixie --archive-areas main --debian-installer none --apt-recommends false --apt-indices false ${LBM[@]+"${LBM[@]}"} \
  --binary-images iso-hybrid --bootloaders "grub-pc,grub-efi" --uefi-secure-boot enable \
  --iso-volume "ESETSYSLOGGER" --iso-application "eset-syslogger installer $VERSION" --iso-publisher "eset-syslogger" \
  --memtest none --firmware-chroot false --firmware-binary false --cache-packages true \
  --bootappend-live "$BOOTAPPEND" \
  --bootappend-live-failsafe "$BOOTAPPEND noapic noapm nodma nofirewire nolapic nomodeset nosmp nosplash vga=normal" >/dev/null
# boot menu (GRUB, one menu for BIOS and UEFI): start the live system automatically after 5 seconds
[[ -d /usr/share/live/build/bootloaders/grub-pc ]] && { mkdir -p config/bootloaders/grub-pc; cp -r /usr/share/live/build/bootloaders/grub-pc/. config/bootloaders/grub-pc/; }
( grep -rlE '^set timeout' config/bootloaders/grub-pc 2>/dev/null || true ) | xargs -r sed -i -E 's/^set timeout=.*/set timeout=5/'
mkdir -p config/bootloaders/grub-pc
grep -qE '^set timeout' config/bootloaders/grub-pc/config.cfg 2>/dev/null || printf 'set default=0\nset timeout=5\n' >> config/bootloaders/grub-pc/config.cfg
# the boot menu starts an appliance found on a disk (root partition 1 of the Debian cloud image) by default after the
# timeout, so the medium may stay attached. With BIOS firmware this starts the appliance when the DVD drive is first
# in the boot order and the hypervisor puts the medium back at a reset (QEMU/KVM does: the eject only opens the tray).
cat >> config/bootloaders/grub-pc/config.cfg <<'CFG'
# eset-syslogger: an installed appliance found on a disk boots by default (the installer medium may stay attached)
# (the BIOS image of GRUB carries no partition table module; the signed UEFI image has them built in and, with
# Secure Boot, loads no modules)
if [ "$grub_platform" = "pc" ]; then insmod part_gpt; insmod ext2; insmod chain; fi
set esetlog_disk=
for d in hd0 hd1 hd2 hd3; do
  if [ -z "$esetlog_disk" -a -f "($d,gpt1)/usr/local/lib/esetlog/VERSION" ]; then set esetlog_disk=$d; fi
done
if [ -n "$esetlog_disk" ]; then set default=esetlog_disk; fi
CFG
cat > config/bootloaders/grub-pc/esetlog-entry.part <<'ENTRY'

# eset-syslogger: start the installed appliance from its disk (shown only when one is found; default then)
if [ -n "$esetlog_disk" -a "$grub_platform" = "efi" ]; then
menuentry "Start the installed eset-syslogger appliance ($esetlog_disk)" --id esetlog_disk {
	set root=($esetlog_disk,gpt15)
	if [ -f /EFI/debian/shimx64.efi ]; then chainloader /EFI/debian/shimx64.efi
	elif [ -f /EFI/debian/grubx64.efi ]; then chainloader /EFI/debian/grubx64.efi
	else chainloader /EFI/BOOT/BOOTX64.EFI; fi
}
fi
if [ -n "$esetlog_disk" -a "$grub_platform" = "pc" ]; then
menuentry "Start the installed eset-syslogger appliance ($esetlog_disk)" --id esetlog_disk {
	set root=($esetlog_disk)
	chainloader +1
}
fi
ENTRY
sed -i -e '/^source \/boot\/grub\/config.cfg/r config/bootloaders/grub-pc/esetlog-entry.part' config/bootloaders/grub-pc/grub.cfg
rm -f config/bootloaders/grub-pc/esetlog-entry.part
[[ $(grep -c 'menuentry "Start the installed eset-syslogger appliance' config/bootloaders/grub-pc/grub.cfg) == 2 ]] || { echo "the GRUB menu template of live-build changed: the appliance entries (BIOS and UEFI) were not inserted once each"; exit 1; }
mkdir -p config/package-lists config/includes.chroot/usr/local/sbin config/includes.chroot/usr/local/lib/esetlog \
         config/includes.chroot/etc/systemd/system/getty@tty1.service.d config/includes.chroot/etc/systemd/system config/includes.binary/appliance config/hooks/normal
# the boot menu names the product: its heading is part of the picture live-build renders from splash.svg (the title
# line of GRUB's theme is emptied, as live-build does for its default picture); the two live entries start the
# installer, and the hook below names them so once live-build has written the menu
if [[ -f /usr/share/live/build/bootloaders/splash.svg && -f config/bootloaders/grub-pc/live-theme/theme.txt ]]; then
  sed -e 's|@PROJECT@ @VERSION@ (@DISTRIBUTION@)|@LB_ISO_APPLICATION@|' \
      -e 's|>@ARCHITECTURE@<|>@PROJECT@ @VERSION@ (@DISTRIBUTION@) @ARCHITECTURE@<|' /usr/share/live/build/bootloaders/splash.svg > config/bootloaders/splash.svg
  grep -q '>@LB_ISO_APPLICATION@<' config/bootloaders/splash.svg || { echo "the boot menu picture of live-build changed: its heading was not replaced"; exit 1; }
  sed -i -e 's|^title-text:.*|title-text: ""|' config/bootloaders/grub-pc/live-theme/theme.txt
fi
cat > config/hooks/normal/9000-esetlog-boot-menu.hook.binary <<'HOOK'
#!/bin/sh
# the entries of the live system start the installer (runs in the binary directory, before the checksums)
set -e
sed -i -e 's|^menuentry "Live system (amd64)"|menuentry "Install eset-syslogger"|' \
       -e 's|^menuentry "Live system (amd64 fail-safe mode)"|menuentry "Install eset-syslogger (fail-safe mode)"|' boot/grub/grub.cfg
[ "$(grep -c '^menuentry "Install eset-syslogger' boot/grub/grub.cfg)" = 2 ] || { echo "the boot menu entries of the live system were not found in boot/grub/grub.cfg"; exit 1; }
HOOK
chmod 0755 config/hooks/normal/9000-esetlog-boot-menu.hook.binary
# efibootmgr: the wizard registers the installed disk as the first UEFI boot entry
echo "whiptail openssl qemu-utils parted util-linux e2fsprogs dosfstools iproute2 ethtool nftables jq ca-certificates kbd console-setup whois eject efibootmgr" > config/package-lists/esetlog.list.chroot
cp "$REPO/installer/esetlog-install" config/includes.chroot/usr/local/sbin/esetlog-install; chmod 0755 config/includes.chroot/usr/local/sbin/esetlog-install
for f in regions.env pki.sh addr.sh packages.sh; do cp "$REPO/rootfs/usr/local/lib/esetlog/$f" config/includes.chroot/usr/local/lib/esetlog/; done
cp "$REPO/VERSION" config/includes.chroot/usr/local/lib/esetlog/VERSION
# the wizard replaces the login prompt on tty1; no other getty, no ssh, no network configuration in the live system
cat > config/includes.chroot/etc/systemd/system/esetlog-installer.service <<'UNIT'
[Unit]
Description=eset-syslogger installer wizard
After=systemd-user-sessions.service live-config.service
Conflicts=getty@tty1.service
ConditionPathExists=/run/live/medium/appliance/appliance.qcow2

[Service]
Type=idle
ExecStartPre=/bin/sh -c 'for i in 1 2 3 4 5; do [ -d /run/live/medium/appliance ] && exit 0; sleep 2; done; exit 0'
ExecStart=/bin/sh -c 'if [ -f /run/live/medium/answers.env ]; then ESETLOG_ANSWERS=/run/live/medium/answers.env exec /usr/local/sbin/esetlog-install; else exec /usr/local/sbin/esetlog-install; fi'
StandardInput=tty
StandardOutput=tty
StandardError=tty
TTYPath=/dev/tty1
TTYReset=yes
TTYVHangup=yes
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
UNIT
cat > config/hooks/normal/9000-esetlog.hook.chroot <<'HOOK'
#!/bin/sh
# live system hardening: wizard only on tty1, no logins, no network services
set -e
systemctl enable esetlog-installer.service
systemctl disable getty@tty1.service || true
systemctl mask ssh.service systemd-networkd.service systemd-networkd.socket systemd-resolved.service NetworkManager.service networking.service ifup@.service dhcpcd.service serial-getty@ttyS0.service 2>/dev/null || true
usermod -L root
echo "eset-syslogger installer" > /etc/issue
# no binary caches of APT: they differ from build to build, and the live system never uses APT
printf 'Dir::Cache::pkgcache "";\nDir::Cache::srcpkgcache "";\n' > /etc/apt/apt.conf.d/90esetlog-no-binary-cache
rm -f /var/cache/apt/pkgcache.bin /var/cache/apt/srcpkgcache.bin
HOOK
chmod 0755 config/hooks/normal/9000-esetlog.hook.chroot
mkdir -p config/includes.chroot/etc/live/config.conf.d
cat > config/includes.chroot/etc/live/config.conf.d/esetlog.conf <<'LC'
LIVE_CONFIG_NOAUTOLOGIN="true"
LIVE_HOSTNAME="eset-syslogger-installer"
LC
# appliance files on the ISO (/run/live/medium/appliance in the live system)
cp "$REPO/cache/$IMG" config/includes.binary/appliance/appliance.qcow2
cp "$REPO/work/iso/rootfs.tar" config/includes.binary/appliance/rootfs.tar
cp "$REPO/VERSION" config/includes.binary/appliance/VERSION
echo "$WAZUH_VERSION" > config/includes.binary/appliance/WAZUH_VERSION
cp "$REPO/$DEB" config/includes.binary/appliance/wazuh-agent.deb
# nftables with its own checksums, for the first boot (esetlog-install copies the directory to the disk)
mkdir -p config/includes.binary/appliance/nft; cp "$NFT_DIR"/* config/includes.binary/appliance/nft/
# the agent taken, not how it was chosen: a build with WAZUH_AGENT_VERSION set to the version a release names gives
# that release's medium bit for bit
cat > config/includes.binary/appliance/BUILD-INFO <<INFO
eset-syslogger installer $VERSION
source date:   $(date -u -d "@$SOURCE_DATE_EPOCH" +%Y-%m-%dT%H:%M:%SZ)
base image:    $IMG
image sha512:  $IMG_SHA512
packages:      $( [[ "$DEBIAN_SNAPSHOT" == none ]] && echo "deb.debian.org at build time" || echo "snapshot.debian.org $DEBIAN_SNAPSHOT")
nftables:      $NFT_INFO
container:     $BUILD_IMAGE
wazuh agent:   $WAZUH_VERSION (sha256 $WAZUH_DEB_SHA256)
INFO
( cd config/includes.binary/appliance && sha256sum appliance.qcow2 rootfs.tar VERSION WAZUH_VERSION wazuh-agent.deb \
    BUILD-INFO nft/SHA256SUMS "${NFT_DEBS[@]/#/nft/}" > SHA256SUMS )
[[ -n "$ANSWERS" ]] && cp "$ANSWERS" config/includes.binary/answers.env
# the files put on the medium and into the live system carry the same modes wherever the tree lies (a folder that
# Docker Desktop shares into the container shows every file as executable, a checkout on Linux does not) and the
# source date, not the time of the copy
find config/includes.binary config/includes.chroot -type d -exec chmod 0755 {} +
find config/includes.binary config/includes.chroot -type f -exec chmod 0644 {} +
chmod 0755 config/includes.chroot/usr/local/sbin/esetlog-install
find config/includes.binary config/includes.chroot -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +

echo "== [4/5] live-build (downloads the live packages; several minutes)"
lb build > build.log 2>&1 || { tail -30 build.log; echo "live-build failed (full log: $LB/build.log)"; exit 1; }
ISO=$(ls -1 live-image-amd64.hybrid.iso 2>/dev/null || ls -1 ./*.iso 2>/dev/null | head -1)
[[ -n "$ISO" && -f "$ISO" ]] || { tail -30 build.log; echo "live-build did not produce an ISO (see $LB/build.log)"; exit 1; }
cd "$REPO"
OUT="out/eset-syslogger-installer-$VERSION${ANSWERS:+-unattended}.iso"; mv "$LB/$ISO" "$OUT"
# the packages of the live system and their versions, for comparing two builds
[[ ! -f "$LB/live-image-amd64.packages" ]] || cp "$LB/live-image-amd64.packages" "${OUT%.iso}.packages"
# what the medium was built from, as its BUILD-INFO says: a release publishes it next to the ISO
cp "$LB/config/includes.binary/appliance/BUILD-INFO" "${OUT%.iso}.build-info"
# the components of the medium as CycloneDX (scripts/sbom.py): from those two files only, so a rebuild gives the same
[[ ! -f "${OUT%.iso}.packages" ]] || python3 scripts/sbom.py installer "$VERSION" "${OUT%.iso}.packages" "${OUT%.iso}.build-info" > "${OUT%.iso}.cdx.json"
rm -rf --one-file-system "$LB"
echo "== [5/5] done: $OUT ($(du -h "$OUT" | cut -f1)), Wazuh agent $WAZUH_VERSION"
( cd out && sha256sum "$(basename "$OUT")" > "$(basename "$OUT").sha256" )
cat "out/$(basename "$OUT").sha256"
( cd out && sha256sum "eset-syslogger-update-$VERSION.tar.xz" > "eset-syslogger-update-$VERSION.tar.xz.sha256" )
echo "upgrade package (unsigned; installer/sign-update.sh signs it): out/eset-syslogger-update-$VERSION.tar.xz"
[[ -z "$ANSWERS" ]] || echo "NOTE: this ISO holds the answers file with its passwords: do not publish or share it."
