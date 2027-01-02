#!/usr/bin/env bash
# build.sh - builds the appliance disk images and the cloud-init seed (Linux or WSL)
#   ./build.sh              full build
#   ./build.sh --seed-only  PKI and seed only (reuses an existing disk image, e.g. after a change of config.env)
#   ./build.sh --check      checks tools and config.env, builds nothing
#
# Needs qemu-img, xorriso or genisoimage, openssl, sha512sum, sha256sum, curl, python3, tar; mkpasswd (package whois)
# for yescrypt password hashes, SHA-512 crypt without it.
# Output in out/:
#   eset-syslogger.vhdx/.qcow2/.vmdk/.raw  the generic Debian 13 disk grown to DISK_SIZE, NO configuration inside
#   seed.iso                               NoCloud seed with the whole configuration and TLS material (SECRET)
#   ca.pem                                 root CA to paste into the ESET console
#   vm.env, build-info.txt, SHA256SUMS
set -euo pipefail
umask 077                                                       # everything it writes is private (keys, seed, images)
cd "$(dirname "$0")"
VERSION="$(cat VERSION 2>/dev/null || echo 0.0.0)"
MODE="${1:-full}"
case "$MODE" in full|--seed-only|--check) ;; *) echo "usage: $0 [--seed-only|--check]"; exit 1 ;; esac
[[ -f config.env ]] || { echo "config.env not found (copy config.env.example and edit it)"; exit 1; }
# config.env is read by the shell (quotes and comments as in the example) and exported for the seed generator
set -a
# shellcheck disable=SC1091
source config.env
set +a

need(){ command -v "$1" >/dev/null || { echo "missing tool: $1"; exit 1; }; }
for t in openssl sha512sum sha256sum curl python3 tar; do need "$t"; done
[[ "$MODE" == "--seed-only" ]] || need qemu-img
if command -v xorriso >/dev/null; then MKISO="xorriso -as mkisofs"; elif command -v genisoimage >/dev/null; then MKISO="genisoimage"; else echo "missing tool: xorriso or genisoimage"; exit 1; fi

# --- configuration sanity -------------------------------------------------------------------
err=0; warn(){ echo "config: $*"; err=1; }
is_ip(){ [[ "$1" =~ ^(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}$ ]]; }
is_cidr(){ [[ "$1" =~ ^([0-9.]+)/([0-9]{1,2})$ ]] || return 1; local a="${BASH_REMATCH[1]}" p="${BASH_REMATCH[2]}"; is_ip "$a" && (( p >= 8 && p <= 30 )); }   # is_ip resets BASH_REMATCH
is_ip_list(){ local d; for d in $1; do is_ip "$d" || return 1; done; }
[[ "${FQDN:-}" == "syslog.example.com" || -z "${FQDN:-}" ]] && warn "FQDN is still the example value"
[[ -z "${WAZUH_MANAGER:-}" ]] && warn "WAZUH_MANAGER is empty"
[[ -n "${WAZUH_MANAGER:-}" ]] && ! is_ip_list "$WAZUH_MANAGER" && warn "WAZUH_MANAGER must be one IPv4 address, or several separated by spaces (the nodes of one Wazuh cluster)"
[[ -z "${WAZUH_ENROLL_PASSWORD:-}" ]] && warn "WAZUH_ENROLL_PASSWORD is empty: the appliance only enrolls into a manager whose authd requires a password"
[[ -n "${WAZUH_ENROLL_PASSWORD:-}" && ${#WAZUH_ENROLL_PASSWORD} -lt 8 ]] && warn "WAZUH_ENROLL_PASSWORD is shorter than 8 characters"
[[ -z "${ESET_SYSLOG_SOURCES:-}${ECOS_SOURCES:-}" ]] && warn "ESET_SYSLOG_SOURCES and ECOS_SOURCES are both empty: no ESET cloud service could send"
[[ -n "${ESET_SYSLOG_SOURCES:-}" ]] && ! is_ip_list "$ESET_SYSLOG_SOURCES" && warn "ESET_SYSLOG_SOURCES must be IPv4 addresses separated by spaces"
[[ -n "${ECOS_SOURCES:-}" ]] && ! is_ip_list "$ECOS_SOURCES" && warn "ECOS_SOURCES must be IPv4 addresses separated by spaces"
is_ip_list "${TEST_SOURCES:-}" || warn "TEST_SOURCES must be IPv4 addresses separated by spaces"
is_ip_list "${DNS_SERVERS:-}" || warn "DNS_SERVERS must be IPv4 addresses"; [[ -n "${DNS_SERVERS:-}" ]] || warn "DNS_SERVERS is empty"
is_ip_list "${NTP_SERVERS:-}" || warn "NTP_SERVERS must be IPv4 addresses"
[[ "${WAN_MODE:-static}" == "static" ]] || warn "WAN_MODE=$WAN_MODE is not supported: both interfaces use static addresses"
if [[ -z "${WAN_ADDR:-}" || -z "${WAN_GW:-}" ]]; then warn "WAN_ADDR and WAN_GW are required (static addressing)"
else is_cidr "$WAN_ADDR" || warn "WAN_ADDR must be address/prefix (prefix 8-30)"; is_ip "$WAN_GW" || warn "WAN_GW is not an IPv4 address"; fi
if [[ -z "${LAN_ADDR:-}" ]]; then warn "LAN_ADDR is empty"; else is_cidr "$LAN_ADDR" || warn "LAN_ADDR must be address/prefix (prefix 8-30)"; fi
[[ -z "${LAN_GW:-}" ]] || is_ip "$LAN_GW" || warn "LAN_GW is not an IPv4 address"
# Wazuh nodes outside the LAN subnet are reached through LAN_GW (one host route per node)
ip2int(){ local IFS=.; set -- $1; echo $(( ($1 << 24) | ($2 << 16) | ($3 << 8) | $4 )); }
in_prefix(){ local m; m=$(( (0xFFFFFFFF << (32 - ${2#*/})) & 0xFFFFFFFF )); (( ( $(ip2int "$1") & m ) == ( $(ip2int "${2%/*}") & m ) )); }
OFF_LAN_NODES=""
if [[ -n "${WAZUH_MANAGER:-}" && -n "${LAN_ADDR:-}" ]] && is_ip_list "$WAZUH_MANAGER" && is_cidr "$LAN_ADDR"; then
  for n in $WAZUH_MANAGER; do in_prefix "$n" "$LAN_ADDR" || OFF_LAN_NODES+="$n "; done
  # the appliance's rules for a node list (at most five, none twice, none in the WAN subnet ...)
  # shellcheck source=rootfs/usr/local/lib/esetlog/nodes.sh
  . rootfs/usr/local/lib/esetlog/nodes.sh
  why=$(nodes_check "$WAZUH_MANAGER" "$LAN_ADDR" "$(is_cidr "${WAN_ADDR:-}" && echo "$WAN_ADDR")") || warn "WAZUH_MANAGER: $why"
  [[ -z "$OFF_LAN_NODES" || -n "${LAN_GW:-}" ]] || warn "LAN_GW is required: the Wazuh node(s) ${OFF_LAN_NODES% } lie outside the LAN subnet of $LAN_ADDR"
  [[ -z "${LAN_GW:-}" ]] || ! is_ip "$LAN_GW" || { in_prefix "$LAN_GW" "$LAN_ADDR" && [[ "$LAN_GW" != "${LAN_ADDR%/*}" ]]; } || warn "LAN_GW must be another address inside the LAN subnet of $LAN_ADDR"
fi
export OFF_LAN_NODES
[[ -z "${CERT_IP_SAN:-}" ]] || is_ip "$CERT_IP_SAN" || warn "CERT_IP_SAN is not an IPv4 address"
[[ "${CA_DAYS:-3650}" =~ ^[0-9]+$ && "${CERT_DAYS:-730}" =~ ^[0-9]+$ ]] || warn "CA_DAYS and CERT_DAYS must be numbers of days"
[[ "${RETENTION_DAYS:-7}" =~ ^([7-9]|1[0-4])$ ]] || warn "RETENTION_DAYS must be 7 to 14"
[[ "${UPDATE_HOUR:-4}" =~ ^([0-9]|1[0-9]|2[0-3])$ ]] || warn "UPDATE_HOUR must be 0 to 23"
[[ "${EVENTS_MAX_MB:-4096}" =~ ^[0-9]+$ && "${DISK_HIGHWATER:-80}" =~ ^[0-9]+$ ]] || warn "EVENTS_MAX_MB and DISK_HIGHWATER must be numbers"
[[ "${AUTO_REBOOT:-yes}" =~ ^(yes|no)$ ]] || warn "AUTO_REBOOT must be yes or no"
# the appliance takes auto or off (empty: auto): with another value a pair refuses every shared setting of the node
[[ "${DELIVERY_GUARD:-auto}" =~ ^(auto|off)$ ]] || warn "DELIVERY_GUARD must be auto or off"
# APT_MIRRORS go into apt's mirror lists (first boot and updates): host names only, the main and the security mirror
for m in ${APT_MIRRORS:-}; do [[ "$m" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]] || warn "APT_MIRRORS: $m is not a host name"; done
(( $(wc -w <<<"${APT_MIRRORS:-}") <= 2 )) || warn "APT_MIRRORS takes two names: the Debian mirror and the security mirror"
[[ "${WAZUH_AGENT_NAME:-eset-syslogger}" =~ ^[A-Za-z0-9._-]{1,128}$ && "${WAZUH_AGENT_GROUP:-eset-syslogger}" =~ ^[A-Za-z0-9._-]{1,128}$ ]] || warn "WAZUH_AGENT_NAME and WAZUH_AGENT_GROUP: letters, digits, dots, hyphens and underscores only"
for f in ${OUTPUT_FORMATS:-vhdx qcow2}; do case "$f" in vhdx|qcow2|vmdk|raw) ;; *) warn "unknown entry in OUTPUT_FORMATS: $f (vhdx qcow2 vmdk raw)" ;; esac; done
[[ "${DISK_SIZE:-15G}" =~ ^[0-9]+[GM]$ ]] || warn "DISK_SIZE must be like 15G"
if [[ -n "${SSH_ALLOWED_FROM:-}" && -z "${SSH_ADMIN_PUBKEY:-}" ]]; then echo "note: SSH_ALLOWED_FROM set without SSH_ADMIN_PUBKEY: the administrator logs in with the account password until a key is added (ssh-copy-id, then esetlog ssh-keys-only)"; fi
[[ -z "${SSH_ADMIN_PUBKEY:-}" ]] || [[ "$SSH_ADMIN_PUBKEY" =~ ^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256|sk-ssh-ed25519@openssh.com)\ [A-Za-z0-9+/=]+ ]] || warn "SSH_ADMIN_PUBKEY does not look like an OpenSSH public key"
[[ -n "${WAZUH_MANAGER_CA:-}" && ! -f "${WAZUH_MANAGER_CA}" ]] && warn "WAZUH_MANAGER_CA file not found: $WAZUH_MANAGER_CA"
[[ -n "${WAZUH_VERSION:-}" ]] && echo "note: WAZUH_VERSION in config.env has no effect: WAZUH_AGENT_VERSION chooses the agent (latest, or a version such as 4.12.0)"
WAZUH_AGENT_VERSION="${WAZUH_AGENT_VERSION:-latest}"
[[ "$WAZUH_AGENT_VERSION" == latest || "$WAZUH_AGENT_VERSION" =~ ^4\.[0-9]+\.[0-9]+(-[0-9]+)?$ ]] || warn "WAZUH_AGENT_VERSION: latest, or a Wazuh 4 version such as 4.12.0"
ADMIN_USER="${ADMIN_USER:-admin}"
if [[ ! "$ADMIN_USER" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]]; then warn "invalid ADMIN_USER (lower-case letters, digits, hyphen, underscore)"; else
  case "$ADMIN_USER" in root|esetlog|wazuh|ossec|debian|daemon|bin|sys|sync|games|man|lp|mail|news|uucp|proxy|www-data|backup|list|irc|nobody|_apt|sshd|messagebus|systemd-network|systemd-resolve|systemd-timesync|tss|polkitd|_chrony|yes|no|on|off|true|false|null|adm|tty|disk|kmem|dialout|fax|voice|cdrom|floppy|tape|sudo|audio|dip|operator|src|shadow|utmp|video|sasl|plugdev|staff|users|nogroup|systemd-journal|crontab|input|sgx|kvm|render|netdev|_ssh|sugroup) warn "ADMIN_USER $ADMIN_USER is the name of a system account or group, or a YAML keyword" ;; esac; fi
[[ -z "${ADMIN_PASSWORD:-}" || ( ${#ADMIN_PASSWORD} -ge 14 && "$ADMIN_PASSWORD" =~ [a-z] && "$ADMIN_PASSWORD" =~ [A-Z] && "$ADMIN_PASSWORD" =~ [0-9] && "$ADMIN_PASSWORD" =~ [^A-Za-z0-9] ) ]] ||
  warn "ADMIN_PASSWORD needs 14 characters or more, with a lower-case and an upper-case letter, a digit and another character"
[[ $err = 1 ]] && exit 1
[[ "$MODE" == "--check" ]] && { echo "tools and config.env OK"; exit 0; }

BUILD_ID="$(date -u +%Y%m%d-%H%M%S)"
IMG_URL="${DEBIAN_IMAGE_URL:-https://cloud.debian.org/images/cloud/trixie/latest/debian-13-generic-amd64.qcow2}"
IMG="$(basename "$IMG_URL")"; SUMS_URL="$(dirname "$IMG_URL")/SHA512SUMS"
DISK_SIZE="${DISK_SIZE:-15G}"; FORMATS="${OUTPUT_FORMATS:-vhdx qcow2}"
# FQDN may be the bare public IPv4 when there is no DNS name: the host is then called eset-syslogger
if [[ "$FQDN" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then HOSTNAME_SHORT="eset-syslogger"; SEED_FQDN="eset-syslogger"
else HOSTNAME_SHORT="${FQDN%%.*}"; SEED_FQDN="$FQDN"; fi
mkdir -p out cache work pki

echo "== [1/7] stable MAC addresses (interface matching in cloud-init and systemd-networkd)"
genmac(){ printf '02:%s' "$(od -An -N5 -tx1 /dev/urandom | tr -d ' \n' | sed 's/\(..\)/\1:/g; s/:$//')"; }
if [[ -z "${WAN_MAC:-}" ]]; then WAN_MAC="$(genmac)"; sed -i "s|^WAN_MAC=.*|WAN_MAC=\"$WAN_MAC\"|" config.env; fi
if [[ -z "${LAN_MAC:-}" ]]; then LAN_MAC="$(genmac)"; sed -i "s|^LAN_MAC=.*|LAN_MAC=\"$LAN_MAC\"|" config.env; fi
export WAN_MAC LAN_MAC
echo "   WAN $WAN_MAC   LAN $LAN_MAC (saved in config.env)"

echo "== [2/7] PKI (private root CA + server certificate for $FQDN)"
scripts/make-ca.sh "$FQDN" "${CA_DAYS:-3650}" "${CERT_DAYS:-730}" "${CERT_IP_SAN:-}" > work/make-ca.log 2>&1 || { cat work/make-ca.log; echo "PKI generation failed"; exit 1; }
grep -E '^\[pki\]|subject=|notAfter|DNS:' work/make-ca.log || true
cp pki/out/ca.pem out/ca.pem

echo "== [3/7] administrator account (console login with sudo; root stays locked)"
# 16 random characters and one of each class the appliance requires (pwquality: 14+, every class)
if [[ -z "${ADMIN_PASSWORD:-}" ]]; then ADMIN_PASSWORD="$(openssl rand -base64 18 | tr -d '/+=' | cut -c1-16)aZ7-"; GENERATED_PW=1; else GENERATED_PW=0; fi
if command -v mkpasswd >/dev/null; then ADMIN_HASH="$(printf '%s' "$ADMIN_PASSWORD" | mkpasswd -m yescrypt --stdin)"
else echo "   note: mkpasswd (package whois) not found: SHA-512 crypt hash instead of yescrypt"; ADMIN_HASH="$(printf '%s\n' "$ADMIN_PASSWORD" | openssl passwd -6 -stdin)"; fi
[[ "$ADMIN_HASH" == \$* ]] || { echo "password hashing failed"; exit 1; }
export ADMIN_HASH ADMIN_USER

echo "== [4/7] appliance payload and cloud-init seed"
STAGE="$(mktemp -d)"; trap 'rm -rf "$STAGE"' EXIT               # native filesystem: the tar keeps the permissions
cp -a rootfs/. "$STAGE/"
# a folder shared into a container can list a directory incompletely while its files change (seen with Docker
# Desktop): the copy has to match a second listing of the source
diff <(cd rootfs && find . | LC_ALL=C sort) <(cd "$STAGE" && find . | LC_ALL=C sort) >/dev/null \
  || { echo "appliance payload incomplete: the copy of rootfs/ does not match a second listing of it (did files change during the build?); build again"; exit 1; }
mkdir -p "$STAGE/etc/esetlog/tls" "$STAGE/etc/esetlog/state"
# the image's systemd-ssh-generator warns at every daemon reload of the first boot: masked from the start
mkdir -p "$STAGE/etc/systemd/system-generators"; ln -sfn /dev/null "$STAGE/etc/systemd/system-generators/systemd-ssh-generator"
# the appliance configuration: config.env without the build-only and secret values (CERT_DAYS and CERT_IP_SAN stay:
# "esetlog cert-renew" uses them)
grep -E '^[A-Z_]+=' config.env | grep -vE '^(ADMIN_PASSWORD|CA_DAYS|DISK_SIZE|DEBIAN_IMAGE_URL|DEBIAN_IMAGE_SHA512|OUTPUT_FORMATS|WAZUH_MANAGER_CA|WAZUH_VERSION|WAZUH_AGENT_VERSION|SSH_ADMIN_USER)=' > "$STAGE/etc/esetlog/config"
# the agent the first boot installs from Wazuh's repository: the version chosen, or (empty) the newest Wazuh 4 agent
# the first boot reads the chosen version as WAZUH_AGENT_VERSION (WAZUH_VERSION names the package of a medium)
case "$WAZUH_AGENT_VERSION" in latest) ;; *-*) echo "WAZUH_AGENT_VERSION=\"$WAZUH_AGENT_VERSION\"" ;; *) echo "WAZUH_AGENT_VERSION=\"$WAZUH_AGENT_VERSION-1\"" ;; esac >> "$STAGE/etc/esetlog/config"
grep -q '^ADMIN_USER=' "$STAGE/etc/esetlog/config" || echo "ADMIN_USER=\"$ADMIN_USER\"" >> "$STAGE/etc/esetlog/config"
if [[ -n "${SSH_ALLOWED_FROM:-}" && -z "${SSH_ADMIN_PUBKEY:-}" ]]; then echo "SSH_PASSWORD_LOGIN='yes'" >> "$STAGE/etc/esetlog/config"; else echo "SSH_PASSWORD_LOGIN='no'" >> "$STAGE/etc/esetlog/config"; fi
grep -q '^EVENTS_MAX_MB=' "$STAGE/etc/esetlog/config" || echo 'EVENTS_MAX_MB="4096"' >> "$STAGE/etc/esetlog/config"
echo "$VERSION" > "$STAGE/etc/esetlog/version"
cp pki/out/server.crt pki/out/server.key pki/out/ca.pem "$STAGE/etc/esetlog/tls/"
[[ -n "${WAZUH_MANAGER_CA:-}" ]] && cp "$WAZUH_MANAGER_CA" "$STAGE/etc/esetlog/wazuh-manager-ca.pem"
find "$STAGE" -type d -exec chmod 0755 {} +; find "$STAGE" -type f -exec chmod 0644 {} +
chmod 0755 "$STAGE"/usr/local/sbin/*; chmod 0700 "$STAGE/etc/esetlog" "$STAGE/etc/esetlog/tls" "$STAGE/etc/esetlog/state"
chmod 0440 "$STAGE"/etc/sudoers.d/*; chmod 0755 "$STAGE"/etc/update-motd.d/*; chmod 0640 "$STAGE"/etc/audit/rules.d/*
chmod 0600 "$STAGE/etc/esetlog/config" "$STAGE/etc/esetlog/tls/server.key" "$STAGE/etc/esetlog/nftables.nft.tpl"
tar -C "$STAGE" --owner=0 --group=0 --numeric-owner -cf work/rootfs.tar .
# the first boot takes its packages from the configured mirror, like every later update (one rule for the URLs)
# shellcheck source=rootfs/usr/local/lib/esetlog/regions.env
. rootfs/usr/local/lib/esetlog/regions.env
# the base packages of cloud-init's package stage: one list, which the first boot checks too
# shellcheck source=rootfs/usr/local/lib/esetlog/packages.sh
. rootfs/usr/local/lib/esetlog/packages.sh
export ESETLOG_BASE_PACKAGES
read -r apt_main apt_sec _ <<<"${APT_MIRRORS:-deb.debian.org security.debian.org}"
APT_PRIMARY_URL="$(apt_mirror_url "$apt_main")/debian"; APT_SECURITY_URL="$(apt_mirror_url "${apt_sec:-security.debian.org}")/debian-security"
export APT_PRIMARY_URL APT_SECURITY_URL
python3 - "$BUILD_ID" "$HOSTNAME_SHORT" "$SEED_FQDN" <<'PY'
import base64, os, sys
bid, host, seed_fqdn = sys.argv[1], sys.argv[2], sys.argv[3]
cfg = os.environ                                        # config.env as the shell read it (exported by build.sh)
rd = lambda p: open(p, encoding='utf-8').read()
wr = lambda p, s: open(p, 'w', encoding='utf-8', newline='\n').write(s)
tar_b64 = base64.b64encode(open('work/rootfs.tar', 'rb').read()).decode()
ud = rd('seed/user-data.tpl')
for k, v in {'@@BUILD_ID@@': bid, '@@HOSTNAME@@': host, '@@FQDN@@': seed_fqdn, '@@TIMEZONE@@': cfg.get('TIMEZONE') or 'UTC',
             '@@ADMIN_USER@@': cfg['ADMIN_USER'], '@@ADMIN_PASSWORD_HASH@@': cfg['ADMIN_HASH'], '@@ROOTFS_TAR_B64@@': tar_b64,
             '@@APT_PRIMARY@@': cfg['APT_PRIMARY_URL'], '@@APT_SECURITY@@': cfg['APT_SECURITY_URL'],
             '@@BASE_PACKAGES@@': ', '.join(cfg['ESETLOG_BASE_PACKAGES'].split())}.items():
    ud = ud.replace(k, v)
wr('work/user-data', ud)
wr('work/meta-data', rd('seed/meta-data.tpl').replace('@@BUILD_ID@@', bid).replace('@@HOSTNAME@@', host))
dns = ', '.join((cfg.get('DNS_SERVERS') or '1.1.1.1').split())
wan = ("    dhcp4: false\n    dhcp6: false\n    addresses: [ \"%s\" ]\n    routes:\n      - { to: default, via: %s }\n    nameservers: { addresses: [ %s ] }"
       % (cfg['WAN_ADDR'], cfg['WAN_GW'], dns))
off_lan = (cfg.get('OFF_LAN_NODES') or '').split()       # Wazuh nodes outside the LAN subnet: one host route each
lan_routes = ("    routes:\n" + "\n".join("      - { to: %s/32, via: %s }" % (n, cfg['LAN_GW']) for n in off_lan)) if (cfg.get('LAN_GW') and off_lan) else ""
nc = (rd('seed/network-config.tpl').replace('@@WAN_MAC@@', cfg['WAN_MAC']).replace('@@LAN_MAC@@', cfg['LAN_MAC'])
      .replace('@@WAN_BLOCK@@', wan).replace('@@LAN_ADDR@@', cfg['LAN_ADDR']).replace('@@LAN_ROUTES@@', lan_routes))
wr('work/network-config', nc.replace('\n\n', '\n'))
for p in ('work/user-data', 'work/meta-data', 'work/network-config'):
    if '@@' in rd(p): sys.exit("unreplaced placeholder in " + p)
print("   user-data %.1f KB (payload %d B), meta-data, network-config written" % (len(ud) / 1024, os.path.getsize('work/rootfs.tar')))
PY
# esetlog/ on the seed: used by "esetlog seed-apply" to replace the certificate on a running appliance
rm -rf work/seedroot; mkdir -p work/seedroot/esetlog/tls
cp work/user-data work/meta-data work/network-config work/seedroot/
cp "$STAGE/etc/esetlog/config" work/seedroot/esetlog/config
cp pki/out/server.crt pki/out/server.key pki/out/ca.pem work/seedroot/esetlog/tls/
rm -f out/seed.iso
$MKISO -quiet -output out/seed.iso -volid cidata -joliet -rock work/seedroot > work/mkiso.log 2>&1 || { cat work/mkiso.log; echo "seed.iso could not be created"; exit 1; }
# the seed's content holds the TLS key and the enrollment password: nothing of it stays outside the ISO
rm -rf work/rootfs.tar work/user-data work/meta-data work/network-config work/seedroot work/mkiso.log

IMG_SHA512="n/a (--seed-only)"
if [[ "$MODE" != "--seed-only" ]]; then
  echo "== [5/7] base image: $IMG"
  if [[ ! -f "cache/$IMG" ]]; then curl -fL --retry 3 -o "cache/$IMG" "$IMG_URL"; fi
  curl -fsL --retry 3 -o cache/SHA512SUMS "$SUMS_URL"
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
  echo "== [6/7] disk images ($DISK_SIZE): $FORMATS"
  cp "cache/$IMG" work/disk.qcow2
  qemu-img resize -q work/disk.qcow2 "$DISK_SIZE"
  for f in $FORMATS; do
    case "$f" in
      vhdx) qemu-img convert -q -O vhdx -o subformat=dynamic,block_size=1048576 work/disk.qcow2 out/eset-syslogger.vhdx ;;
      qcow2) qemu-img convert -q -O qcow2 -c work/disk.qcow2 out/eset-syslogger.qcow2 ;;
      vmdk) qemu-img convert -q -O vmdk -o subformat=streamOptimized work/disk.qcow2 out/eset-syslogger.vmdk ;;
      raw) qemu-img convert -q -O raw work/disk.qcow2 out/eset-syslogger.raw ;;
      *) echo "unknown format: $f"; exit 1 ;;
    esac
  done
  rm -f work/disk.qcow2
else
  echo "== [5/7] [6/7] skipped (--seed-only)"
fi

echo "== [7/7] summary"
cat > out/vm.env <<ENV
WAN_MAC=$WAN_MAC
LAN_MAC=$LAN_MAC
FQDN=$FQDN
VERSION=$VERSION
BUILD_ID=$BUILD_ID
ENV
cat > out/build-info.txt <<INFO
eset-syslogger $VERSION  build $BUILD_ID
fqdn:          $FQDN
base image:    $IMG
image sha512:  $IMG_SHA512
MAC:           WAN $WAN_MAC   LAN $LAN_MAC
server cert:   $(openssl x509 -in pki/out/server-only.crt -noout -enddate)
CA sha256:     $(openssl x509 -in pki/out/ca.pem -noout -fingerprint -sha256 | cut -d= -f2)
ESET PROTECT:  ${ESET_SYSLOG_SOURCES:-not used}
ECOS:          ${ECOS_SOURCES:-not used}
Wazuh nodes:   $WAZUH_MANAGER (agent ${WAZUH_AGENT_NAME:-eset-syslogger}, group ${WAZUH_AGENT_GROUP:-eset-syslogger})
retention:     ${RETENTION_DAYS:-7} days, event store cap ${EVENTS_MAX_MB:-4096} MB, disk high-water ${DISK_HIGHWATER:-80}%
administrator: $ADMIN_USER (console, sudo); root locked
INFO
( cd out && rm -f SHA256SUMS && find . -maxdepth 1 -type f -exec sha256sum {} + | sed 's|  \./|  |' | sort -k2 > SHA256SUMS )
cat out/build-info.txt
echo
echo "files in out/: $(ls out | tr '\n' ' ')"
echo "seed.iso CONTAINS the TLS private key, the enrollment password and the administrator password hash: detach it after the first boot and delete copies."
echo "pki/ca/ca.key is the root CA key: move it to offline storage."
[[ $GENERATED_PW = 1 ]] && { echo; echo "ADMINISTRATOR PASSWORD for $ADMIN_USER (console; shown only now): $ADMIN_PASSWORD"; }
exit 0
