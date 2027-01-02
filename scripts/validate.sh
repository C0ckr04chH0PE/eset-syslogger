#!/usr/bin/env bash
# validate.sh - offline checks of the repository, no VM needed (Linux or WSL)
#   scripts/validate.sh                        every check
#   scripts/validate.sh --release-key <file>   only the check of the keys appliances trust for upgrade packages, on
#                                              that file (.github/workflows/checks.yml: a test key behind the release
#                                              keys is refused)
# Needs dash, bash, nft, rsyslogd with rsyslog-openssl, systemd-analyze and openssl; shellcheck, gpg and python3
# (scripts/check-rules.py) are optional.
# scripts/build-in-docker.sh and installer/build-iso.sh run it in a container that has them all.
set -uo pipefail
KEYFILE=""
case "${1:-}" in
  "") ;;
  --release-key) [[ $# -eq 2 && -n "$2" ]] || { echo "usage: scripts/validate.sh [--release-key <file>]"; exit 2; }
    case "$2" in /*) KEYFILE=$2 ;; *) KEYFILE=$PWD/$2 ;; esac ;;   # named from where it was called
  *) echo "usage: scripts/validate.sh [--release-key <file>]"; exit 2 ;;
esac
cd "$(dirname "$0")/.." || exit 1
rc=0; ok(){ echo "OK   $*"; }; fail(){ echo "FAIL $*"; rc=1; }
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
in_container(){ [[ -f /.dockerenv ]] || grep -qE 'docker|containerd|lxc' /proc/1/cgroup 2>/dev/null; }
# the one public key appliances trust for upgrade packages; a test key only in a test build (ESETLOG_TEST_BUILD=1):
# an ISO with it would run any package signed with that key
release_key_check(){ # release_key_check <file>: the file holds OpenPGP public keys, none of them a test key
  local K=$1 uid
  if [[ ! -s "$K" ]]; then fail "missing $K (public key that signs upgrade packages)"
  elif command -v gpg >/dev/null; then
    # the user IDs of every key in the file, on one line: a test key after a release key is found too
    uid=$(gpg --show-keys --with-colons "$K" 2>/dev/null |
      awk -F: '$1 == "uid" {u = u (u == "" ? "" : ", ") $10} END {print u}')
    if [[ -z "$uid" ]]; then fail "$K holds no OpenPGP public key"
    elif [[ "$uid" == *TEST* && "${ESETLOG_TEST_BUILD:-}" == 1 ]]; then
      echo "NOTE $K is a test key ($uid): a test build (ESETLOG_TEST_BUILD=1)"
    elif [[ "$uid" == *TEST* ]]; then
      fail "$K is a test key ($uid): put the release key there (RELEASING.md)," \
        "or set ESETLOG_TEST_BUILD=1 for a test build"
    else ok "release key: $uid"; fi
  else echo "SKIP release key check (gpg not installed)"; fi
}
if [[ -n "$KEYFILE" ]]; then release_key_check "$KEYFILE"; exit $rc; fi

echo "== shell syntax"
SH_FILES=(rootfs/usr/local/sbin/* rootfs/usr/local/lib/esetlog/*.sh rootfs/usr/local/lib/esetlog/*/*.sh rootfs/etc/update-motd.d/* rootfs/etc/profile.d/*.sh scripts/*.sh tests/*.sh tests/agent-start/*.sh tests/rules/*.sh tests/receiver/*.sh tests/agent-contract/*.sh tests/cli/*.sh tests/decide/*.sh tests/rates/*.sh tests/seen/*.sh tests/seal/*.sh tests/ha/*.sh tests/vm/*.sh tests/load/*.sh build.sh deploy/proxmox/*.sh wazuh/*.sh installer/esetlog-install installer/build-iso.sh installer/update-apply.sh installer/sign-update.sh installer/sign-release.sh)
for f in "${SH_FILES[@]}"; do
  [[ -f "$f" ]] || { fail "not a file: $f (a pattern of the list matched nothing: is the source tree complete?)"; continue; }
  if head -1 "$f" | grep -q bash; then bash -n "$f" && ok "bash $f" || fail "$f"; else dash -n "$f" && ok "sh   $f" || fail "$f"; fi
done
if command -v shellcheck >/dev/null; then shellcheck -S warning "${SH_FILES[@]}" && ok "shellcheck" || fail "shellcheck"; else echo "SKIP shellcheck (not installed)"; fi
release_key_check rootfs/usr/local/lib/esetlog/release-key.pgp
# text files only (-I): the shipped repository key is a binary keyring
grep -rlI $'\r' rootfs scripts tests build.sh seed installer deploy/proxmox wazuh docs README.md config.env.example 2>/dev/null && fail "CRLF line endings found" || ok "no CRLF"
grep -rlI $'\xEF\xBB\xBF' rootfs scripts tests build.sh seed installer deploy wazuh docs 2>/dev/null && fail "UTF-8 BOM found" || ok "no BOM"

echo "== templates"
# every placeholder of the seed templates must be one build.sh replaces
known='BUILD_ID|HOSTNAME|FQDN|TIMEZONE|ADMIN_USER|ADMIN_PASSWORD_HASH|ROOTFS_TAR_B64|WAN_MAC|LAN_MAC|WAN_BLOCK|LAN_ADDR|LAN_ROUTES|APT_PRIMARY|APT_SECURITY|BASE_PACKAGES'
unk=$(grep -ohE '@@[A-Z_]+@@' seed/*.tpl | sort -u | grep -vE "^@@($known)@@$" || true)
[[ -z "$unk" ]] && ok "seed template placeholders" || fail "placeholders without a value in build.sh: $(echo "$unk" | tr '\n' ' ')"
# the first start takes its packages from the configured mirror: both seeds name it, with one rule for the URLs
got=$(dash -c '. rootfs/usr/local/lib/esetlog/regions.env; apt_mirror_url deb.debian.org; echo; apt_mirror_url security.debian.org; echo; apt_mirror_url ftp.pl.debian.org')
[[ "$got" == $'https://deb.debian.org\nhttps://security.debian.org\nhttp://ftp.pl.debian.org' ]] && ok "mirror helper: URL of a mirror name" || fail "mirror helper: apt_mirror_url printed '$got'"
# the base packages of cloud-init's package stage: both seeds take the one list the first boot checks (packages.sh)
grep -qxF 'packages: [ @@BASE_PACKAGES@@ ]' seed/user-data.tpl && grep -qxF 'packages: [ ${ESETLOG_BASE_PACKAGES// /, } ]' installer/esetlog-install &&
  grep -q '^\. "\$LIB/packages.sh"' installer/esetlog-install && grep -q 'regions.env pki.sh addr.sh packages.sh' installer/build-iso.sh &&
  ok "both seeds take the base packages from packages.sh" || fail "a seed names its own list of base packages (seed/user-data.tpl, installer/esetlog-install: packages.sh)"
for f in seed/user-data.tpl installer/esetlog-install; do
  [[ $(grep -cE '^  (primary|security):$' "$f") == 2 ]] && grep -q '^  generate_mirrorlists: true$' "$f" && ok "first start uses the configured mirror: $f" || fail "$f: the cloud-init seed does not name the configured mirror (apt: primary, security)"
done
nft_render(){ # nft_render <out> <ha: yes|no>: template as esetlog-render fills it, RFC 5737 documentation addresses
  local daddr="" hain="# (no HA pair)" haout="# (no HA pair)" dnsu='"root", "systemd-resolve"' edrout="# (no ESET products on the appliance)"
  if [[ "$2" == yes ]]; then
    daddr="ip daddr 192.0.2.12 "
    hain='iifname $LAN ip saddr 198.51.100.12 tcp dport { 6515, 6516 } ct state new counter accept comment "HA pair: channel and pairing"; iifname $LAN ip saddr 198.51.100.12 ip protocol 112 accept comment "HA pair: VRRP"'
    haout='oifname $LAN ip daddr 198.51.100.12 tcp dport { 6515, 6516 } meta skuid "root" counter accept comment "HA pair: channel and pairing"; oifname $LAN ip daddr 198.51.100.12 ip protocol 112 accept comment "HA pair: VRRP"'
    dnsu='"root", "systemd-resolve", "dnsmasq"'
    edrout='oifname $WAN ip daddr @eset_out tcp dport { 80, 443, 444, 8093, 8883, 53535 } counter accept comment "ESET products on the appliance"; oifname $WAN ip daddr @eset_out udp dport 53535 counter accept comment "ESET LiveGrid"'
  fi
  sed -e 's|@@ESET_SYSLOG_SOURCES@@|192.0.2.5, 192.0.2.6|' -e 's|@@DNS_SERVERS@@|192.0.2.53|' -e 's|@@WAZUH_MANAGER@@|198.51.100.5, 198.51.100.6|' \
      -e 's|@@NTP_ELEMENTS@@|elements = { 192.0.2.123 }|' \
      -e 's|@@SSH_ELEMENTS@@|elements = { 198.51.100.0/24 }|' -e 's|@@SSH_RULE@@|iifname $LAN ip saddr @ssh_src tcp dport 22 ct state new limit rate 10/minute counter accept|' \
      -e "s|@@ESET_DADDR@@|$daddr|" -e "s|@@HA_IN@@|$hain|" -e "s|@@HA_OUT@@|$haout|" -e "s|@@DNS_USERS@@|$dnsu|g" -e "s|@@EDR_OUT@@|$edrout|" \
      rootfs/etc/esetlog/nftables.nft.tpl > "$1"
}
nft_render "$T/nft.conf" no; nft_render "$T/nft-ha.conf" yes
grep -q '@@' "$T/nft.conf" "$T/nft-ha.conf" && fail "nftables template: placeholder without a value ($(grep -ohE '@@[A-Z_]+@@' "$T/nft.conf" "$T/nft-ha.conf" | sort -u | tr '\n' ' '))" || ok "nftables template placeholders"
for v in ESET_DADDR HA_IN HA_OUT DNS_USERS EDR_OUT; do grep -q "@@$v@@" rootfs/usr/local/sbin/esetlog-render || fail "esetlog-render does not fill @@$v@@"; done
# the agent configuration rendered as esetlog-firstboot does: the template's <server> block is replaced by one block
# per Wazuh node (nodes.sh), in the order of the list, and no placeholder is left
sed -e 's|@@WAZUH_AGENT_NAME@@|eset-syslogger|g' -e 's|@@WAZUH_AGENT_GROUP@@|eset-syslogger|g' -e 's|@@WAZUH_MANAGER_CA_LINE@@||g' rootfs/etc/esetlog/ossec.conf.tpl > "$T/ossec.conf"
if dash -c '. rootfs/usr/local/lib/esetlog/nodes.sh && agent_set_servers "$1" "198.51.100.5 198.51.100.6 198.51.100.7"' sh "$T/ossec.conf"; then
  got=$(grep -o '<address>[^<]*</address>' "$T/ossec.conf" | tr '\n' ' ')
  [[ "$got" == "<address>198.51.100.5</address> <address>198.51.100.6</address> <address>198.51.100.7</address> " ]] && ok "agent configuration: one <server> block per node, in order" || fail "agent configuration: server blocks are '$got'"
  got=$(dash -c '. rootfs/usr/local/lib/esetlog/nodes.sh && agent_conf_nodes "$1"' sh "$T/ossec.conf")
  [[ "$got" == "198.51.100.5 198.51.100.6 198.51.100.7" ]] && ok "node helpers: nodes read back from the agent configuration" || fail "node helpers: agent_conf_nodes printed '$got'"
  grep -q '@@' "$T/ossec.conf" && fail "agent configuration: placeholder without a value ($(grep -oE '@@[A-Z_]+@@' "$T/ossec.conf" | sort -u | tr '\n' ' '))" || ok "agent configuration placeholders"
  grep -q '<manager_address>' "$T/ossec.conf" && fail "agent configuration: a fixed enrollment address would bypass the node list" || ok "agent configuration: enrollment follows the node list"
  [[ $(grep -cE '^[[:space:]]*<server>[[:space:]]*$' "$T/ossec.conf") == 3 && $(grep -cE '^[[:space:]]*</server>[[:space:]]*$' "$T/ossec.conf") == 3 ]] && ok "agent configuration: balanced <server> blocks" || fail "agent configuration: unbalanced <server> blocks"
  [[ $(grep -cE '^[[:space:]]*<max_retries>[1-9][0-9]*</max_retries>[[:space:]]*$' "$T/ossec.conf") == 3 && $(grep -cE '^[[:space:]]*<retry_interval>[1-9][0-9]*</retry_interval>[[:space:]]*$' "$T/ossec.conf") == 3 ]] \
    && ok "agent configuration: retry settings in every <server> block" || fail "agent configuration: a <server> block lacks max_retries or retry_interval"
else fail "agent configuration: agent_set_servers failed on the template"; fi
# the node helpers on addresses: inside and outside a LAN prefix
out=$(dash -c '. rootfs/usr/local/lib/esetlog/nodes.sh && nodes_off_lan "10.10.20.5 10.10.21.5 10.10.20.200 192.0.2.9" 10.10.20.10/24')
[[ "$out" == "10.10.21.5 192.0.2.9 " ]] && ok "node helpers: nodes outside the LAN prefix" || fail "node helpers: nodes_off_lan printed '$out'"
# the rules of a node list (the installer's): accepted lists, and one refusal of each kind
nck(){ dash -uc '. rootfs/usr/local/lib/esetlog/nodes.sh; nodes_check "$@"' sh "$@" >/dev/null; }
bad=""
nck "10.10.20.5" 10.10.20.10/24 192.0.2.10/24 || bad+="single "
nck "10.10.20.5 10.10.20.6 10.10.20.7 10.10.20.8 10.99.0.9" 10.10.20.10/24 192.0.2.10/24 || bad+="five "
nck "10.10.20.5" 10.10.20.10/24 || bad+="no-wan "
nck "10.10.20.5 10.10.20.6 10.10.20.7 10.10.20.8 10.10.20.9 10.10.20.11" 10.10.20.10/24 192.0.2.10/24 && bad+="six "
nck "10.10.20.5 10.10.20.5" 10.10.20.10/24 192.0.2.10/24 && bad+="twice "
nck "10.10.20.10" 10.10.20.10/24 192.0.2.10/24 && bad+="own-lan "
nck "192.0.2.10" 10.10.20.10/24 192.0.2.10/24 && bad+="own-wan "
nck "192.0.2.77" 10.10.20.10/24 192.0.2.10/24 && bad+="wan-subnet "
nck "10.10.20.255" 10.10.20.10/24 192.0.2.10/24 && bad+="broadcast "
nck "10.10.20.0" 10.10.20.10/24 192.0.2.10/24 && bad+="network "
nck "" 10.10.20.10/24 192.0.2.10/24 && bad+="empty "
[[ -z "$bad" ]] && ok "node helpers: rules of a node list" || fail "node helpers: nodes_check wrong for: $bad"
# the start order of the agent: nodes that answer first, the configured order kept inside both groups
out=$(dash -c '. rootfs/usr/local/lib/esetlog/nodes.sh; node_answers(){ [ "$1" != 10.10.20.5 ] && [ "$1" != 10.10.20.7 ]; }; nodes_live_first "10.10.20.5 10.10.20.6 10.10.20.7 10.10.20.8"')
[[ "$out" == "10.10.20.6 10.10.20.8 10.10.20.5 10.10.20.7" ]] && ok "node helpers: nodes that answer go first" || fail "node helpers: nodes_live_first printed '$out'"
dash -c '. rootfs/usr/local/lib/esetlog/nodes.sh; nodes_same_set "10.10.20.5 10.10.20.6" "10.10.20.6 10.10.20.5" && ! nodes_same_set "10.10.20.5 10.10.20.6" "10.10.20.5" && ! nodes_same_set "10.10.20.5" "10.10.20.6"' \
  && ok "node helpers: same set of nodes" || fail "node helpers: nodes_same_set"
# address lists (addr.sh): an entry that lies inside another one is a conflict, the same entry twice is none. esetlog
# refuses exactly the lists the firewall refuses: where nft is installed, it has to agree case by case
acbad=0; acn=0
while IFS='|' read -r list want; do
  acn=$((acn + 1))
  got=$(dash -c '. rootfs/usr/local/lib/esetlog/addr.sh; addr_conflict "$1"' sh "$list") || got=none
  [[ "$got" == "$want" ]] || { fail "address lists: '$list' gave '$got', expected '$want'"; acbad=1; }
  if command -v nft >/dev/null; then
    printf 'table inet t {\n  set s { type ipv4_addr; flags interval; elements = { %s } }\n}\n' "${list// /, }" > "$T/ac.nft"
    if nft -c -f "$T/ac.nft" 2>/dev/null; then nf=none; else nf=refused; fi
    [[ ( "$want" == none && "$nf" == none ) || ( "$want" != none && "$nf" == refused ) ]] \
      || { fail "address lists: '$list' is '$want' for esetlog, and nft says $nf"; acbad=1; }
  fi
done <<'CASES'
192.0.2.1 192.0.2.1|none
192.0.2.1 192.0.2.2|none
192.0.2.0/24 192.0.2.0/24|none
192.0.2.0/24 192.0.2.7/24|none
192.0.2.1/32 192.0.2.1|none
192.0.2.0/25 192.0.2.128/25|none
192.0.2.0/24 192.0.3.0/24 198.51.100.7|none
192.0.2.0/24 192.0.2.5|192.0.2.5 lies in 192.0.2.0/24
192.0.2.5 192.0.2.0/24|192.0.2.5 lies in 192.0.2.0/24
192.0.2.0/24 192.0.2.128/25|192.0.2.128/25 lies in 192.0.2.0/24
192.0.2.0/23 192.0.3.9|192.0.3.9 lies in 192.0.2.0/23
198.51.100.7 192.0.2.0/24 10.0.0.0/8 10.20.30.40|10.20.30.40 lies in 10.0.0.0/8
CASES
[[ "$acbad" == 0 ]] && ok "address lists: $acn cases, an entry inside another one is found$(command -v nft >/dev/null && echo ', as nft sees it')"

echo "== nftables ruleset"
if command -v nft >/dev/null; then
  # the egress rules name the appliance's system users and nft resolves them while parsing; they are created only
  # inside a container, never on a developer's machine
  missing=""; for u in systemd-resolve _chrony _apt dnsmasq; do id "$u" >/dev/null 2>&1 || missing="$missing $u"; done
  if [[ -n "$missing" ]] && in_container; then for u in $missing; do useradd -r -s /usr/sbin/nologin "$u" 2>/dev/null || true; done; missing=""; fi
  if [[ -n "$missing" ]]; then echo "SKIP nft -c (system users$missing missing; run scripts/build-in-docker.sh for the full check)"
  else
    for f in nft.conf nft-ha.conf; do
      out=$(nft -c -f "$T/$f" 2>&1); st=$?
      if [[ $st -eq 0 ]]; then ok "nft -c ($f)"; elif grep -q 'Operation not permitted' <<<"$out"; then echo "SKIP nft -c (needs CAP_NET_ADMIN; run as root or with --cap-add NET_ADMIN)"; else fail "nft -c ($f)"; echo "$out"; fi
    done
  fi
else echo "SKIP nft (not installed)"; fi

echo "== rsyslog configuration"
if command -v rsyslogd >/dev/null; then
  mkdir -p "$T/tls" "$T/spool" "$T/eset" "$T/esetlog"; openssl req -x509 -newkey rsa:2048 -nodes -keyout "$T/tls/server.key" -out "$T/tls/server.crt" -subj "/CN=test" -days 1 >/dev/null 2>&1
  cp "$T/tls/server.crt" "$T/tls/ca.pem"
  sed -e "s|/etc/esetlog/tls/|$T/tls/|g" -e "s|/var/log/eset/|$T/eset/|g" -e "s|/var/log/esetlog/|$T/esetlog/|g" -e "s|/var/spool/rsyslog|$T/spool|" \
      -e 's|fileGroup="esetlog"|fileGroup="root"|g; s|dirGroup="esetlog"|dirGroup="root"|g; s|fileOwner="esetlog"|fileOwner="root"|g; s|dirOwner="esetlog"|dirOwner="root"|g' \
      -e "s|/etc/esetlog/rsyslog-tenant.conf|$T/tenant.conf|" -e '/imuxsock\|imklog/d' rootfs/etc/rsyslog.conf > "$T/rsyslog.conf"
  # the tenant filter include as rendered by esetlog-render with a pinned tenant: it must parse inside the ruleset
  printf 'if $.envten != "00000000-0000-4000-8000-000000000001" and $.ten != "00000000-0000-4000-8000-000000000001" then {\n  action(type="omfile" file="%s/esetlog/eset-rejected.log" template="eset_rejected" fileOwner="root" fileGroup="root" fileCreateMode="0640")\n  stop\n}\n' "$T" > "$T/tenant.conf"
  # a copy under another name: a host's AppArmor profile for /usr/sbin/rsyslogd (Ubuntu) also binds that path in a
  # privileged build container and lets it read its configuration from /etc only
  cp "$(command -v rsyslogd)" "$T/rsyslogd-check"
  if "$T/rsyslogd-check" -N1 -f "$T/rsyslog.conf" >"$T/rs.out" 2>&1 && ! grep -qiE 'error|not known|unknown|invalid' "$T/rs.out"; then ok "rsyslogd -N1"; else fail "rsyslogd -N1"; cat "$T/rs.out"; fi
else echo "SKIP rsyslogd (not installed)"; fi

echo "== systemd units"
if command -v systemd-analyze >/dev/null; then
  cp -r rootfs/etc/systemd/system "$T/units"; chmod -R go-w "$T/units"
  out=$(for u in "$T"/units/*.service "$T"/units/*.timer; do systemd-analyze verify "$u" 2>&1; done | grep -vE 'not executable|Unit .* not found|marked executable' || true)
  [[ -z "$out" ]] && ok "systemd-analyze verify" || { fail "systemd-analyze verify"; echo "$out"; }
else echo "SKIP systemd-analyze"; fi
for u in $(grep -ohE 'esetlog-[a-z-]+\.(service|timer)' rootfs/usr/local/sbin/esetlog-firstboot | sort -u); do
  [[ -f "rootfs/etc/systemd/system/$u" ]] && ok "unit $u" || fail "esetlog-firstboot enables $u but rootfs has no such unit"
done

echo "== HA pair and ESET on the appliance"
# keepalived and the channel's sshd configuration as esetlog-ha renders them (its render, in ha/config.sh; node b,
# documentation addresses); keepalived checks that the interfaces exist: a container gets dummy ones
mkdir -p "$T/ha"
if in_container; then
  for i in eth0 eth1; do ip link show "$i" >/dev/null 2>&1 || ip link add "$i" type dummy 2>/dev/null || true; done
  # the health check keepalived runs, where the appliance has it (owned by root, not writable by others)
  [[ -e /usr/local/sbin/esetlog-ha ]] || install -m 0755 -o root -g root rootfs/usr/local/sbin/esetlog-ha /usr/local/sbin/esetlog-ha
fi
if HA_MODE=b HA_PEER=198.51.100.11 HA_VIP=192.0.2.12/24 HA_PORT=6515 HA_VRID=65 LAN_ADDR=198.51.100.12/24 ESETLOG_HA_RENDER_DIR="$T/ha" \
     dash -c '. rootfs/usr/local/lib/esetlog/ha.sh; ESETLOG_HA_ETC=/etc/esetlog/ha; . rootfs/usr/local/lib/esetlog/ha/config.sh; die(){ echo "$*"; exit 1; }; ETC=/etc/esetlog/ha; AK=/etc/ssh/esetlog-peer.authorized_keys; render' >"$T/ha/out" 2>&1; then
  grep -q 'nopreempt' "$T/ha/keepalived.conf" && grep -q 'virtual_ipaddress' "$T/ha/keepalived.conf" && grep -q '192.0.2.12/24 dev eth0' "$T/ha/keepalived.conf" && ok "keepalived configuration rendered (standby at start, no preemption, the shared address on eth0)" || fail "keepalived configuration incomplete"
  if command -v keepalived >/dev/null; then keepalived -t -f "$T/ha/keepalived.conf" >"$T/ha/kt" 2>&1 && ok "keepalived -t" || { fail "keepalived -t"; cat "$T/ha/kt"; }; else echo "SKIP keepalived -t (not installed)"; fi
  if command -v sshd >/dev/null || [[ -x /usr/sbin/sshd ]]; then
    mkdir -p /run/sshd 2>/dev/null; ssh-keygen -q -t ed25519 -N '' -f "$T/ha/hk" >/dev/null 2>&1
    /usr/sbin/sshd -t -f "$T/ha/sshd_config" -o HostKey="$T/ha/hk" -o PidFile="$T/ha/pid" >"$T/ha/st" 2>&1 && ok "sshd -t (the channel of the pair)" || { fail "sshd -t (the channel of the pair)"; cat "$T/ha/st"; }
  else echo "SKIP sshd -t (openssh-server not installed)"; fi
  grep -qE '^ForceCommand /usr/local/sbin/esetlog-peer$' "$T/ha/sshd_config" && grep -qE '^PasswordAuthentication no$' "$T/ha/sshd_config" && grep -qE '^DisableForwarding yes$' "$T/ha/sshd_config" \
    && ok "channel: one command, keys only, nothing forwarded" || fail "channel sshd configuration lacks ForceCommand, keys-only or DisableForwarding"
else fail "esetlog-ha render failed"; cat "$T/ha/out"; fi
# the forced command accepts its verbs only
grep -qE '^  \*\) echo "ERROR unknown request"; exit 1 ;;' rootfs/usr/local/sbin/esetlog-peer && ok "esetlog-peer refuses unknown requests" || fail "esetlog-peer: no refusal of unknown requests"
got=$(dash -c '. rootfs/usr/local/lib/esetlog/ha.sh; HA_MODE=a; ha_other; HA_MODE=b; ha_other; HA_PORT=6515; ha_pair_port')
[[ "$got" == $'b\na\n6516' ]] && ok "HA helpers: the other node, the pairing port" || fail "HA helpers printed '$got'"
# the shared settings travel as key, tab, base64: a value with quotes, spaces and a newline comes back unchanged
got=$(dash -c '. rootfs/usr/local/lib/esetlog/ha.sh; ESETLOG_HA_SHARED="ESET_TENANT_ID"; ESET_TENANT_ID="a b'"'"'c\"d"; ha_settings_dump | awk -F"\t" '"'"'$1=="ESET_TENANT_ID"{print $2}'"'"' | base64 -d')
[[ "$got" == "a b'c\"d" ]] && ok "HA: shared settings survive the transfer encoding" || fail "HA: settings dump/decode gave '$got'"
# ESET on the appliance: nothing installed here, so the sensor recommends it (or says it was decided against)
got=$(dash -c '. rootfs/usr/local/lib/esetlog/edr.sh; edr_summary; EDR_RECOMMEND=no edr_summary')
[[ "$got" == $'ESET on this appliance: NOT INSTALLED (recommended: sudo esetlog edr-install)\nESET on this appliance: not installed (by decision)' ]] && ok "ESET sensor: missing products recommended, or decided against" || fail "ESET sensor printed '$got'"
grep -q 'event_store_mb' rootfs/usr/local/sbin/esetlog-cleanup && ! grep -q 'du -sm "\$LOGD"' rootfs/usr/local/sbin/esetlog-cleanup rootfs/usr/local/sbin/esetlog-selfcheck \
  && ok "the size of the event store counts the event files only" || fail "the event store is still measured with du over /var/log/eset"

echo "== Wazuh rules and pipeline"
if command -v python3 >/dev/null; then python3 scripts/check-rules.py || rc=1; else echo "SKIP Wazuh rules (python3 not installed)"; fi
# the rules name the release they belong to (wazuh/eset-syslogger-check.sh rules reads it)
rv=$(sed -n 's/^.*eset-syslogger rules, version \([0-9][0-9.]*\).*$/\1/p' wazuh/eset-syslogger-rules.xml | head -n 1)
[ "$rv" = "$(cat VERSION)" ] && ok "the rules name version $rv" || fail "the rules name version ${rv:-none}, VERSION is $(cat VERSION)"
bash -n wazuh/eset-syslogger-check.sh && ok "wazuh/eset-syslogger-check.sh: syntax" || fail "wazuh/eset-syslogger-check.sh: syntax"
# the list of components (scripts/sbom.py): the same input gives the same bytes, CycloneDX 1.6 with one component per
# package, the Debian image and the Wazuh agent (once, as Wazuh's package, also when the package list of an installed
# appliance holds it)
if command -v python3 >/dev/null; then
  sb=$(mktemp -d)
  printf 'acl\t2.3.2-2+b1\nlibc6:amd64\t2.41-12\nwazuh-agent\t4.14.11-1\n' > "$sb/p"
  printf 'eset-syslogger installer 0\nsource date:   2026-12-09T18:00:00Z\nbase image:    debian-13.qcow2\nimage sha512:  %0128d\nwazuh agent:   4.14.11-1 (sha256 %064d)\n' 0 0 > "$sb/b"
  python3 scripts/sbom.py installer 0 "$sb/p" "$sb/b" > "$sb/1" && python3 scripts/sbom.py installer 0 "$sb/p" "$sb/b" > "$sb/2" &&
    python3 scripts/sbom.py appliance 0 "$sb/p" "$sb/b" > "$sb/3" &&
    cmp -s "$sb/1" "$sb/2" && python3 -c 'import json, sys
for f in sys.argv[1:]:
    b = json.load(open(f)); c = b["components"]
    assert b["bomFormat"] == "CycloneDX" and b["specVersion"] == "1.6" and b["metadata"]["timestamp"] == "2026-12-09T18:00:00Z"
    assert [x["purl"] for x in c if x["type"] == "library"] == ["pkg:deb/debian/acl@2.3.2-2%2Bb1?distro=debian-13", "pkg:deb/debian/libc6@2.41-12?arch=amd64&distro=debian-13"]
    assert {x["name"] for x in c if x["type"] != "library"} == {"debian-13.qcow2", "wazuh-agent"}
    assert [x["purl"] for x in c if x["name"] == "wazuh-agent"] == ["pkg:deb/wazuh/wazuh-agent@4.14.11-1?arch=amd64"]' "$sb/1" "$sb/3" \
    && ok "scripts/sbom.py: the same lists give the same bytes, CycloneDX 1.6 with every package, the Wazuh agent once" || fail "scripts/sbom.py"
  rm -rf "$sb"
else echo "SKIP scripts/sbom.py (python3 not installed)"; fi

echo "== maintainer documentation (docs/INTERNALS.md)"
if command -v python3 >/dev/null; then python3 scripts/check-internals.py || rc=1; else echo "SKIP state files (python3 not installed)"; fi
# the shared code says what each function takes and does, each part what sources it
if command -v python3 >/dev/null; then python3 scripts/check-contracts.py || rc=1; else echo "SKIP function contracts (python3 not installed)"; fi

echo "== pinned versions and keys"
# the pinned inputs of an ISO build (a value from the environment would win: checked as the file has them)
pins=$(env -i PATH="$PATH" bash -c '. installer/build.env; printf "%s|%s|%s|%s" "$DEBIAN_IMAGE_URL" "$DEBIAN_IMAGE_SHA512" "$DEBIAN_SNAPSHOT" "$BUILD_IMAGE"')
IFS='|' read -r p_url p_sha p_snap p_img <<<"$pins"
[[ "$p_url" =~ ^https://cloud\.debian\.org/images/cloud/trixie/[0-9]{8}-[0-9]+/debian-13-generic-amd64-[0-9]{8}-[0-9]+\.qcow2$ ]] && ok "build.env: a dated Debian image" || fail "build.env: DEBIAN_IMAGE_URL is not a dated build ($p_url)"
[[ "$p_sha" =~ ^[0-9a-f]{128}$ ]] && ok "build.env: SHA-512 of the image" || fail "build.env: DEBIAN_IMAGE_SHA512 malformed"
[[ "$p_snap" =~ ^[0-9]{8}T[0-9]{6}Z$ ]] && ok "build.env: snapshot $p_snap" || fail "build.env: DEBIAN_SNAPSHOT is not a snapshot time ($p_snap)"
[[ "$p_img" =~ @sha256:[0-9a-f]{64}$ ]] && ok "build.env: build container by digest" || fail "build.env: BUILD_IMAGE is not pinned by digest ($p_img)"
# shellcheck source=rootfs/usr/local/lib/esetlog/wazuh.env
. rootfs/usr/local/lib/esetlog/wazuh.env
# the agent package is chosen by the build (installer/build.env, WAZUH_AGENT_VERSION): nothing pinned in the tree
[[ -z "$WAZUH_VERSION" && -z "$WAZUH_DEB_SHA256" ]] && ok "wazuh.env: no agent pinned in the tree (the build fills it in)" || fail "wazuh.env: WAZUH_VERSION and WAZUH_DEB_SHA256 must be empty in the tree (installer/build-iso.sh fills them in)"
[[ "$WAZUH_GPG_FINGERPRINT" =~ ^[0-9A-F]{40}$ ]] && ok "wazuh.env: fingerprint format" || fail "wazuh.env: fingerprint malformed"
# shellcheck source=installer/build.env
# the agent the medium carries is the newest one this release was tested with: a new agent in Wazuh's repository
# never changes a build of the tree (another version only from the environment)
bv=$(env -i PATH="$PATH" bash -c '. installer/build.env; printf "%s" "$WAZUH_AGENT_VERSION"')
tv=$(sed -n 's/^ESETLOG_AGENT_TESTED="\(.*\)"$/\1/p' rootfs/usr/local/lib/esetlog/guard.sh); tv=${tv##* }
[[ "$bv" =~ ^4\.[0-9]+\.[0-9]+(-[0-9]+)?$ && "${bv%-*}" == "$tv" ]] && ok "build.env: the agent of the medium is $bv, the newest agent tested" || fail "build.env: WAZUH_AGENT_VERSION ($bv) is not the newest version of ESETLOG_AGENT_TESTED in guard.sh ($tv)"
# the oldest agent the installer offers is the oldest one tested
im=$(sed -n 's/^AGENT_MIN=\([0-9.]*\)$/\1/p' installer/esetlog-install); tl=$(sed -n 's/^ESETLOG_AGENT_TESTED="\([^ "]*\).*$/\1/p' rootfs/usr/local/lib/esetlog/guard.sh)
[[ -n "$im" && "$im" == "$tl" ]] && ok "esetlog-install: the oldest agent it offers ($im) is the oldest agent tested" || fail "esetlog-install: AGENT_MIN ($im) is not the first version of ESETLOG_AGENT_TESTED in guard.sh ($tl)"
grep -q '^WAZUH_VERSION=' config.env.example && fail "config.env.example sets WAZUH_VERSION (it has no effect: the build chooses the agent, installer/build.env)" || ok "config.env.example: no WAZUH_VERSION"
KEY=rootfs/usr/local/lib/esetlog/wazuh.gpg
if [[ -s "$KEY" ]]; then
  if command -v gpg >/dev/null; then
    cols=$(gpg --batch --with-colons --show-keys "$KEY" 2>/dev/null)
    pubs=$(grep -c '^pub:' <<<"$cols"); fpr=$(awk -F: '/^fpr:/{print $10; exit}' <<<"$cols")
    [[ "$pubs" == 1 && "$fpr" == "$WAZUH_GPG_FINGERPRINT" ]] && ok "wazuh.gpg: one key, fingerprint $fpr" || fail "wazuh.gpg: $pubs key(s), fingerprint ${fpr:-none} (expected $WAZUH_GPG_FINGERPRINT)"
  else echo "SKIP wazuh.gpg fingerprint (gpg not installed)"; fi
  head -c 1 "$KEY" | grep -q '^-' && fail "wazuh.gpg is ASCII-armored (apt needs the binary form)" || ok "wazuh.gpg: binary keyring"
else fail "$KEY missing (the Wazuh repository key shipped with the appliance)"; fi

echo "== repository hygiene"
grep -rnE '^(FQDN|WAZUH_MANAGER|ADMIN_PASSWORD|WAZUH_ENROLL_PASSWORD)=' config.env.example | grep -vE 'example|""|10\.10\.20\.5' && fail "config.env.example contains non-example values" || ok "config.env.example"
grep -q '^SSH_ALLOWED_FROM=""' config.env.example && ok "config.env.example: no SSH by default" || fail "config.env.example: SSH_ALLOWED_FROM should be empty by default"
[[ -f config.env ]] && echo "note: config.env present locally (ignored by git)"
for p in pki/ca/ca.key pki/out/server.key out/seed.iso; do [[ -f "$p" ]] && echo "note: $p present locally: never publish the working directory, publish a clean checkout"; done
exit $rc
