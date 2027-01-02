#!/bin/sh
# update-apply.sh - install script inside an upgrade package, run by esetlog-upgrade on the appliance after the
# signature check and after the installed version was copied aside:
#   sh apply.sh <directory of the unpacked package> <installed version>
# Installs the payload as the installer does, removes files the new version dropped, enables the units and renders
# again what comes from /etc/esetlog/config. Restarts nothing: the update window restarts the machine afterwards.
# On a failure esetlog-upgrade puts the old version back. Migrations of later versions (new settings, renamed files)
# go here.
set -eu
W="$1"
V=$(sed -n 's/^version=//p' "$W/meta")
. /etc/esetlog/config
L=/usr/local/lib/esetlog/payload.list

cp "$L" "$W/old.list" 2>/dev/null || : > "$W/old.list"
# existing directories keep their owner and mode (the first boot sets some, e.g. /etc/esetlog for the receiver);
# /etc/issue is written by the banner, never by the payload
tar -C / -xpf "$W/payload.tar" --no-overwrite-dir --exclude=./etc/issue
# files of the old version that the new one does not ship any more
sort -u "$W/old.list" > "$W/old.sorted"; sort -u "$L" > "$W/new.sorted"
comm -23 "$W/old.sorted" "$W/new.sorted" | while IFS= read -r f; do
  case "$f" in ''|*..*) continue ;; esac
  rm -f "/$f"
done

# up to 1.0.x the task types set by hand were kept in the receiver's directory; now root's file in /etc/esetlog,
# read with the receiver's rights, keeping only lines of the form name"type"date
if [ ! -e /etc/esetlog/tasks-taught ] && [ -e /var/lib/esetlog-tasks/taught ]; then
  setpriv --reuid=esetlog --regid=esetlog --clear-groups -- cat /var/lib/esetlog-tasks/taught 2>/dev/null |
    grep -E '^[^"]+"[^"]+"[0-9-]*$' > /etc/esetlog/tasks-taught.new || :
  install -m 0640 -o root -g esetlog /etc/esetlog/tasks-taught.new /etc/esetlog/tasks-taught; rm -f /etc/esetlog/tasks-taught.new
fi
rm -f /var/lib/esetlog-tasks/taught
# up to 1.5.1 an agent version chosen at the installation left the medium's version as WAZUH_VERSION: the version
# installed, written as the first start writes it
INST=$(dpkg-query -W -f '${Version}' wazuh-agent 2>/dev/null || true)
if [ -n "$INST" ] && grep -q '^WAZUH_VERSION=' /etc/esetlog/config &&
   ! grep -qxF -e "WAZUH_VERSION='$INST'" -e "WAZUH_VERSION=\"$INST\"" /etc/esetlog/config; then
  sed -i "s/^WAZUH_VERSION=.*/WAZUH_VERSION=\"$INST\"/" /etc/esetlog/config
fi
# up to 1.5.1 chrony got the leap second zone right/UTC, which Debian 13 no longer ships: the leap second list of
# tzdata instead (chrony reads it at the restart that follows)
if [ -f /etc/chrony/chrony.conf ] && grep -qx 'leapsectz right/UTC' /etc/chrony/chrony.conf; then
  sed -i 's|^leapsectz right/UTC$|leapseclist /usr/share/zoneinfo/leap-seconds.list|' /etc/chrony/chrony.conf
fi
sed -i "s/^OnCalendar=.*/OnCalendar=*-*-* $(printf '%02d' "${UPDATE_HOUR:-4}"):00:00/" /etc/systemd/system/esetlog-update.timer
systemctl daemon-reload
systemctl enable --quiet esetlog-precreate.service esetlog-precreate.timer esetlog-cleanup.timer esetlog-update.timer \
  esetlog-banner.service esetlog-banner.timer esetlog-watchdog.service esetlog-selfcheck.timer esetlog-state.timer esetlog-seal.timer esetlog-rotate.timer \
  esetlog-fwlog.service esetlog-upgrade-verify.timer
if [ -n "${HA_MODE:-}" ]; then
  systemctl enable --quiet esetlog-peer-sshd.service esetlog-ha.service keepalived.service
  [ -f /var/lib/esetlog/ha/paired ] || systemctl enable --quiet esetlog-ha-pair.service
fi

# what is rendered from the configuration: firewall, mirrors, receiver drop-in, tenant filter, HA files
/usr/local/sbin/esetlog-render
. /usr/local/lib/esetlog/nodes.sh
. /usr/local/lib/esetlog/agentconf.sh
agent_conf_write
# up to 1.0.1 the installation of ESET's products left a mail transfer agent that cannot start (exim4 binds ::1)
/usr/local/sbin/esetlog-edr no-mta || true
# the packages the appliance needs (packages.sh) that are missing: before 1.5.0 a first boot whose Debian mirror did
# not answer could finish without some of them (without rsyslog-openssl the receiver does not listen, and the check
# after the restart would take this version back); installed from the mirrors now, before that restart
. /usr/local/lib/esetlog/packages.sh
# shellcheck disable=SC2046  # one word per package
M=$(pkg_missing $(pkg_debian))
if [ -n "$M" ]; then
  opened=0
  if ! nft list set inet filter mirror 2>/dev/null | grep -q 'elements = '; then
    opened=1   # closed again below
    # shellcheck disable=SC2086
    /usr/local/sbin/esetlog-open-mirrors 1 ${APT_MIRRORS:-deb.debian.org security.debian.org} > /dev/null 2>&1 || true
  fi
  # cron without what it recommends (a mail server, exim4), as esetlog-harden and the update window install it;
  # --reinstall: a package that a cut left half-installed (pkg_missing counts it) is installed again, not kept as it is
  MO=""; MC=""; for _p in $M; do if [ "$_p" = cron ]; then MC=cron; else MO="$MO $_p"; fi; done
  AI="apt-get -y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold install --reinstall"
  # shellcheck disable=SC2086
  if apt-get -q -o APT::Update::Error-Mode=any update > /dev/null 2>&1 &&
     { [ -z "$MO" ] || DEBIAN_FRONTEND=noninteractive $AI $MO > /dev/null 2>&1; } &&
     { [ -z "$MC" ] || DEBIAN_FRONTEND=noninteractive $AI --no-install-recommends cron > /dev/null 2>&1; }; then
    echo "installed the packages the appliance needs that were missing: $M"
  else
    echo "WARNING: the packages the appliance needs could not be installed: $M (no Debian mirror answered; the update window tries again)"
  fi
  [ "$opened" = 0 ] || /usr/local/sbin/esetlog-open-mirrors --close > /dev/null 2>&1 || true
fi
# the CIS settings of this version (packages from the mirrors when they are missing)
/usr/local/sbin/esetlog-harden || echo "esetlog-harden ended with an error (/var/log/esetlog/harden.log)"
rsyslogd -N1 -f /etc/rsyslog.conf > /dev/null 2>&1 || { echo "the new rsyslog.conf does not validate"; exit 1; }
sshd -t || { echo "the SSH configuration does not validate"; exit 1; }
# the new version number last: an apply cut short (a power cut, a restart) leaves the old one, so the package stays
# pending and is applied again, then checked after its restart
echo "$V" > /etc/esetlog/version; chmod 0644 /etc/esetlog/version
echo "version $V installed"
