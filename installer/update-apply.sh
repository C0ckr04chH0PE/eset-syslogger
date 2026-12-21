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

echo "$V" > /etc/esetlog/version; chmod 0644 /etc/esetlog/version
# up to 1.0.x the task types set by hand were kept in the receiver's directory; now root's file in /etc/esetlog,
# read with the receiver's rights, keeping only lines of the form name"type"date
if [ ! -e /etc/esetlog/tasks-taught ] && [ -e /var/lib/esetlog-tasks/taught ]; then
  setpriv --reuid=esetlog --regid=esetlog --clear-groups -- cat /var/lib/esetlog-tasks/taught 2>/dev/null |
    grep -E '^[^"]+"[^"]+"[0-9-]*$' > /etc/esetlog/tasks-taught.new || :
  install -m 0640 -o root -g esetlog /etc/esetlog/tasks-taught.new /etc/esetlog/tasks-taught; rm -f /etc/esetlog/tasks-taught.new
fi
rm -f /var/lib/esetlog-tasks/taught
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
  # shellcheck disable=SC2086
  if apt-get -q -o APT::Update::Error-Mode=any update > /dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive \
     apt-get -y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold install $M > /dev/null 2>&1; then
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
echo "version $V installed"
