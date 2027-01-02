# shellcheck shell=sh
# packages.sh - the Debian packages the appliance needs, and which of them are missing (as dpkg sees them)
#   . /usr/local/lib/esetlog/packages.sh    (POSIX sh)
# The base packages come from cloud-init's package stage at the first boot (build.sh and the installer write this
# list into the seed). A stage that failed, because no Debian mirror answered, does not stop the first boot:
# esetlog-firstboot installs what is missing itself and does not finish without every package of pkg_required; the
# update window installs a package that is missing later (docs/OPERATIONS.md, "Troubleshooting").
ESETLOG_BASE_PACKAGES="rsyslog rsyslog-openssl nftables chrony jq ca-certificates"
# the ones the installer medium carries, so that a first boot no mirror answered still loads its fallback ruleset:
# nftables and what the pinned Debian image lacks for it (build-iso.sh takes them from the snapshot of build.env)
# shellcheck disable=SC2034  # read by esetlog-firstboot and installer/build-iso.sh
ESETLOG_MEDIUM_PACKAGES="nftables libnftables1 libjansson4"
# the ones esetlog-harden installs for the CIS settings
ESETLOG_HARDEN_PACKAGES="libpam-pwquality auditd audispd-plugins acl cron"

pkg_debian(){ # the packages the appliance needs from the Debian mirror, on one line: the base packages, sudo and the
  # SSH server (the first boot), those of esetlog-harden, keepalived and arping on a node of an HA pair
  printf '%s sudo openssh-server %s' "$ESETLOG_BASE_PACKAGES" "$ESETLOG_HARDEN_PACKAGES"
  [ -z "${HA_MODE:-}" ] || printf ' keepalived iputils-arping'
}
pkg_required(){ # every package the appliance needs, on one line: pkg_debian and the Wazuh agent
  printf '%s wazuh-agent' "$(pkg_debian)"
}
pkg_missing(){ # pkg_missing [<package>...]: the ones dpkg does not have installed (all of pkg_required without an
  # argument), on one line; nothing when every one is installed
  # shellcheck disable=SC2046  # one word per package
  [ "$#" -gt 0 ] || set -- $(pkg_required)
  _pkg_i=$(dpkg-query -W -f '${Package} ${db:Status-Status}\n' "$@" 2>/dev/null | awk '$2 == "installed" {print $1}')
  _pkg_m=""
  for _pkg_p in "$@"; do printf '%s\n' "$_pkg_i" | grep -qxF -- "$_pkg_p" || _pkg_m="$_pkg_m $_pkg_p"; done
  printf '%s' "${_pkg_m# }"
}
pkg_hint(){ # pkg_hint <missing packages>: what installs them, for the messages of doctor, the self-check and others
  if [ ! -f /etc/esetlog/state/firstboot.done ] || [ -f /etc/esetlog/state/firstboot.failed ]; then
    printf 'the first boot installs them: let the appliance reach its Debian mirror, then run sudo esetlog firstboot-retry'
  else
    printf 'the update window installs them once its Debian mirror answers: sudo esetlog update-now'
    case " $1 " in *" wazuh-agent "*) printf '; the Wazuh agent: sudo esetlog agent-upgrade <version>' ;; esac
  fi
}
