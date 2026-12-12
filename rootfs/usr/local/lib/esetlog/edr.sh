# shellcheck shell=sh
# shellcheck disable=SC2034
# edr.sh - ESET's own products on the appliance: what is installed and whether it works
# used by the status banner, esetlog status / edr-status / doctor and the self-check; source it after the
# configuration. POSIX sh has no local variables, so every variable set here carries the prefix _edr_.
#   agent       ESET Management Agent (managed from ESET PROTECT): unit eraagent, /opt/eset/RemoteAdministrator/Agent
#   protection  ESET Server Security for Linux: unit efs, /opt/eset/efs, kernel module eset_rtp (real-time scanning)
#   EDR         ESET Inspect Connector: unit esets_eia, /opt/eset/eei (the live installer installs it when the
#               console's installer includes it; version 3.2 installs and runs on Debian 13)
# EDR_RECOMMEND (default yes) only decides what the banner and the self-check say while nothing is installed.
EDR_AGENT_DIR=/opt/eset/RemoteAdministrator/Agent
EDR_AGENT_LOGDIR=/var/log/eset/RemoteAdministrator/Agent
EDR_EFS_DIR=/opt/eset/efs
EDR_STATE=/var/lib/esetlog/edr

# edr_unit_known <unit>: systemd knows the unit (installed, whatever its state)
edr_unit_known(){ systemctl list-unit-files "$1" >/dev/null 2>&1 && [ -n "$(systemctl list-unit-files --no-legend "$1" 2>/dev/null)" ]; }
edr_agent_state(){ # none, stopped, running (the newest status written by the agent: edr_agent_seen)
  if [ ! -d "$EDR_AGENT_DIR" ] && ! edr_unit_known eraagent.service; then echo none; return; fi
  if [ "$(systemctl is-active eraagent 2>/dev/null)" = active ]; then echo running; else echo stopped; fi; }
edr_agent_seen(){ # the last time the agent wrote its status page (it does so after its connection attempts)
  _edr_f="$EDR_AGENT_LOGDIR/status.html"; [ -f "$_edr_f" ] || return 0; date -d "@$(stat -c %Y "$_edr_f")" '+%F %H:%M' 2>/dev/null; }
edr_agent_error(){ # the agent's last error, from its last-error page
  _edr_f="$EDR_AGENT_LOGDIR/last-error.html"; [ -s "$_edr_f" ] || return 0
  sed 's/<[^>]*>/ /g' "$_edr_f" 2>/dev/null | tr -s ' \t' ' ' | grep -v '^ *$' | tail -n 1 | cut -c1-120; }
edr_protect_state(){ # none, stopped, no-module (running without the real-time kernel module), running
  if [ ! -d "$EDR_EFS_DIR" ] && ! edr_unit_known efs.service; then echo none; return; fi
  [ "$(systemctl is-active efs 2>/dev/null)" = active ] || { echo stopped; return; }
  if grep -q '^eset_rtp ' /proc/modules 2>/dev/null; then echo running; else echo no-module; fi; }
edr_inspect_state(){ # none, stopped, running
  _edr_u=$(systemctl list-unit-files --no-legend 2>/dev/null | awk '{print $1}' | grep -iE '^(esets_eia|eiconnector|eset[-_]?inspect|ei[-_]connector)[^ ]*\.service$' | head -n 1)
  if [ -z "$_edr_u" ]; then if [ -d /opt/eset/eei ]; then echo stopped; else echo none; fi; return; fi
  if [ "$(systemctl is-active "$_edr_u" 2>/dev/null)" = active ]; then echo running; else echo stopped; fi; }
edr_secure_boot(){ # yes, no
  _edr_v=$(od -An -t u1 /sys/firmware/efi/efivars/SecureBoot-* 2>/dev/null | awk '{print $NF}')
  [ "$_edr_v" = 1 ] && echo yes || echo no; }
edr_mok_pending(){ # the signing key awaits confirmation at the console: the marker counts until the real-time module
  # loads (under Secure Boot it loads only once the key is enrolled; the marker goes then)
  [ -s "$EDR_STATE/mok-pending" ] || return 1
  if grep -q '^eset_rtp ' /proc/modules 2>/dev/null; then rm -f "$EDR_STATE/mok-pending" 2>/dev/null; return 1; fi
  return 0; }
# edr_installed: an ESET product (the management agent or the protection) is on this appliance
edr_installed(){ [ "$(edr_agent_state)" != none ] || [ "$(edr_protect_state)" != none ]; }
edr_exclusions_state(){ # none, ok, missing, unknown: the event store must not be scanned (an event file holding a
  # script fragment from an alert could be quarantined before the Wazuh agent reads it)
  [ "$(edr_protect_state)" = none ] && { echo none; return; }
  _edr_cfg="$EDR_EFS_DIR/sbin/cfg"; [ -x "$_edr_cfg" ] || { echo unknown; return; }
  _edr_x=$("$_edr_cfg" --export-xml=/dev/stdout 2>/dev/null) || { echo unknown; return; }
  [ -n "$_edr_x" ] || { echo unknown; return; }
  for _edr_p in /var/log/eset /var/lib/esetlog /var/ossec; do printf '%s' "$_edr_x" | grep -q "$_edr_p" || { echo missing; return; }; done
  echo ok; }
edr_summary(){ # one line for the status banner
  _edr_a=$(edr_agent_state); _edr_p=$(edr_protect_state); _edr_i=$(edr_inspect_state)
  if [ "$_edr_a" = none ] && [ "$_edr_p" = none ]; then
    if [ "${EDR_RECOMMEND:-yes}" = no ]; then echo "ESET on this appliance: not installed (by decision)"
    else echo "ESET on this appliance: NOT INSTALLED (recommended: sudo esetlog edr-install)"; fi; return; fi
  case "$_edr_a" in none) _edr_at="agent none" ;; stopped) _edr_at="agent STOPPED" ;; *) _edr_at="agent running" ;; esac
  _edr_s=$(edr_agent_seen); [ "$_edr_a" != running ] || [ -z "$_edr_s" ] || _edr_at="agent seen $_edr_s"
  case "$_edr_p" in none) _edr_pt="protection none" ;; stopped) _edr_pt="protection STOPPED" ;; no-module) _edr_pt="protection WITHOUT real-time module" ;; *) _edr_pt="protection active" ;; esac
  edr_mok_pending && _edr_pt="$_edr_pt (MOK key awaits confirmation at the console)"
  case "$_edr_i" in running) _edr_it="EDR active" ;; stopped) _edr_it="EDR STOPPED" ;; *) _edr_it="EDR none" ;; esac
  echo "ESET on this appliance: $_edr_at, $_edr_pt, $_edr_it"
}
edr_status_lines(){ # the details for esetlog status and esetlog edr-status
  _edr_a=$(edr_agent_state); _edr_p=$(edr_protect_state); _edr_i=$(edr_inspect_state)
  echo "ESET Management Agent: $_edr_a$( [ "$_edr_a" = running ] && _edr_s=$(edr_agent_seen) && [ -n "$_edr_s" ] && echo " (status written $_edr_s)")"
  _edr_e=$(edr_agent_error); [ -z "$_edr_e" ] || echo "  last agent error: $_edr_e"
  echo "ESET Server Security for Linux: $_edr_p$( [ "$_edr_p" = no-module ] && echo " (the real-time kernel module eset_rtp is not loaded)")"
  echo "ESET Inspect Connector (EDR): $_edr_i"
  [ "$_edr_p" = none ] || echo "exclusions of the appliance's directories in the scanning: $(edr_exclusions_state)"
  echo "Secure Boot: $(edr_secure_boot)$(edr_mok_pending && echo "; ESET's module signing key waits for confirmation at the console at the next start: $(cat "$EDR_STATE/mok-pending")")"
  echo "outbound to ESET: $( [ "${EDR_EGRESS:-no}" = yes ] && echo "open to the addresses of ESET's names (local resolver, firewall set eset_out)" || echo closed)"
  if ! edr_installed; then
    if [ "${EDR_RECOMMEND:-yes}" = no ]; then echo "not installed by decision (esetlog edr-recommend on)"
    else echo "recommended: esetlog edr-install <download link of a Linux installer from ESET PROTECT | file> (docs/EDR.md)"; fi
  fi
}
