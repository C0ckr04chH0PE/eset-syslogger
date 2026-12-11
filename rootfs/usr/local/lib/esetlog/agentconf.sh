# shellcheck shell=sh
# agentconf.sh - writes the Wazuh agent's ossec.conf (from /etc/esetlog/ossec.conf.tpl) and
# local_internal_options.conf from /etc/esetlog/config, for the agent version installed; used by the first boot, by an
# upgrade of the appliance or of the agent, and by the delivery guard when the agent's configuration lacks the feed.
# Source the config and nodes.sh first.
command -v agent_version >/dev/null 2>&1 || . /usr/local/lib/esetlog/delivery.sh   # agent_version

agent_group(){ # the agent's group: wazuh, ossec before Wazuh 4.2 (the group of its configuration directory)
  stat -c %G /var/ossec/etc 2>/dev/null || echo wazuh
}
agent_conf_fit(){ # agent_conf_fit <version> <ossec.conf>: leaves out what an older agent does not know (it refuses
  # to start with an element it does not know): tests/agent-contract/run.sh starts every tested version with it
  _af=$2
  dpkg --compare-versions "${1:-0}" ge 4.1.0 2>/dev/null && return 0
  # before Wazuh 4.1: no agent-upgrade module and no enrollment block (an agent enrolls with agent-auth)
  sed -i -e '/<agent-upgrade>/d' -e '/<enrollment>/,/<\/enrollment>/d' "$_af"
}

agent_conf_write(){ # 0 when both files were written
  _ac_ca=""; _ac_g=$(agent_group)
  [ ! -s /var/ossec/etc/manager-ca.pem ] || _ac_ca="<server_ca_path>/var/ossec/etc/manager-ca.pem</server_ca_path>"
  sed -e "s|@@WAZUH_AGENT_NAME@@|${WAZUH_AGENT_NAME:?}|g" -e "s|@@WAZUH_AGENT_GROUP@@|${WAZUH_AGENT_GROUP:?}|g" \
      -e "s|@@WAZUH_MANAGER_CA_LINE@@|$_ac_ca|g" /etc/esetlog/ossec.conf.tpl > /var/ossec/etc/ossec.conf.new || return 1
  # one <server> block per node of WAZUH_MANAGER, in its order
  agent_set_servers /var/ossec/etc/ossec.conf.new "${WAZUH_MANAGER:?}" || { rm -f /var/ossec/etc/ossec.conf.new; return 1; }
  if grep -q '@@' /var/ossec/etc/ossec.conf.new; then rm -f /var/ossec/etc/ossec.conf.new; return 1; fi
  agent_conf_fit "$(agent_version)" /var/ossec/etc/ossec.conf.new
  chown "root:$_ac_g" /var/ossec/etc/ossec.conf.new && chmod 0640 /var/ossec/etc/ossec.conf.new &&
    mv -f /var/ossec/etc/ossec.conf.new /var/ossec/etc/ossec.conf || return 1
  # the files the appliance puts there belong to the group of the version installed now
  for _ac_f in /var/ossec/etc/authd.pass /var/ossec/etc/manager-ca.pem; do [ ! -f "$_ac_f" ] || chgrp "$_ac_g" "$_ac_f"; done
  cat > /var/ossec/etc/local_internal_options.conf.new <<OPTS || return 1
# eset-syslogger: no remote commands and no remote configuration from the manager
logcollector.remote_commands=0
wazuh_command.remote_commands=0
sca.remote_commands=0
agent.remote_conf=0
# the agent's state file (connection, keepalives, send buffer) and its reader's statistics (bytes and lines read per
# file, messages dropped) every 2 s, for the delivery guard
agent.state_interval=2
logcollector.state_interval=2
# one reader thread, at most ${ESETLOG_MAX_LINES:-1000} lines of a file in one go, a round every second: the delivery guard feeds the
# ESET events in doses of a quarter of that (agents before Wazuh 4.12 drop the line after a full batch); an appliance
# log is read at up to ${ESETLOG_MAX_LINES:-1000} lines a second; the queue holds 16384 lines
logcollector.input_threads=1
logcollector.max_lines=${ESETLOG_MAX_LINES:-1000}
logcollector.loop_timeout=1
logcollector.queue_size=16384
# new files (a new feed file) looked for and read positions saved every 5 s
logcollector.vcheck_files=5
OPTS
  chown "root:$_ac_g" /var/ossec/etc/local_internal_options.conf.new && chmod 0640 /var/ossec/etc/local_internal_options.conf.new &&
    mv -f /var/ossec/etc/local_internal_options.conf.new /var/ossec/etc/local_internal_options.conf
}

agent_enroll_old(){ # an agent before Wazuh 4.1 has no enrollment of its own: once it has no key, agent-auth asks the
  # nodes of WAZUH_MANAGER for one, in their order, with the password of authd.pass (and the manager's CA, when set).
  # True when the agent has a key (or enrolls by itself).
  dpkg --compare-versions "$(agent_version)" lt 4.1.0 2>/dev/null || return 0
  [ ! -s /var/ossec/etc/client.keys ] || return 0
  [ -x /var/ossec/bin/agent-auth ] || return 1
  _ae_ca=""; [ ! -s /var/ossec/etc/manager-ca.pem ] || _ae_ca=/var/ossec/etc/manager-ca.pem
  for _ae_m in ${WAZUH_MANAGER:-}; do
    timeout 60 /var/ossec/bin/agent-auth -m "$_ae_m" -A "${WAZUH_AGENT_NAME:?}" -G "${WAZUH_AGENT_GROUP:-default}" \
      ${_ae_ca:+-v "$_ae_ca"} >/dev/null 2>&1 && [ -s /var/ossec/etc/client.keys ] && return 0
  done
  return 1
}
