# shellcheck shell=sh
# agentconf.sh - writes the Wazuh agent's ossec.conf (from /etc/esetlog/ossec.conf.tpl) and
# local_internal_options.conf from /etc/esetlog/config; used by the first boot and by an upgrade of the appliance.
# Source the config and nodes.sh first.

agent_conf_write(){ # 0 when both files were written
  _ac_ca=""
  [ ! -s /var/ossec/etc/manager-ca.pem ] || _ac_ca="<server_ca_path>/var/ossec/etc/manager-ca.pem</server_ca_path>"
  sed -e "s|@@WAZUH_AGENT_NAME@@|${WAZUH_AGENT_NAME:?}|g" -e "s|@@WAZUH_AGENT_GROUP@@|${WAZUH_AGENT_GROUP:?}|g" \
      -e "s|@@WAZUH_MANAGER_CA_LINE@@|$_ac_ca|g" /etc/esetlog/ossec.conf.tpl > /var/ossec/etc/ossec.conf.new || return 1
  # one <server> block per node of WAZUH_MANAGER, in its order
  agent_set_servers /var/ossec/etc/ossec.conf.new "${WAZUH_MANAGER:?}" || { rm -f /var/ossec/etc/ossec.conf.new; return 1; }
  if grep -q '@@' /var/ossec/etc/ossec.conf.new; then rm -f /var/ossec/etc/ossec.conf.new; return 1; fi
  chown root:wazuh /var/ossec/etc/ossec.conf.new && chmod 0640 /var/ossec/etc/ossec.conf.new &&
    mv -f /var/ossec/etc/ossec.conf.new /var/ossec/etc/ossec.conf || return 1
  cat > /var/ossec/etc/local_internal_options.conf.new <<'OPTS' || return 1
# eset-syslogger: no remote commands and no remote configuration from the manager
logcollector.remote_commands=0
wazuh_command.remote_commands=0
sca.remote_commands=0
agent.remote_conf=0
# agent state (connection, keepalives, send buffer) every 2 s, for the outage guard
agent.state_interval=2
# one reader thread, at most 500 lines per file and cycle (2 s): 250 lines/s per file, below the agent's
# 1000 events/s; the queue holds 16384 lines
logcollector.input_threads=1
logcollector.max_lines=500
logcollector.loop_timeout=2
logcollector.queue_size=16384
# read positions saved and new files looked for every 5 s
logcollector.vcheck_files=5
OPTS
  chown root:wazuh /var/ossec/etc/local_internal_options.conf.new && chmod 0640 /var/ossec/etc/local_internal_options.conf.new &&
    mv -f /var/ossec/etc/local_internal_options.conf.new /var/ossec/etc/local_internal_options.conf
}
