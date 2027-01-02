<ossec_config>
  <client>
    <!-- replaced by one <server> block per node of WAZUH_MANAGER (first boot, "esetlog set-wazuh"). The agent
         reports to one node at a time and moves to the next one on the list when the current one stops answering:
         after max_retries connection attempts, retry_interval seconds apart (set in every block by the appliance) -->
    <server>
      <address>@@WAZUH_MANAGER@@</address>
      <port>1514</port>
      <protocol>tcp</protocol>
    </server>
    <config-profile>debian, debian13, eset-syslogger</config-profile>
    <!-- a keepalive every 2 s: the manager's answers confirm what has been delivered (delivery.sh), so a failure
         leaves only the last seconds to send again, and the outage guard notices a silent node within seconds -->
    <notify_time>2</notify_time>
    <time-reconnect>60</time-reconnect>
    <auto_restart>yes</auto_restart>
    <crypto_method>aes</crypto_method>
    <!-- no manager_address: the agent asks the nodes above for its key, in their order (a worker node passes the
         request on to the master) -->
    <enrollment>
      <enabled>yes</enabled>
      <port>1515</port>
      <agent_name>@@WAZUH_AGENT_NAME@@</agent_name>
      <groups>@@WAZUH_AGENT_GROUP@@</groups>
      <ssl_cipher>HIGH:!ADH:!EXP:!MD5:!RC4:!3DES:!CAMELLIA:@STRENGTH</ssl_cipher>
      <!-- the full path: an agent before 4.2 runs in / and would look for etc/authd.pass there -->
      <authorization_pass_path>/var/ossec/etc/authd.pass</authorization_pass_path>
      @@WAZUH_MANAGER_CA_LINE@@
    </enrollment>
  </client>

  <!-- anti-flooding buffer, bounded for a 1 GB appliance. The delivery guard feeds the ESET events only while the
       buffer holds fewer than 8000 messages, and holds them back while the manager does not answer -->
  <client_buffer>
    <disabled>no</disabled>
    <queue_size>20000</queue_size>
    <events_per_second>1000</events_per_second>
  </client_buffer>

  <!-- ESET PROTECT events, one JSON object per line, fed by the delivery guard (esetlog-watchdog): it copies them from
       the hourly event files (/var/log/eset/eset-YYYYMMDD-HH.json, which the agent does not read) into a feed file in
       doses (in /var/log/eset/feed, root's alone: the location the Wazuh rules match stays /var/log/eset/). A feed file
       is made empty and written only once the reader holds it open, and no name is used twice, so whatever the agent
       version, the reader reads each from its start; the guard feeds again what the manager has not confirmed whenever
       something may have been lost -->
  <localfile>
    <log_format>json</log_format>
    <location>/var/log/eset/feed/eset-*.json</location>
    <only-future-events>no</only-future-events>
    <label key="eset_collector">@@WAZUH_AGENT_NAME@@</label>
  </localfile>

  <!-- the appliance's own logs are read by the agent itself, as on any host: taken up at the saved position after a
       restart (only-future-events "no") while no more than max-size of a file is unread (2GB, the largest value the
       agent accepts); an agent before Wazuh 4.2 keeps no saved positions and begins at the end of each file at every
       start -->

  <!-- the appliance's own logs, from its installation on: system log (every service, through the journal), logins
       and sudo, kernel messages, firewall drops, package changes, the agent's log, messages the tenant filter
       rejected, the logs of the appliance's tools (eset-nonjson.log and eset-audit.log are local diagnostics: every
       message they tell of is in the event files) -->
  <localfile><log_format>syslog</log_format><location>/var/log/syslog</location><only-future-events max-size="2GB">no</only-future-events></localfile>
  <localfile><log_format>syslog</log_format><location>/var/log/auth.log</location><only-future-events max-size="2GB">no</only-future-events></localfile>
  <localfile><log_format>syslog</log_format><location>/var/log/esetlog/kernel.log</location><only-future-events max-size="2GB">no</only-future-events></localfile>
  <localfile><log_format>syslog</log_format><location>/var/log/esetlog/firewall.log</location><only-future-events max-size="2GB">no</only-future-events></localfile>
  <localfile><log_format>syslog</log_format><location>/var/log/dpkg.log</location><only-future-events max-size="2GB">no</only-future-events></localfile>
  <localfile><log_format>syslog</log_format><location>/var/ossec/logs/ossec.log</location><only-future-events max-size="2GB">no</only-future-events></localfile>
  <localfile><log_format>syslog</log_format><location>/var/log/esetlog/eset-rejected.log</location><only-future-events max-size="2GB">no</only-future-events></localfile>
  <localfile><log_format>syslog</log_format><location>/var/log/esetlog/rsyslogd.log</location><only-future-events max-size="2GB">no</only-future-events></localfile>
  <localfile><log_format>syslog</log_format><location>/var/log/esetlog/selfcheck.log</location><only-future-events max-size="2GB">no</only-future-events></localfile>
  <localfile><log_format>syslog</log_format><location>/var/log/esetlog/update.log</location><only-future-events max-size="2GB">no</only-future-events></localfile>
  <localfile><log_format>syslog</log_format><location>/var/log/esetlog/firstboot.log</location><only-future-events max-size="2GB">no</only-future-events></localfile>
  <!-- the kernel's audit records (auditd, CIS rules: what people do on the appliance, sudo, account changes) -->
  <localfile><log_format>audit</log_format><location>/var/log/audit/audit.log</location><only-future-events max-size="2GB">no</only-future-events></localfile>
  <localfile><log_format>syslog</log_format><location>/var/log/esetlog/trim.log</location><only-future-events max-size="2GB">no</only-future-events></localfile>
  <!-- the state the appliance reports every 15 minutes (esetlog-state, rules 100627, 100688 and 100689): one JSON
       object a line; the reports written while the agent did not run are taken up at the saved position, as the logs
       above (from agent 4.2 on) -->
  <localfile><log_format>json</log_format><location>/var/log/esetlog/state.log</location>
    <only-future-events max-size="2GB">no</only-future-events></localfile>

  <!-- file integrity monitoring: configuration and tooling of the appliance -->
  <syscheck>
    <disabled>no</disabled>
    <frequency>86400</frequency>
    <scan_on_start>yes</scan_on_start>
    <directories check_all="yes" realtime="yes">/etc/esetlog,/etc/rsyslog.conf,/etc/nftables.conf,/usr/local/sbin,/usr/local/lib/esetlog,/etc/systemd/system</directories>
    <directories check_all="yes">/etc,/bin,/sbin,/usr/bin,/usr/sbin,/var/ossec/etc</directories>
    <ignore>/etc/mtab</ignore>
    <ignore>/etc/hosts</ignore>
    <ignore>/etc/issue</ignore>
    <ignore>/etc/resolv.conf</ignore>
    <ignore>/var/ossec/etc/authd.pass</ignore>
    <ignore>/var/ossec/etc/client.keys</ignore>
    <ignore type="sregex">^/etc/esetlog/state/</ignore>
    <ignore type="sregex">^/etc/esetlog/rsyslog-tenant.conf.new</ignore>
    <ignore type="sregex">^/etc/nftables.conf.new</ignore>
    <skip_nfs>yes</skip_nfs>
  </syscheck>

  <!-- legacy rootcheck off (signature lists from 2010, CPU on a 1 vCPU appliance; FIM and SCA cover the role) -->
  <rootcheck><disabled>yes</disabled></rootcheck>

  <!-- SCA: the CIS policies the agent ships for its system (Debian 13 from agent 4.14 on) -->
  <sca>
    <enabled>yes</enabled>
    <scan_on_start>yes</scan_on_start>
    <interval>24h</interval>
    <skip_nfs>yes</skip_nfs>
  </sca>

  <!-- daily inventory; everything else off (no remote command execution, no remote upgrades) -->
  <wodle name="syscollector">
    <disabled>no</disabled>
    <interval>24h</interval>
    <scan_on_start>yes</scan_on_start>
    <hardware>yes</hardware>
    <os>yes</os>
    <network>yes</network>
    <packages>yes</packages>
    <ports all="no">yes</ports>
    <processes>no</processes>
  </wodle>
  <wodle name="cis-cat"><disabled>yes</disabled></wodle>
  <wodle name="osquery"><disabled>yes</disabled></wodle>
  <wodle name="docker-listener"><disabled>yes</disabled></wodle>
  <active-response><disabled>yes</disabled></active-response>
  <agent-upgrade><enabled>no</enabled></agent-upgrade>

  <logging><log_format>plain</log_format></logging>
</ossec_config>
