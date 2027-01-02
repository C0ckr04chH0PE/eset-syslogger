# Installation with screenshots: a Wazuh cluster of two nodes, an HA pair of two appliances

The pictures come from a test installation of version 1.0.0, the step with the Wazuh agent version from one of
version 1.5.1, which added it. The addresses and MAC addresses of the test network are blurred; the captions say
what goes into each field. Every step opens with a click on its title.

What you need:

* a Wazuh cluster (here a master and a worker node) installed as the
  [Wazuh documentation](https://documentation.wazuh.com/current/installation-guide/) describes, of the minor version
  of the agent the installer ISO carries or a newer one (its release notes name it; a 4.14.9 cluster takes a 4.14.12
  agent, a 4.13 cluster does not); for an older cluster, choose its version in the wizard of each node (the first
  start downloads it) or run `sudo esetlog agent-upgrade <the cluster's version>` on each appliance after the
  installation ([INSTALLER.md](INSTALLER.md));
* two VMs, each with two network interfaces (WAN or DMZ towards ESET, LAN towards Wazuh): 1 vCPU, 1 GB of memory and a
  15 GB disk, or 2 vCPU, 4 GB and 20 GB with ESET's products on the appliance ([EDR.md](EDR.md));
* the installer ISO from the [releases page](https://github.com/C0ckr04chH0PE/eset-syslogger/releases/latest),
  checked as the [README](../README.md#verifying-a-download) describes;
* one more address on the WAN side for the shared address of the pair, and on the
  edge a forward of TCP 6514 to it ([HA.md](HA.md));
* in ESET PROTECT, the right to change the Syslog Forwarder settings.

## 1. Prepare the Wazuh cluster

<details>
<summary>The cluster</summary>

A Wazuh cluster with a master and a worker node (the cluster setup itself is Wazuh's; see its documentation).

![c01 cluster master](img/install/wazuh/c01-cluster-master.png)

The worker node points to the master.

![c02 cluster worker](img/install/wazuh/c02-cluster-worker.png)
</details>

<details>
<summary>Rules and agent group on the master node</summary>

Rules and group go to the master node only.

![c03 master rules group](img/install/wazuh/c03-master-rules-group.png)
</details>

<details>
<summary>The worker receives them</summary>

The cluster copies the rules and the group to the worker within seconds.

![c04 worker synced](img/install/wazuh/c04-worker-synced.png)
</details>

<details>
<summary>Enrollment password on every node</summary>

Master node: `use_password` and `authd.pass`, then a restart.

![c05 master password](img/install/wazuh/c05-master-password.png)

Worker node: the same password. The cluster does not copy `authd.pass`, and each node checks the password itself.

![c06 worker password](img/install/wazuh/c06-worker-password.png)
</details>

## 2. Start the installer

<details>
<summary>Boot menu</summary>

Start each VM from the ISO. Install node A first.

![grub menu](img/install/boot/grub-menu.png)
</details>

## 3. Node A: the wizard

<details>
<summary>Start</summary>

The welcome screen lists the eight parts of the wizard. Nothing is written to the disk before the final
confirmation.

![welcome](img/install/ha-a/001-welcome.png)

The installer checks the medium against its checksums first.

![medium check](img/install/ha-a/002-medium-check.png)
</details>

<details>
<summary>Part 1 of 8: target disk</summary>

The target disk. Everything on it is erased.

![disk](img/install/ha-a/003-disk.png)
</details>

<details>
<summary>Part 2 of 8: network</summary>

The interface on the WAN or DMZ side, where ESET connects.

![wan nic](img/install/ha-a/004-wan-nic.png)

The interface on the LAN side, towards Wazuh and the administrators.

![lan nic](img/install/ha-a/005-lan-nic.png)

Static address of the WAN side with its prefix.

![wan addr](img/install/ha-a/006-wan-addr.png)

Default gateway on the WAN side.

![wan gw](img/install/ha-a/007-wan-gw.png)

Static address of the LAN side with its prefix.

![lan addr](img/install/ha-a/008-lan-addr.png)

Address of the Wazuh manager, or of the first node of a cluster.

![node1](img/install/ha-a/009-node1.png)

Second node of the Wazuh cluster.

![node2](img/install/ha-a/010-node2.png)

An empty answer ends the list: two Wazuh nodes.

![node3 empty](img/install/ha-a/011-node3-empty.png)

First DNS resolver, reached through the WAN side.

![dns1](img/install/ha-a/012-dns1.png)

Second DNS resolver (may stay empty).

![dns2](img/install/ha-a/013-dns2.png)

First time server (empty: the clock of the hypervisor).

![ntp1](img/install/ha-a/014-ntp1.png)

Second time server.

![ntp2](img/install/ha-a/015-ntp2.png)

Operating mode: node A of an HA pair. Install node A first.

![ha mode](img/install/ha-a/016-ha-mode.png)

LAN address of the other node of the pair.

![ha peer](img/install/ha-a/017-ha-peer.png)

The shared address on the WAN side, the same value on both nodes. Only the active node holds it, and ESET connects
to it.

![ha vip](img/install/ha-a/018-ha-vip.png)

Pairing password, the same on both nodes. It is used once at the first start and then deleted.

![ha pass1](img/install/ha-a/019-ha-pass1.png)

The pairing password again.

![ha pass2](img/install/ha-a/020-ha-pass2.png)
</details>

<details>
<summary>Part 3 of 8: identity</summary>

The name ESET connects to. The wizard refuses the documentation names under example.com; `syslog.corp.example`
stands for your real name in these pictures.

![identity](img/install/ha-a/021-identity.png)

Optional public IPv4 address for the certificate (203.0.113.10 is a documentation address).

![cert ip](img/install/ha-a/022-cert-ip.png)

Time zone of the appliance.

![timezone](img/install/ha-a/023-timezone.png)
</details>

<details>
<summary>Part 4 of 8: ESET and updates</summary>

ESET PROTECT region: it decides which ESET source addresses may connect on port 6514.

![region](img/install/ha-a/024-region.png)

ESET Cloud Office Security data center, or none.

![ecos region](img/install/ha-a/025-ecos-region.png)

Optional address allowed to send test events, for example an administrator's workstation.

![test sources](img/install/ha-a/026-test-sources.png)

Debian mirrors for the first start and the daily updates.

![mirror](img/install/ha-a/027-mirror.png)

Local hour of the daily update window.

![update hour](img/install/ha-a/028-update-hour.png)

How many days event files are kept on the appliance.

![retention](img/install/ha-a/029-retention.png)

ESET's own products on the appliance: now (with a download link from ESET PROTECT), later with `esetlog
edr-install`, or not at all. These pictures take "later".

![eset](img/install/ha-a/030-eset.png)
</details>

<details>
<summary>Part 5 of 8: Wazuh agent</summary>

Name of the Wazuh agent, unique on the manager.

![agent name](img/install/ha-a/031-agent-name.png)

Wazuh agent group. Create it on the manager before the first start.

![agent group](img/install/ha-a/032-agent-group.png)

The version of the Wazuh agent: the one on this medium (Enter), or another Wazuh 4 version for an older manager,
downloaded at the first start from packages.wazuh.com.

![agent version](img/install/ha-a/032b-agent-version.png)

The enrollment password of the manager (`authd.pass`).

![enroll pass1](img/install/ha-a/033-enroll-pass1.png)

The enrollment password again.

![enroll pass2](img/install/ha-a/034-enroll-pass2.png)
</details>

<details>
<summary>Part 6 of 8: administrator account</summary>

Administrator account for the console and SSH. root stays locked.

![admin user](img/install/ha-a/035-admin-user.png)

Its password: at least 14 characters, with a lower-case and an upper-case letter, a digit and another character.

![admin pass1](img/install/ha-a/036-admin-pass1.png)

The password again.

![admin pass2](img/install/ha-a/037-admin-pass2.png)
</details>

<details>
<summary>Part 7 of 8: administrative SSH</summary>

Administrative SSH on the LAN interface (default No).

![ssh question](img/install/ha-a/038-ssh-question.png)

Network or address allowed to connect over SSH.

![ssh from](img/install/ha-a/039-ssh-from.png)

Public key of the administrator. Left empty, the account password works until a key is added.

![ssh key](img/install/ha-a/040-ssh-key.png)
</details>

<details>
<summary>Part 8 of 8: certificate and root CA</summary>

Validity of the private root CA.

![ca years](img/install/ha-a/041-ca-years.png)

Validity of the server certificate.

![cert years](img/install/ha-a/042-cert-years.png)

The CA key is stored encrypted. Its passphrase is needed only to renew the server certificate.

![pki notice](img/install/ha-a/043-pki-notice.png)

Passphrase of the CA key (at least 16 characters).

![ca pass1](img/install/ha-a/044-ca-pass1.png)

The passphrase again.

![ca pass2](img/install/ha-a/045-ca-pass2.png)
</details>

<details>
<summary>Summary and installation</summary>

Summary of all answers. Check it, then choose Yes.

![summary](img/install/ha-a/046-summary.png)

The appliance image is written to the disk.

![installing](img/install/ha-a/047-installing.png)

Next steps, with the SHA-256 fingerprint of the root CA.

![finished](img/install/ha-a/048-finished.png)

The root CA certificate for ESET PROTECT (`esetlog show-ca` prints it again later).

![root ca](img/install/ha-a/049-root-ca.png)

Restart into the installed appliance. The medium is ejected.

![reboot question](img/install/ha-a/050-reboot-question.png)
</details>

## 4. Node B: the wizard

Node B asks no identity, certificate, ESET, enrollment or CA questions: it takes them from node A at the pairing.

<details>
<summary>Start</summary>

The welcome screen lists the eight parts of the wizard. Nothing is written to the disk before the final
confirmation.

![welcome](img/install/ha-b/001-welcome.png)

The installer checks the medium against its checksums first.

![medium check](img/install/ha-b/002-medium-check.png)
</details>

<details>
<summary>Part 1 of 8: target disk</summary>

The target disk. Everything on it is erased.

![disk](img/install/ha-b/003-disk.png)
</details>

<details>
<summary>Part 2 of 8: network</summary>

The interface on the WAN or DMZ side, where ESET connects.

![wan nic](img/install/ha-b/004-wan-nic.png)

The interface on the LAN side, towards Wazuh and the administrators.

![lan nic](img/install/ha-b/005-lan-nic.png)

Static address of the WAN side with its prefix.

![wan addr](img/install/ha-b/006-wan-addr.png)

Default gateway on the WAN side.

![wan gw](img/install/ha-b/007-wan-gw.png)

Static address of the LAN side with its prefix.

![lan addr](img/install/ha-b/008-lan-addr.png)

Address of the Wazuh manager, or of the first node of a cluster.

![node1](img/install/ha-b/009-node1.png)

Second node of the Wazuh cluster.

![node2](img/install/ha-b/010-node2.png)

An empty answer ends the list: two Wazuh nodes.

![node3 empty](img/install/ha-b/011-node3-empty.png)

First DNS resolver, reached through the WAN side.

![dns1](img/install/ha-b/012-dns1.png)

Second DNS resolver (may stay empty).

![dns2](img/install/ha-b/013-dns2.png)

First time server (empty: the clock of the hypervisor).

![ntp1](img/install/ha-b/014-ntp1.png)

Second time server.

![ntp2](img/install/ha-b/015-ntp2.png)

Operating mode: node B of an HA pair. Node B takes the certificate and the settings from node A.

![ha mode](img/install/ha-b/016-ha-mode.png)

LAN address of the other node of the pair.

![ha peer](img/install/ha-b/017-ha-peer.png)

The shared address on the WAN side, the same value on both nodes. Only the active node holds it, and ESET connects
to it.

![ha vip](img/install/ha-b/018-ha-vip.png)

Pairing password, the same on both nodes. It is used once at the first start and then deleted.

![ha pass1](img/install/ha-b/019-ha-pass1.png)

The pairing password again.

![ha pass2](img/install/ha-b/020-ha-pass2.png)
</details>

<details>
<summary>Part 3 of 8: identity</summary>

Time zone of the appliance.

![timezone](img/install/ha-b/021-timezone.png)
</details>

<details>
<summary>Part 4 of 8: ESET and updates</summary>

Debian mirrors for the first start and the daily updates.

![mirror](img/install/ha-b/022-mirror.png)

ESET's own products on the appliance: now (with a download link from ESET PROTECT), later with `esetlog
edr-install`, or not at all. These pictures take "later".

![eset](img/install/ha-b/023-eset.png)
</details>

<details>
<summary>Part 5 of 8: Wazuh agent</summary>

Name of the Wazuh agent, unique on the manager.

![agent name](img/install/ha-b/024-agent-name.png)

The version of the Wazuh agent, as on node A: each node has its own agent.
</details>

<details>
<summary>Part 6 of 8: administrator account</summary>

Administrator account for the console and SSH. root stays locked.

![admin user](img/install/ha-b/025-admin-user.png)

Its password: at least 14 characters, with a lower-case and an upper-case letter, a digit and another character.

![admin pass1](img/install/ha-b/026-admin-pass1.png)

The password again.

![admin pass2](img/install/ha-b/027-admin-pass2.png)
</details>

<details>
<summary>Part 7 of 8: administrative SSH</summary>

Administrative SSH on the LAN interface (default No).

![ssh question](img/install/ha-b/028-ssh-question.png)

Network or address allowed to connect over SSH.

![ssh from](img/install/ha-b/029-ssh-from.png)

Public key of the administrator. Left empty, the account password works until a key is added.

![ssh key](img/install/ha-b/030-ssh-key.png)
</details>

<details>
<summary>Summary and installation</summary>

Summary of all answers. Check it, then choose Yes.

![summary](img/install/ha-b/031-summary.png)

The appliance image is written to the disk.

![installing](img/install/ha-b/032-installing.png)

Next steps, with the SHA-256 fingerprint of the root CA.

![finished](img/install/ha-b/033-finished.png)

Restart into the installed appliance. The medium is ejected.

![reboot question](img/install/ha-b/034-reboot-question.png)
</details>

## 5. First start and pairing

<details>
<summary>First start</summary>

Node A at its first start: the pair settings, then the CIS settings.

![first start a](img/install/ha/first-start-a.png)

Node B starts with a temporary certificate until it is paired. Its Wazuh agent starts once node A's settings have
brought the enrollment password: until then `wazuh-agent` is not active on node B (the banner, `esetlog status`,
`esetlog doctor`; the self-check warns that it has no enrollment password or key yet), and the manager sees no
enrollment of node B without a password.

![first start b](img/install/ha/first-start-b.png)
</details>

<details>
<summary>The pair</summary>

The nodes pair by themselves once both are up. Node A is active and holds the shared address.

![login screen a](img/install/ha/login-screen-a.png)

Node B is the standby node and takes over when node A fails.

![login screen b](img/install/ha/login-screen-b.png)
</details>

## 6. ESET

ESET connects to the shared address (or the name that points to it), never to a node. Both nodes have the same root
CA and chain: `sudo esetlog show-ca` and `sudo esetlog show-chain` on node A print them.

The pictures of the ESET consoles, and those of the ESET events in Wazuh under Check, come from a test HA pair that
receives the real export of ESET PROTECT and ESET Cloud Office Security (agent names `eset-ha-a` and `eset-ha-b`).
The address of the appliance, the tenant and the certificates are blurred. [ESET.md](ESET.md) explains every
setting.

<details>
<summary>ESET PROTECT: Syslog Forwarder</summary>

Integrations > Marketplace: CONNECT on the Syslog Forwarder card (permission set "Settings" or "Integrations &
Marketplace").

![protect integrations](img/install/eset/protect-integrations.png)

General settings: a name of your choice, format of payload JSON, format of envelope Syslog, minimal log level
Information, the name of the appliance or its public address (for a pair the shared address), port 6514,
octet-counted framing on.

![protect general settings](img/install/eset/protect-general-settings.png)

Log Settings and Certificate: the event types, Validate CA Root certificates on, and the root CA that `sudo esetlog
show-ca` prints (the lines from BEGIN CERTIFICATE to END CERTIFICATE).

![protect log settings](img/install/eset/protect-log-settings.png)

Summary: TEST LOG sends a test message, FINISH saves the integration. ESET PROTECT applies it within about ten
minutes.

![protect summary](img/install/eset/protect-summary.png)

The answer to TEST LOG. In Wazuh the test message raises rule 100508 (see Check).

![protect test log sent](img/install/eset/protect-test-log-sent.png)
</details>

<details>
<summary>ESET Cloud Office Security: Syslogs</summary>

Settings > Syslogs: NEW SYSLOG.

![ecos syslogs](img/install/eset/ecos-syslogs.png)

A name, Enabled, the tenants whose messages go to Wazuh, format JSON, the name of the appliance or its public
address, port 6514, and **Terminate the log with newline character** on: ECOS does not count octets, so without a
line feed the messages that follow each other on an open connection run together.

![ecos settings](img/install/eset/ecos-settings.png)

The detections to log, all optional fields, Send audit logs on, and Use custom certificate on, with the chain that
`sudo esetlog show-chain` prints: the server certificate followed by the root CA (ECOS refuses the root CA alone).
The picture shows a saved definition: a new one has CREATE SYSLOG in place of SAVE CHANGES and DELETE.

![ecos detections certificate](img/install/eset/ecos-detections-certificate.png)

SEND TEST LOG: in Wazuh the test message raises rule 100632 (see Check). CREATE SYSLOG saves a new definition, SAVE
CHANGES an edited one.

![ecos test log sent](img/install/eset/ecos-test-log-sent.png)
</details>

## 7. Check

<details>
<summary>On the appliances</summary>

`sudo esetlog ha status` on node A.

![ha status a](img/install/ha/ha-status-a.png)

`sudo esetlog ha status` on node B.

![ha status b](img/install/ha/ha-status-b.png)

`sudo esetlog status` on the active node, the first part.

![status a](img/install/ha/status-a.png)

`sudo esetlog doctor`, the end with the checks of the pair.

![doctor a](img/install/ha/doctor-a.png)
</details>

<details>
<summary>On the Wazuh cluster</summary>

Both agents are active; each reports to one node of the cluster.

![v11 cluster agents](img/install/wazuh/v11-cluster-agents.png)

The roles of the nodes, and a test event sent to the shared address.

![v12 alerts](img/install/wazuh/v12-alerts.png)

The agents in the Wazuh dashboard.

![dashboard agents pair](img/install/wazuh/dashboard-agents-pair.png)

Their alerts (Threat Hunting, Events).

![dashboard events pair](img/install/wazuh/dashboard-events-pair.png)
</details>

<details>
<summary>ESET events in Wazuh</summary>

The test messages of both consoles arrive through the test pair of the ESET part (Threat Hunting, Events): rule
100508 from ESET PROTECT, rule 100632 from ESET Cloud Office Security.

![dashboard eset tests](img/install/wazuh/dashboard-eset-tests.png)

The alert of the ESET PROTECT test in `alerts.json` on the manager. `full_log` is the event as the appliance wrote
it: the JSON object of ESET with `collector_id` (a hash of the event) and the label `eset_collector` (the agent name
of the appliance) added; `data` holds the decoded fields.

![eset alert protect test](img/install/wazuh/eset-alert-protect-test.png)

The same event in the dashboard (Document Details).

![dashboard eset protect details](img/install/wazuh/dashboard-eset-protect-details.png)

The alert of the ESET Cloud Office Security test: the JSON object of ECOS, unchanged, with the same two members
added.

![eset alert ecos test](img/install/wazuh/eset-alert-ecos-test.png)

The same event in the dashboard.

![dashboard eset ecos details](img/install/wazuh/dashboard-eset-ecos-details.png)

ESET PROTECT sends HEARTBEAT messages on each open connection (rule 100602, level 3): the transmission works even
when no event happens.

![dashboard eset heartbeats](img/install/wazuh/dashboard-eset-heartbeats.png)

A heartbeat is not JSON: the appliance keeps the line as received in `message`, inside a small JSON object with the
source address and the time of receipt.

![eset alert heartbeat](img/install/wazuh/eset-alert-heartbeat.png)
</details>
