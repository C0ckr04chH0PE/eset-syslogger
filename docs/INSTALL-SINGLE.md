# Installation with screenshots: one Wazuh manager, one appliance

The pictures come from a test installation of version 1.0.0, the step with the Wazuh agent version from one of
version 1.5.1, which added it. The addresses and MAC addresses of the test network are blurred; the captions say
what goes into each field. Every step opens with a click on its title.

What you need:

* a Wazuh manager installed as the [Wazuh documentation](https://documentation.wazuh.com/current/installation-guide/)
  describes, of the minor version of the agent the installer ISO carries or a newer one (its release notes name it;
  a 4.14.9 manager takes a 4.14.12 agent, a 4.13 manager does not); for an older manager, choose its version in the
  wizard (the first start downloads it) or run `sudo esetlog agent-upgrade <the manager's version>` on the appliance
  after the installation ([INSTALLER.md](INSTALLER.md));
* a VM with two network interfaces (WAN or DMZ towards ESET, LAN towards Wazuh): 1 vCPU, 1 GB of memory and a
  15 GB disk, or 2 vCPU, 4 GB and 20 GB with ESET's products on the appliance ([EDR.md](EDR.md));
* the installer ISO from the [releases page](https://github.com/C0ckr04chH0PE/eset-syslogger/releases/latest),
  checked as the [README](../README.md#verifying-a-download) describes, attached to the VM;
* in ESET PROTECT, the right to change the Syslog Forwarder settings.

## 1. Prepare the Wazuh manager

<details>
<summary>Rules</summary>

Copy `wazuh/eset-syslogger-rules.xml` of the release into `/var/ossec/etc/rules/`, owner root:wazuh, mode 660, and
test the configuration.

![w01 rules](img/install/wazuh/w01-rules.png)
</details>

<details>
<summary>Agent group</summary>

Create the group the wizard names (default `eset-syslogger`).

![w02 group](img/install/wazuh/w02-group.png)
</details>

<details>
<summary>Enrollment password</summary>

The appliance enrolls only with a password: switch `use_password` on and put the password into `authd.pass`. The
wizard asks for the same value.

![w03 enrollment password](img/install/wazuh/w03-enrollment-password.png)
</details>

<details>
<summary>Restart the manager</summary>

Restart the manager. Allow 1514/tcp and 1515/tcp from the LAN address of the appliance on its firewall.

![w04 restart](img/install/wazuh/w04-restart.png)
</details>

## 2. Start the installer

<details>
<summary>Boot menu</summary>

Start the VM from the ISO. The first entry runs the installer; when an installed appliance is found on a disk, it
starts by itself after the timeout.

![grub menu](img/install/boot/grub-menu.png)
</details>

## 3. The wizard

<details>
<summary>Start</summary>

The welcome screen lists the eight parts of the wizard. Nothing is written to the disk before the final
confirmation.

![welcome](img/install/single/001-welcome.png)

The installer checks the medium against its checksums first.

![medium check](img/install/single/002-medium-check.png)
</details>

<details>
<summary>Part 1 of 8: target disk</summary>

The target disk. Everything on it is erased.

![disk](img/install/single/003-disk.png)
</details>

<details>
<summary>Part 2 of 8: network</summary>

The interface on the WAN or DMZ side, where ESET connects.

![wan nic](img/install/single/004-wan-nic.png)

The interface on the LAN side, towards Wazuh and the administrators.

![lan nic](img/install/single/005-lan-nic.png)

Static address of the WAN side with its prefix.

![wan addr](img/install/single/006-wan-addr.png)

Default gateway on the WAN side.

![wan gw](img/install/single/007-wan-gw.png)

Static address of the LAN side with its prefix.

![lan addr](img/install/single/008-lan-addr.png)

Address of the Wazuh manager, or of the first node of a cluster.

![node1](img/install/single/009-node1.png)

An empty answer ends the list: one Wazuh node.

![node2 empty](img/install/single/010-node2-empty.png)

First DNS resolver, reached through the WAN side.

![dns1](img/install/single/011-dns1.png)

Second DNS resolver (may stay empty).

![dns2](img/install/single/012-dns2.png)

First time server (empty: the clock of the hypervisor).

![ntp1](img/install/single/013-ntp1.png)

Second time server.

![ntp2](img/install/single/014-ntp2.png)

Operating mode: one appliance, no HA pair.

![ha mode](img/install/single/015-ha-mode.png)
</details>

<details>
<summary>Part 3 of 8: identity</summary>

The name ESET connects to. The wizard refuses the documentation names under example.com; `syslog.corp.example`
stands for your real name in these pictures.

![identity](img/install/single/016-identity.png)

Optional public IPv4 address for the certificate (203.0.113.10 is a documentation address).

![cert ip](img/install/single/017-cert-ip.png)

Time zone of the appliance.

![timezone](img/install/single/018-timezone.png)
</details>

<details>
<summary>Part 4 of 8: ESET and updates</summary>

ESET PROTECT region: it decides which ESET source addresses may connect on port 6514.

![region](img/install/single/019-region.png)

ESET Cloud Office Security data center, or none.

![ecos region](img/install/single/020-ecos-region.png)

Optional address allowed to send test events, for example an administrator's workstation.

![test sources](img/install/single/021-test-sources.png)

Debian mirrors for the first start and the daily updates.

![mirror](img/install/single/022-mirror.png)

Local hour of the daily update window.

![update hour](img/install/single/023-update-hour.png)

How many days event files are kept on the appliance.

![retention](img/install/single/024-retention.png)

ESET's own products on the appliance: now (with a download link from ESET PROTECT), later with `esetlog
edr-install`, or not at all. These pictures take "later".

![eset](img/install/single/025-eset.png)
</details>

<details>
<summary>Part 5 of 8: Wazuh agent</summary>

Name of the Wazuh agent, unique on the manager.

![agent name](img/install/single/026-agent-name.png)

Wazuh agent group. Create it on the manager before the first start.

![agent group](img/install/single/027-agent-group.png)

The version of the Wazuh agent: the one on this medium (Enter), or another Wazuh 4 version for an older manager,
downloaded at the first start from packages.wazuh.com.

![agent version](img/install/single/027b-agent-version.png)

The enrollment password of the manager (`authd.pass`).

![enroll pass1](img/install/single/028-enroll-pass1.png)

The enrollment password again.

![enroll pass2](img/install/single/029-enroll-pass2.png)
</details>

<details>
<summary>Part 6 of 8: administrator account</summary>

Administrator account for the console and SSH. root stays locked.

![admin user](img/install/single/030-admin-user.png)

Its password: at least 14 characters, with a lower-case and an upper-case letter, a digit and another character.

![admin pass1](img/install/single/031-admin-pass1.png)

The password again.

![admin pass2](img/install/single/032-admin-pass2.png)
</details>

<details>
<summary>Part 7 of 8: administrative SSH</summary>

Administrative SSH on the LAN interface (default No).

![ssh question](img/install/single/033-ssh-question.png)

Network or address allowed to connect over SSH.

![ssh from](img/install/single/034-ssh-from.png)

Public key of the administrator. Left empty, the account password works until a key is added.

![ssh key](img/install/single/035-ssh-key.png)
</details>

<details>
<summary>Part 8 of 8: certificate and root CA</summary>

Validity of the private root CA.

![ca years](img/install/single/036-ca-years.png)

Validity of the server certificate.

![cert years](img/install/single/037-cert-years.png)

The CA key is stored encrypted. Its passphrase is needed only to renew the server certificate.

![pki notice](img/install/single/038-pki-notice.png)

Passphrase of the CA key (at least 16 characters).

![ca pass1](img/install/single/039-ca-pass1.png)

The passphrase again.

![ca pass2](img/install/single/040-ca-pass2.png)
</details>

<details>
<summary>Summary and installation</summary>

Summary of all answers. Check it, then choose Yes.

![summary](img/install/single/041-summary.png)

The appliance image is written to the disk.

![installing](img/install/single/042-installing.png)

Next steps, with the SHA-256 fingerprint of the root CA.

![finished](img/install/single/043-finished.png)

The root CA certificate for ESET PROTECT (`esetlog show-ca` prints it again later).

![root ca](img/install/single/044-root-ca.png)

Restart into the installed appliance. The medium is ejected.

![reboot question](img/install/single/045-reboot-question.png)
</details>

## 4. First start

<details>
<summary>First start</summary>

The first start installs the packages, applies the CIS settings and restarts once by itself (one to six minutes).

![first start](img/install/single/first-start.png)

After the restart the console shows the status of the appliance above the login prompt.

![login screen](img/install/single/login-screen.png)
</details>

## 5. ESET

<details>
<summary>Root CA for ESET PROTECT</summary>

Log in as the administrator: `sudo esetlog show-ca` prints the root CA with its fingerprint. ESET Cloud Office
Security takes the chain that `sudo esetlog show-chain` prints instead.

![show ca](img/install/single/show-ca.png)
</details>

The pictures of the ESET consoles, and those of the ESET events in Wazuh under Check, come from a test HA pair that
receives the real export of ESET PROTECT and ESET Cloud Office Security (agent names `eset-ha-a` and `eset-ha-b`); a
single appliance is set up the same way. The address of the appliance, the tenant and the certificates are blurred.
[ESET.md](ESET.md) explains every setting.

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

## 6. Check

<details>
<summary>On the appliance</summary>

The status after the login.

![after login](img/install/single/after-login.png)

`sudo esetlog status`, the first part.

![status](img/install/single/status.png)

`sudo esetlog doctor`: OK, notes and failures with hints.

![doctor](img/install/single/doctor.png)
</details>

<details>
<summary>On the Wazuh manager</summary>

The agent is active and in its group.

![v01 agent](img/install/wazuh/v01-agent.png)

A test event sent with `tests/send-test-event.sh` from an address of the test sources arrives as an alert.

![v02 alerts](img/install/wazuh/v02-alerts.png)

The same in the Wazuh dashboard (Threat Hunting, Events).

![dashboard events single](img/install/wazuh/dashboard-events-single.png)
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
