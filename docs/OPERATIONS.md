# Operations

## Console tool

`esetlog` is run by the administrator account on the console or over SSH; it switches to root through `sudo` by
itself and asks for the administrator's password (root is locked, there is no passwordless sudo). `esetlog help`
lists the same commands:

| Command | Purpose |
|---|---|
| `esetlog status` | services (the Wazuh agent shows "activating" while its start waits for the manager), agent state, the Wazuh server nodes and the one the agent is connected to, what the manager has confirmed, certificate expiry, listener, tenants seen, last heartbeat and events, self-check warnings, files, firewall counters, disk |
| `esetlog doctor` / `selfcheck-now` | pass/fail health check with hints, including the SSH login mode as sshd applies it (`sshd -T`) / run the periodic self-check now and show its last warnings |
| `esetlog test-tls` / `version` | local TLS handshake on 127.0.0.1:6514 / appliance version |
| `esetlog show-ca` / `show-chain` | the root CA PEM to paste into the ESET PROTECT console, with its SHA-256 fingerprint / the server certificate and the root CA, the chain ESET Cloud Office Security takes (paste it again after `cert-renew`) |
| `esetlog show-cert` / `show-config` | server certificate details / the active configuration without secrets |
| `esetlog tail` | follow the event file the receiver writes: the file of the current UTC hour, or the pinned file while event reading is paused or the agent is not running |
| `esetlog nonjson [n]` / `rejected [n]` | messages that were not a complete JSON event (shortened by ESET, CEF, LEEF, other text; they are forwarded all the same) / messages rejected by the tenant filter |
| `esetlog fw` / `fw-reload` / `fw-log [n]` | active firewall ruleset / re-render from the configuration and reload / recent drops |
| `esetlog wazuh-log [n]` / `wazuh-restart` | agent log / queue an agent restart (it waits up to 45 seconds for the manager's confirmation of what was read, and the agent starts once the manager answers) |
| `esetlog retention-now` / `update-now` | run the retention job verbosely / run the OS update window now |
| `esetlog upgrade <file>` / `upgrade status` / `upgrade rollback` | install a signed upgrade package of the appliance / show the versions / go back to the version before the last upgrade ("Upgrading the appliance") |
| `esetlog agent-upgrade <version>` | install an exact Wazuh agent version from packages.wazuh.com and pin it again (the repository is opened in the firewall for this run only; apt verifies it with the key shipped in the appliance) |
| `esetlog set-region [code\|none]` / `set-sources "ip ..."` / `set-test-sources "ip ..."` | ESET PROTECT source allow-list from the region table (`eu`, `de`, `us`, `ca`, `jp`; without a code the regions are listed; `none` when only ESET Cloud Office Security sends) or a custom list / extra test sources (`""` = none); firewall and receiver reloaded |
| `esetlog set-ecos-region [code\|none]` | ESET Cloud Office Security source address by data center (`ca`, `de`, `eu`, `us`; without a code they are listed; `none` when it is not used); one of the two services at least stays configured |
| `esetlog task-types` | what the appliance knows of ESET client tasks: types set by hand, types learned from the console's audit entries that created the tasks, runs written without a type ("Client tasks" below) |
| `esetlog set-task-type "<name>" "<type>"` / `del-task-type "<name>"` | the type of a task's runs set by hand, for a task created before the appliance was installed (without arguments: the list of types) / remove it |
| `esetlog set-tenant "<id> [<id> ...]"` | accept only these ESET PROTECT tenants (the `tenant=` values of the audit log, up to eight; `""` = any); pin every tenant `esetlog status` lists for your console: the endpoint events can come under the company's tenant and the console's audit log under the one above it; messages from the ESET Cloud Office Security addresses are not filtered |
| `esetlog set-wazuh <ip>[,<ip>...] [group]` | change the Wazuh manager, or the nodes of one cluster in the order the agent tries them (firewall, agent configuration, LAN routes), and optionally the agent group; the rules of the installer apply (at most five nodes, none twice, none in the WAN subnet), and nodes outside the LAN subnet need the LAN-side gateway first |
| `esetlog set-lan-gw <address>` | set the router on the LAN subnet through which Wazuh nodes and SSH sources outside that subnet are reached (`""` = none; refused while a node needs it) |
| `esetlog set-agent-name <name>` | change the agent name; the agent enrolls again under it (the entry under the old name stays on the manager until removed there) |
| `esetlog set-enroll-password` / `set-manager-ca` | set the manager's enrollment password / paste the manager CA so that enrollment verifies the manager |
| `esetlog set-retention <days>` / `set-update-hour <0-23>` | keep event files for 7 to 14 days / the local hour of the daily update window |
| `esetlog set-dns <ip> [ip]` / `set-ntp <ip> [ip]\|none` / `set-timezone <name>` | DNS resolvers / time servers (none: the hypervisor's clock) / time zone; firewall and services follow |
| `esetlog ha role [--short]` | HA pair: the role of this node, MASTER (active), BACKUP (standby) or FAULT (not eligible); `--short` prints the word only |
| `esetlog ha status` / `ha log [n]` | HA pair ([HA.md](HA.md)): both nodes, the role, the health check, the channel, settings and certificate in step / the events of the pair |
| `esetlog ha switchover [--force]` / `ha hold on\|off` | the active node hands the shared address to the other node / keep this node standby for maintenance |
| `esetlog ha sync` / `ha pair` / `ha enable a\|b <peer> <vip/prefix>` | send this node's shared settings and certificate to the other node / pair again (asks the pairing password) / make an appliance that runs alone a node of a pair |
| `esetlog ha prefer a\|b\|none` | the preferred active node of an HA pair: it takes the role back after the daily update of both nodes |
| `esetlog edr-status` / `edr-install [<link\|file>]` / `edr-remove` / `edr-recommend on\|off` | ESET's products on the appliance ([EDR.md](EDR.md)): state / install from the download link of an ESET PROTECT installer or from a file / remove / recommend them while missing, or not |
| `esetlog ssh-enable ["<pubkey>"] [from]` | enable administrative SSH from the LAN (without a key: the account password until a key is added with `ssh-copy-id`; default source: the LAN subnet); firewall and LAN routes updated |
| `esetlog ssh-keys-only` / `ssh-disable` | keys only from now on (refused while no key is installed) / SSH off: server disabled and masked, the administrator's key removed |
| `esetlog seed-apply` | take the identity (`FQDN`, `CERT_IP_SAN`, `CERT_DAYS`) and the TLS material from an attached seed ISO (build-host workflow); every other setting stays |
| `esetlog cert-renew [days]` | new server certificate from the encrypted root CA on the appliance (asks the passphrase; whole days, default `CERT_DAYS`); restarts rsyslog and checks a local TLS handshake |
| `esetlog cert-export-ca` / `cert-forget-ca` / `cert-import-ca` | print the encrypted CA key and the CA certificate for offline storage / remove the key from the appliance / paste it back (only the key of the appliance's root CA is accepted) |

A configuration change that the firewall render or load rejects is undone: the previous configuration is written
back and applied again. Commands that restart the Wazuh agent do not wait for it (its start waits for the
manager); `esetlog status` shows when it runs.

The login screen banner shows the same key facts without logging in, in lines of at most 80 columns; on a node of an
HA pair its first line under the title is the role of the node (MASTER or BACKUP). The same text is the message of
an SSH login (`/run/esetlog/motd`, shown by `/etc/update-motd.d/10-esetlog`). It is rewritten every minute, and at
once when the role of a node changes. The screen is redrawn within a minute when a state changed (a service, the
agent's connection or node, an address, a note), otherwise at most every 10 minutes (times and counters), and only
while nobody is logged in or logging in on tty1.

## Files and logs

| Path | Content |
|---|---|
| `/var/log/eset/eset-YYYYMMDD-HH.json[.gz]` | everything received, one JSON object per line: events as ESET sent them, shortened events, heartbeats and messages in other formats (see [ESET.md](ESET.md)); UTC hourly files |
| `/var/log/esetlog/heartbeat.log` | one line per ESET HEARTBEAT (time, peer, tenant) |
| `/var/log/esetlog/eset-audit.log` | one line per received message other than a heartbeat: time, peer, tenant, status (ok/truncated/unparsed), size, type, endpoint, severity |
| `/var/log/esetlog/eset-nonjson.log` | a local copy, as received, of the messages that were not a complete JSON event |
| `/var/log/esetlog/eset-rejected.log` | messages from other ESET tenants rejected by the tenant filter |
| `/var/log/esetlog/selfcheck.log` | warnings of the periodic self-check |
| `/var/log/esetlog/rsyslogd.log` | rsyslog's own messages (TLS handshake or framing errors) |
| `/var/log/esetlog/firewall.log` | dropped packets (`nft-drop-in`, `nft-drop-out`), copied from the kernel log by `esetlog-fwlog` |
| `/var/log/esetlog/kernel.log` | the other kernel messages, copied by the same service |
| `/var/log/esetlog/update.log`, `trim.log`, `firstboot.log` | update window, post-boot trimming, first boot |
| `/var/log/esetlog/rsyslog-stats.log` | rsyslog counters every 5 minutes |
| `/var/ossec/logs/ossec.log` | the Wazuh agent's log, in UTC like the agent's state timestamps |
| `/var/lib/esetlog/` | `delivered.json`: the read positions the Wazuh manager has confirmed; self-check markers ("heartbeat seen", "events seen"); kept across reboots and log rotations |
| `/var/lib/esetlog-tasks/` | client task types: `learned` (from the audit entries that created tasks), `taught` (`esetlog set-task-type`), `unknown` (runs written without a type), `pending` (runs that waited for their task's creation when the receiver stopped) |
| `/var/log/esetlog/tasks.log` | messages of `esetlog-tasks` (an object the local socket refused is kept and sent again) |
| `/etc/esetlog/config` | the active configuration (from the wizard or `config.env`, secrets removed) |
| `/etc/esetlog/tls/` | `ca.pem`, `server.crt` (chain), `server.key` |

The Wazuh agent forwards the appliance's own logs too, from their beginning: `syslog` (every service of the
system, the appliance's own tools among them), `auth.log` (logins, sudo), `kernel.log`, `firewall.log`, `dpkg.log`
(package changes), the agent's own `ossec.log`, `eset-rejected.log`, `rsyslogd.log`, `selfcheck.log`, `update.log`,
`firstboot.log` and `trim.log`. The manager therefore also sees logins, service failures, firewall drops, updates,
retention warnings, rejected tenants, self-check warnings and what the outage guard decided (rules 100590-100623,
besides the manager's stock rules for system logs). They are delivered like the events ("Delivery to the manager"
below).

Logs rotate daily, and within the hour once they exceed 20 MB (50 MB for `syslog` and `auth.log`); 7 rotations
are kept. The logs the agent reads are rotated only while the reader runs and the manager has confirmed a
checkpoint within the last two minutes, to the agent that runs now (`esetlog-rotate`, hourly), so that a rotation
does not remove lines that wait for the manager; during an outage and in the first half minute after a start of
the agent they keep growing and the rotation is made up for at the next hour.

## Client tasks

ESET's audit entry for the run of a client task names the task, not its type. The receiver hands the audit
entries of client tasks to `esetlog-tasks` (started by rsyslog, as its user `esetlog`), which learns name and type
from the entries that create tasks and writes for every run one more object with the type (`collector_event:
task_run`, `task_type_source: learned`) through a local socket into the event files; the Wazuh rules then rate the
run by its type (wazuh/README.md, "Client tasks"). ESET sends its audit entries in batches and not in order, so a
run whose task is not known yet waits up to 5 minutes for the entry that creates the task. A task created before
the appliance was installed (the console reuses the tasks it creates for its context menu, for example) stays
unknown: `esetlog task-types` lists such runs, and `esetlog set-task-type "<name as in the console>" "<type>"`
sets the type of its runs from then on (`taught`; without arguments it lists the types).

A subscription about to expire is not in the syslog export and the appliance does not track it: the console
notifies of it by mail (keep that notification on, with the lead time you want). When a notification fires, the
console's audit log records it and Wazuh shows it without a mail (rule 100785; seen for a notification created in
the console; wazuh/README.md, "ESET's notifications in Wazuh").

## Retention

`esetlog-cleanup` runs every 15 minutes: files older than one day are gzip-compressed once the Wazuh manager has
confirmed them completely (a file with unconfirmed events waits), files older than `RETENTION_DAYS` (7 to 14,
`esetlog set-retention`) are deleted, and above `EVENTS_MAX_MB` of event files or `DISK_HIGHWATER` % disk usage
the oldest files are deleted first. The current hour file, the pre-created next hour file and the pinned file
(the one the receiver writes while no reader follows the hourly files) are never touched; when only the pinned
file is left above a limit, the limit is not held and a warning is logged. When a file is deleted that the
manager had not confirmed completely, a warning is logged (rule 100594; deletions at the disk high-water mark
raise rule 100595).

## Delivery to the manager

The receiver does not depend on the Wazuh agent: rsyslog keeps accepting events and writing them to disk while the
manager is unreachable, also across reboots.

The Wazuh agent gets no acknowledgement per event, so the appliance keeps its own account of what has arrived.
The outage guard (`esetlog-watchdog`, a look every two seconds) records the read positions up to which the
manager has confirmed everything by answering the agent's keepalives (`/var/lib/esetlog/delivered.json`; how, is
described in [DESIGN.md](DESIGN.md)). `esetlog status` shows that moment; while events flow it lies 10 to 25
seconds back. Whenever something may have been lost on the way, the agent is restarted and reads again from the
confirmed positions. An event can therefore reach the manager twice (the second copy is identical to the first);
it is not lost between the appliance and the manager. To store such copies only once in the Wazuh indexer, see
[wazuh/README.md](../wazuh/README.md), section 6.

| Situation | What the appliance does | What arrives twice |
|---|---|---|
| the manager stops answering (down, unreachable, frozen) | the reader is paused within 5 to 25 seconds, the receiver keeps writing one file, the events wait on disk within the retention | |
| the manager answers again and the agent still holds its connection | the reader continues where it stopped | nothing |
| the manager answers again over a new connection, or the agent has moved to another node | the agent is restarted and reads again from the confirmed positions | the events of the last 10 to 25 seconds before the manager fell silent |
| a backlog is read faster than the agent can send it | the reader is held back while the agent's send buffer is filling up | nothing |
| `esetlog wazuh-restart`, an upgrade of the agent, a restart or shutdown of the appliance | the stop waits up to 45 seconds for the manager's confirmation of what was read | the events read in the last seconds before the stop |
| the manager restarts the agent's processes (an active response, a changed group configuration), a process of the agent ends, the agent reports a message it dropped | the agent is restarted through its service and reads again from the confirmed positions | the events of the last 10 to 25 seconds |
| power loss or crash of the appliance | the next start reads again from the confirmed positions; a log of the appliance left shorter by it, or with NUL bytes, is read on from there and not from its beginning (its older lines would arrive a second time) | the events of the last 10 to 25 seconds before it |

The manager counts as not answering when the agent is not connected (a fresh start gets half a minute for its
handshake), when a keepalive has stayed without an answer for more than 5 seconds, or when the last answer is
older than 25 seconds (keepalives go every 10 seconds). `esetlog status`, `esetlog doctor` and the banner show
that event reading is paused. When the manager has answered again for 8 seconds and the agent has sent what it
had buffered, the reader is continued or the agent restarted, as the table says; the receiver returns to the file
of the current hour once the reader lists that file. A file written while no reader followed the hourly files
can therefore cover more than one hour.

The agent's start waits until a Wazuh node answers on 1514/tcp (`systemctl status wazuh-agent` and
`esetlog status` show "activating" meanwhile, `journalctl -t esetlog-agent` logs the wait, the self-check reports
it once it has lasted a minute) and then puts the reader on the confirmed positions: a file nothing is confirmed
of is read from its beginning. A stop of the agent takes up to 45 seconds because it waits for the manager's
confirmation, so `systemctl restart wazuh-agent` and a shutdown of the appliance can take that long.

A backlog is read at up to 250 events per second and file, below the agent's send rate of 1000 events per second.
Size the retention for the longest outage you want to bridge (`RETENTION_DAYS` and `EVENTS_MAX_MB`). The
self-check warns when the agent is connected and nothing has been confirmed for 30 minutes.

`journalctl -t esetlog-watchdog -t esetlog-agent` shows what the guard and the hooks of the agent's unit decided
and why; the same lines reach the manager (rules 100611-100620).

With several Wazuh nodes (`esetlog status` lists them in the configured order and names the node the agent is
connected to) the same guard bridges the switch to another node. The reader is paused when the current node stops
answering (within seconds when its connection ends, otherwise within a quarter of a minute, when a keepalive
stays unanswered); the agent moves to the next node of its list: about half a minute after the Wazuh services of
its node stopped, about a minute and a half after the node was shut down, about two minutes and forty seconds
after it vanished without closing its connections (power loss, network cut) and about five and a half minutes
after it began to accept connections without answering. The guard then restarts the agent, which keeps the node it
has moved to and reads again from the confirmed positions about a quarter of a minute later: the events the old
node had not confirmed arrive a second time, none is lost (see "Delivery to the manager" in
[SECURITY.md](SECURITY.md)). `journalctl -t esetlog-watchdog -t esetlog-agent` shows the pause, the restart and
the node the agent came back at. The agent does not return to an earlier node by itself: it stays where it is
until that node fails too. `esetlog wazuh-restart` makes it start again with the first node of the list that
answers: at every other start of the agent the nodes that answer are put first, in the configured order
(`journalctl -t esetlog-agent`; `esetlog status` shows the order of the last start when it differs from the
configured one). While no node answers, the agent keeps going round the list and the events wait on disk. Behind
a load balancer the appliance has one address, and it is the balancer that leaves a failed node or does not.
Details, measurements and requirements on the cluster: [wazuh/README.md](../wazuh/README.md) section 3.

## Updates

A daily window (`UPDATE_HOUR` local, random delay up to 45 minutes) writes the configured mirror into apt's mirror
lists, resolves the mirror names, opens them in the firewall for the run (closed again when it ends), runs
`apt-get update` with every warning treated as a failure (rule 100593; a blocked mirror never passes as "no new
packages"), then `apt-get dist-upgrade`, and reboots if the kernel, libc, OpenSSL, rsyslog, nftables or systemd
changed or Debian requests a reboot (`AUTO_REBOOT`). A restart that has to wait, because an outage pause is in
progress or because `AUTO_REBOOT` is `no`, stays noted until the machine restarts: the next window makes it (with
`AUTO_REBOOT=yes`), and `esetlog doctor` and the banner show it meanwhile. The Wazuh agent package (4.14.9-1) is
pinned (`apt-mark hold`) and its repository is not enabled between upgrades; upgrade it deliberately after
upgrading the manager: `esetlog agent-upgrade <version>`. apt verifies packages.wazuh.com with the repository key
shipped in the appliance (`/usr/local/lib/esetlog/wazuh.gpg`, valid until 2027-05-15); a renewed key comes with an
upgrade package (see below). The two nodes of an HA pair update in step, so that one of them always holds the shared
address: the standby node first, then the active node, which hands the address over first when its update restarts
the receiver or the machine ([HA.md](HA.md), "Updates"). With ESET's products on the appliance a new kernel gets
ESET's kernel modules built and signed before the restart ([EDR.md](EDR.md)).

## Upgrading the appliance

The appliance's own code comes with each release as a signed upgrade package, `eset-syslogger-update-<version>.pgp`.
Copy it to the appliance (on an HA pair to either node) and run:

```
sudo esetlog upgrade eset-syslogger-update-<version>.pgp
```

The appliance checks the signature with the release key built into it and the version (newer than the installed
one, not older than the package allows), keeps the package and starts the update window at once. The window
installs the new version first, then the OS updates, and restarts the machine (also with `AUTO_REBOOT=no`). After
the restart the appliance checks itself every minute: the receiver listens and completes a TLS handshake, the
firewall is loaded, the services run. If it is not healthy 10 minutes after the start, it puts the previous version
back and restarts again (rule 100683, level 12). On an HA pair the other node receives the package over the channel
and checks the signature itself; the standby node upgrades first, and only when it runs the new version and is
healthy does the active node hand the shared address over and upgrade. If the standby node fails, the active node
keeps its version and the package is dropped.

Kept: `/etc/esetlog/config`, certificates and keys, the event files, the Wazuh agent's key and read positions, the
pair's state. Written again from the configuration: the firewall, the agent configuration, the pair's files.

A rollback puts back the code and the configuration of the previous version, but not the release keys the
appliance trusts (`/usr/local/lib/esetlog/release-key.pgp`): a key that the newer version removed stays removed. The
copy aside is made by the installed version, so this holds for upgrades from version 1.0.1 on.

| Command | What it does |
|---|---|
| `esetlog upgrade <file>` | check, keep and install a package (a pair: node by node) |
| `esetlog upgrade status` | installed, staged and previous version, the last events of `/var/log/esetlog/upgrade.log` |
| `esetlog upgrade rollback` | put back the version before the last upgrade and restart (an active node hands the shared address over first) |

## Certificate renewal and configuration changes

* Installer ISO (root CA key stored encrypted on the appliance): `esetlog cert-renew [days]` asks the CA passphrase
  and issues a new server certificate (default validity `CERT_DAYS`). If the key was removed with
  `esetlog cert-forget-ca`, restore it with `esetlog cert-import-ca` first.
* Build-host workflow (root CA key on the build host): `./build.sh --seed-only`, attach `out/seed.iso` to the VM,
  `esetlog seed-apply` on the console, detach the ISO. It takes over only `FQDN`, `CERT_IP_SAN`, `CERT_DAYS` and the
  TLS material (the host name follows `FQDN`); every other setting of the appliance stays as it is.

The root CA stays the same in both cases, so nothing changes in the ESET console. Renew well before the expiry
date shown by `esetlog status` and the banner; the self-check warns 30 days before.

Other settings are changed on the appliance with the `set-*` and `ssh-*` commands above. `AUTO_REBOOT`,
`EVENTS_MAX_MB` and `DISK_HIGHWATER` have no command: the update window and the retention job read them from
`/etc/esetlog/config` at every run, so change them there (`sudoedit /etc/esetlog/config`); on a node of an HA pair
the change goes to the other node too. Network addressing has no command either: redeploy, or edit the
systemd-networkd files in `/etc/systemd/network/` (and
`/etc/chrony/chrony.conf` for NTP) together with the same values in `/etc/esetlog/config`, then run
`esetlog fw-reload` and reboot.

## Troubleshooting

| Symptom | Where to look | Typical cause |
|---|---|---|
| ESET console: "refused the connection", nothing in `heartbeat.log` | `esetlog fw-log`, edge firewall | region addresses wrong, port forwarding missing, edge rewrites the source address |
| TLS handshake errors in `rsyslogd.log` | `esetlog show-cert`, `esetlog test-tls` | certificate without the SAN ESET expects, expired certificate |
| events in files but no alerts on the manager | `esetlog status` (agent state), `esetlog wazuh-log` | agent not enrolled (duplicate name on the manager), 1514/1515 blocked on the LAN |
| `wazuh-agent` "activating" in `esetlog status` | `journalctl -t esetlog-agent` | no Wazuh node answers on 1514/tcp (address, routing, manager firewall, manager down); the events wait on disk and the agent starts by itself |
| agent connected to another node than the first of the list | `esetlog status` ("connected to"), `journalctl -t esetlog-watchdog`, `journalctl -t esetlog-agent` | the earlier node did not answer at some point (or at the last start of the agent) and the agent moved on; it stays there by design. `esetlog wazuh-restart` returns it to the first node once that node is healthy |
| growing `eset-nonjson.log` | `esetlog nonjson` | messages that were not a complete JSON event: shortened by ESET (longer than about 8000 characters, for example Inspect alerts with long trigger events), or the syslog export of the ESET console set to CEF or LEEF. They reach the manager all the same (`collector_truncated`, `collector_event: unparsed`); the file is a local copy |
| `esetlog-wait-agent` warning | `journalctl -t esetlog-wait-agent` | the running reader did not register the current hour file within 45 s of a receiver start; the first events after that start may have been skipped |
| no updates / rule 100593 | `/var/log/esetlog/update.log` | DNS or mirror addresses blocked, proxy required |
| retention warnings (rules 100594, 100595) | `esetlog retention-now` | more events than planned: lower `RETENTION_DAYS` or grow the disk; during a long outage the pinned file is kept |
| "event reading PAUSED" in `esetlog status` | `esetlog wazuh-log`, `journalctl -t esetlog-watchdog` | manager unreachable from the LAN interface (1514/tcp), manager down, or the manager refuses the enrollment (`esetlog doctor` names the reason: agent name still registered, group missing, wrong password); the events wait on disk |
| rules 100590-100592 (firewall drops) | `esetlog fw-log` | scans from the internet or the LAN; an outbound drop (100592) means unexpected traffic from the appliance |
| FIRST BOOT FAILED on the banner | `/var/log/esetlog/firstboot.log` | mirrors unreachable during the first boot, wrong values in the configuration; fix the cause, then run `sudo /usr/local/sbin/esetlog-firstboot` again and reboot |
| rule 100596 (tenant rejected) | `esetlog rejected` | another ESET tenant sends to your appliance, or your own tenant identifier changed (compare `esetlog status`) |
| rule 100597/100598 (self-check) | `esetlog selfcheck-now` | the message names the condition: silent ESET feed, certificate, processes, agent waiting for the manager, long pause, storage, test sources, tenant not pinned |
