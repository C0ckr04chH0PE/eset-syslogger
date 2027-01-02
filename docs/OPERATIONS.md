# Operations

## Console tool

`esetlog` is run by the administrator account on the console or over SSH; it switches to root through `sudo` by
itself and asks for the administrator's password (root is locked, there is no passwordless sudo). `esetlog help`
lists the same commands:

| Command | Purpose |
|---|---|
| `esetlog status` | services, the Wazuh agent (its version and state), the Wazuh server nodes and the one the agent is connected to, the delivery of the events (the feed file, what waits to be fed, what the manager has confirmed), certificate expiry, listener, tenants seen, last heartbeat and events, what each ESET service sends by event type ("What ESET sends" below), self-check warnings, files, firewall counters, disk |
| `esetlog doctor` / `selfcheck-now` | pass/fail health check with hints, including the SSH login mode as sshd applies it (`sshd -T`) / run the periodic self-check now and show its last warnings |
| `esetlog test-tls` / `version` | local TLS handshake on 127.0.0.1:6514 / appliance version |
| `esetlog show-ca` / `show-chain` | the root CA PEM to paste into the ESET PROTECT console, with its SHA-256 fingerprint / the server certificate and the root CA, the chain ESET Cloud Office Security takes (paste it again after `cert-renew`) |
| `esetlog show-cert` / `show-config` | server certificate details / the active configuration without secrets |
| `esetlog tail` | follow the event file the receiver writes: the file of the current UTC hour |
| `esetlog nonjson [n]` / `rejected [n]` | messages that were not a complete JSON event (shortened by ESET, CEF, LEEF, other text; they are forwarded all the same) / messages rejected by the tenant filter |
| `esetlog fw` / `fw-reload` / `fw-log [n]` | active firewall ruleset / re-render from the configuration and reload / recent drops |
| `esetlog wazuh-log [n]` / `wazuh-restart` | agent log / queue an agent restart (its stop waits up to 45 seconds for the manager's confirmation of what was fed) |
| `esetlog status --json` | the state of the appliance as one JSON object, for scripts and monitoring ("The state as JSON" below) |
| `esetlog trace-event "<text>"` | where the events holding this text are on their way: written by the receiver, fed to the agent, confirmed by the manager ("Where an event is" below) |
| `esetlog verify-store` | every event file against its hourly seal, and the chain of the seals: what changed, what the retention removed, what is not sealed yet ("Seals of the event store" below) |
| `esetlog support-bundle` | an archive for whoever helps with the appliance: what the tools show, the end of the logs, positions and flags; no events, keys or passwords ("Support bundle" below) |
| `esetlog replay --from <time> --to <time> [--type T] [--tenant U] [--id I] [--rate N] [--dry-run]` / `status` / `stop` | the events of those hours sent to the manager once more, marked as replayed and not mailed ("Replaying events" below) |
| `esetlog retention-now` / `update-now` | run the retention job verbosely / run the OS update window now (it also installs a package the appliance needs that is missing, "Updates" below) |
| `esetlog config-export` | the settings as an answers file of the installer, for a new installation that takes them over ("Restoring an appliance" below): no password (left empty to be filled in), key or certificate; what the installer does not take follows as `esetlog` commands |
| `esetlog firstboot-retry` | after FIRST BOOT FAILED, the cause fixed: the first boot once more (it first finishes what an apt run cut off by a restart or a power cut left unfinished in dpkg and installs again what that run left half-installed while dpkg unpacked it, and installs the packages cloud-init's package stage could not, with the updates of that stage), then the restart it ends with; refused on an appliance whose first boot finished |
| `esetlog upgrade <file>` / `upgrade status` / `upgrade rollback` | install a signed upgrade package of the appliance / show the versions / go back to the version before the last upgrade ("Upgrading the appliance") |
| `esetlog agent-upgrade <version>` | install a Wazuh 4 agent from packages.wazuh.com (4.0.4 or newer, for example 4.14.12 or 4.14.12-1) and pin it again, also an older one for an older manager (an agent of a newer minor version than its manager is refused there), or the version installed once more (it repairs an agent that a power cut left half-installed); the agent's configuration is written for that version; the repository is opened in the firewall for this run only and apt verifies it with the key shipped in the appliance; while dpkg's journal holds an apt run that a power cut or a restart ended, it changes nothing and says so: the update window finishes that run and counts what it finishes (`sudo esetlog update-now`) |
| `esetlog set-state-report on\|off` | the state report for the Wazuh manager, every 15 minutes (rule 100627, and 100688 and 100689 for a receiver that does not listen; on by default; "The state as JSON" below) |
| `esetlog set-delivery-guard auto\|off` | the delivery guard ("Delivery guard" below): `auto` (default) holds the events back while the manager does not answer and feeds again after a failure, `off` only feeds them to the agent |
| `esetlog set-region [code\|none]` / `set-sources "ip ..."` / `set-test-sources "ip ..."` | ESET PROTECT source allow-list from the region table (`eu`, `de`, `us`, `ca`, `jp`; without a code the regions are listed; `none` when only ESET Cloud Office Security sends) or a custom list / extra test sources (`""` = none); firewall and receiver reloaded. The sources of ESET PROTECT, of ESET Cloud Office Security and of the tests are one list in the firewall: an entry that lies inside another one (an address of a network also listed) is refused, and nothing is changed |
| `esetlog set-ecos-region [code\|none]` | ESET Cloud Office Security source address by data center (`ca`, `de`, `eu`, `us`; without a code they are listed; `none` when it is not used); one of the two services at least stays configured |
| `esetlog task-types` | what the appliance knows of ESET client tasks: types set by hand, types learned from the console's audit entries that created the tasks, runs written without a type ("Client tasks" below) |
| `esetlog set-task-type "<name>" "<type>"` / `del-task-type "<name>"` | the type of a task's runs set by hand, for a task created before the appliance was installed (without arguments: the list of types) / remove it |
| `esetlog set-tenant "<id> [<id> ...]"` | accept only these ESET PROTECT tenants (the `tenant=` values of the audit log, up to eight; `""` = any); pin every tenant `esetlog status` lists for your console: the endpoint events can come under the company's tenant and the console's audit log under the one above it; messages from the ESET Cloud Office Security addresses are not filtered |
| `esetlog set-wazuh <ip>[,<ip>...] [group]` | change the Wazuh manager, or the nodes of one cluster in the order the agent tries them (firewall, agent configuration, LAN routes), and optionally the group the agent asks for at its next enrollment (another manager, a new agent name: an agent enrolled already keeps its groups, so add it to the group on the manager, `agent_groups -a -i <agent id> -g <group>`); the rules of the installer apply (at most five nodes, none twice, none in the WAN subnet), and nodes outside the LAN subnet need the LAN-side gateway first |
| `esetlog set-lan-gw <address>` | set the router on the LAN subnet through which Wazuh nodes and SSH sources outside that subnet are reached: another host address of the subnet, not its network or broadcast address (`""` = none; refused while a node needs it) |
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
| `esetlog ssh-enable ["<pubkey>"] [from]` | enable administrative SSH from the LAN (without a key: the account password until a key is added with `ssh-copy-id`; default source: the LAN subnet; in a list of sources no entry may lie inside another one); firewall and LAN routes updated |
| `esetlog ssh-keys-only` / `ssh-disable` | keys only from now on (refused while no key is installed) / SSH off: server disabled and masked, the administrator's key removed |
| `esetlog seed-apply` | take the identity (`FQDN`, `CERT_IP_SAN`, `CERT_DAYS`) and the TLS material from an attached seed ISO (build-host workflow); every other setting stays |
| `esetlog cert-renew [days]` | new server certificate from the encrypted root CA on the appliance (asks the passphrase; whole days, default `CERT_DAYS`); restarts rsyslog and checks a local TLS handshake. When the CA key on the appliance belongs to another root CA than the one it presents, it says so and renews only after `yes` ("Certificate renewal and configuration changes" below) |
| `esetlog cert-export-ca` / `cert-forget-ca` / `cert-import-ca` | print the encrypted CA key and the CA certificate for offline storage / remove the key from the appliance / paste it back (only the key of the appliance's root CA is accepted) |

A configuration change that the firewall render or load rejects is undone: the previous configuration is written
back and applied again. A change that cannot be written (a full or read-only file system) ends with an error and
exit 1. A `set-...` command without its argument changes nothing (it shows its usage, or the list the table names):
`""` (or `none`, where the table says so) clears a setting. Commands that restart the Wazuh agent do not wait for
it; `esetlog status` shows when it runs.

The login screen banner shows the same key facts without logging in, in lines of at most 80 columns; on a node of an
HA pair its first line under the title is the role of the node (MASTER or BACKUP). The same text is the message of
an SSH login (`/run/esetlog/motd`, shown by `/etc/update-motd.d/10-esetlog`). It is rewritten every minute, and at
once when the role of a node changes. The screen is redrawn within a minute when a state changed (a service, the
agent's connection or node, an address, a note), otherwise at most every 10 minutes (times and counters), and only
while nobody is logged in or logging in on tty1. Before a first start has finished, the banner is drawn only when
the first start fails (or at the next start after a cut) and keeps the states of that moment, also across
restarts, until `esetlog firstboot-retry` has finished.

## Files and logs

| Path | Content |
|---|---|
| `/var/log/eset/eset-YYYYMMDD-HH.json[.gz]` | everything received, one JSON object per line: events as ESET sent them, shortened events, heartbeats and messages in other formats (see [ESET.md](ESET.md)); UTC hourly files |
| `/var/log/eset/feed/eset-<time>-<n>.json` | the feed: the copy of the last doses the delivery guard gave the Wazuh agent ("Delivery to the manager"); the agent reads only this of the ESET events |
| `/var/log/esetlog/heartbeat.log` | one line per ESET HEARTBEAT (time, peer, tenant) |
| `/var/log/esetlog/eset-audit.log` | one line per received message other than a heartbeat: time, peer, tenant, status (ok/truncated/unparsed), size, type (the event type; of ESET Cloud Office Security its `LogType`, of CEF and LEEF the category), endpoint, severity |
| `/var/log/esetlog/eset-nonjson.log` | a local copy, as received, of the messages that were not a complete JSON event |
| `/var/log/esetlog/eset-rejected.log` | messages from other ESET tenants rejected by the tenant filter |
| `/var/log/esetlog/selfcheck.log` | warnings of the periodic self-check |
| `/var/log/esetlog/state.log` | the state of the appliance every 15 minutes, one JSON object a line (read by the agent, rules 100627, 100688 and 100689) |
| `/var/lib/esetlog/support/` | the last support bundle (`esetlog support-bundle`) |
| `/var/log/esetlog/rsyslogd.log` | rsyslog's own messages (TLS handshake or framing errors) |
| `/var/log/esetlog/firewall.log` | dropped packets (`nft-drop-in`, `nft-drop-out`), copied from the kernel log by `esetlog-fwlog` |
| `/var/log/esetlog/kernel.log` | the other kernel messages, copied by the same service |
| `/var/log/esetlog/update.log`, `trim.log`, `firstboot.log` | update window, post-boot trimming, first boot |
| `/var/log/esetlog/rsyslog-stats.log` | rsyslog counters every 5 minutes |
| `/var/ossec/logs/ossec.log` | the Wazuh agent's log, in UTC like the agent's state timestamps |
| `/var/lib/esetlog/` | `delivered.json`: the positions in the event files up to which the Wazuh manager has confirmed everything (`delivered.json.prev`: the confirmation before); self-check markers ("heartbeat seen", "events seen"); `seen`: the summary of what ESET sends ("What ESET sends" below); `seals.log`: the seals of the event files ("Seals of the event store" below); kept across reboots and log rotations |
| `/var/lib/esetlog-tasks/` | client task types: `learned` (from the audit entries that created tasks), `unknown` (runs written without a type), `pending` (runs that waited for their task's creation when the receiver stopped) |
| `/etc/esetlog/tasks-taught` | the task types set by hand (`esetlog set-task-type`), root's file, read by `esetlog-tasks` with the receiver's rights |
| `/var/log/esetlog/tasks.log` | messages of `esetlog-tasks` (an object the local socket refused is kept and sent again) |
| `/etc/esetlog/config` | the active configuration (from the wizard or `config.env`, secrets removed) |
| `/etc/esetlog/tls/` | `ca.pem`, `server.crt` (chain), `server.key` |

The Wazuh agent reads the appliance's own logs itself, from their beginning: `syslog` (every service of the
system, the appliance's own tools among them), `auth.log` (logins, sudo), `kernel.log`, `firewall.log`, `dpkg.log`
(package changes), the agent's own `ossec.log`, `eset-rejected.log`, `rsyslogd.log`, `selfcheck.log`, `update.log`,
`firstboot.log`, `trim.log` and `state.log` (the state report); after a stop it goes on at the position it saved, so
what was written meanwhile, state reports included, arrives once it runs again. This holds for an agent from Wazuh
4.2 on: an agent before 4.2 (for a manager older than 4.2) keeps no read positions, so at every start, its first one
included, it begins at the end of each of these files, and what was written while it did not run does not arrive. The
manager therefore also sees logins, service failures, firewall drops, updates, retention warnings, rejected tenants,
self-check warnings, what the delivery guard decided and the state of the appliance every 15 minutes (rules
100590-100629 and 100650-100689, besides the manager's stock rules for system logs). They are delivered as on any
host with the agent: what the agent holds in memory when a connection breaks or a process ends is lost ("Delivery to
the manager" below).

Logs rotate daily, and within the hour once they exceed 20 MB (50 MB for `syslog` and `auth.log`); 7 rotations
are kept. The logs the agent reads are rotated only while the agent runs, its reader is found and the manager
answers (`esetlog-rotate`, hourly): a rotated log is read to its end only by the reader that has it open. During an
outage they keep growing and the rotation is made up for at the next hour.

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
the oldest files are deleted first. The current hour file and the pre-created next hour file are never touched.
A warning is logged when the retention deletes a file that the manager had not confirmed completely, and for every
file deleted above `EVENTS_MAX_MB` or at `DISK_HIGHWATER`, with what the manager had confirmed of it: a packed file
was packed only once the manager had confirmed all of it (with the delivery guard off: once all of it was fed to
the agent), and the warning says so (rule 100594; deletions at the disk high-water mark raise rule 100595).

## Seals of the event store

At 7 minutes past every hour the appliance seals each hourly event file that has closed (its hour ended 5 minutes
before and nothing wrote to it for 2 minutes), the empty ones too. A seal names the file, its count of lines and
bytes, the SHA-256 of its content (of a packed file, unpacked), up to three `collector_id` of its ESET events (the
first, the middle and the last) and the hash of the seal before it, so that the seals form a chain. They are kept
on the appliance in `/var/lib/esetlog/seals.log`, and each goes to the Wazuh manager like an event: an object
`collector_event: seal` in the event files, fed and confirmed by the delivery guard (rule 100628, level 3, no mail).
The manager so keeps a copy of the chain off the appliance. A seal's hash is the SHA-256 of
`eset-syslogger seal 1|<chain>|<file>|<lines>|<bytes>|<sha256>|<samples>|<prev>`, which can be computed again from
the fields of its alert. `esetlog status` shows the newest seal and how many the receiver has not taken yet.

Each seal is written to the disk as it is added, so that a power cut does not leave `seals.log` with zero bytes in
place of its last seal (the next seal would begin a chain anew). A seal that cannot be made (an event file that
cannot be read, `seals.log` that cannot be written, `jq` missing) makes `esetlog-seal.service` fail once the seals
that were made are sent: `systemctl --failed` lists it, `journalctl -u esetlog-seal` names the file. While the unit
stays failed, the self-check warns at most every hour (rule 100597, level 7), until a later run ends without such a
failure. The check after the restart of an upgrade leaves this unit out: a seal that cannot be made is a matter of
the data, which an upgrade does not repair.

`esetlog verify-store` checks every file against its seal, and the chain from its start: files as sealed, a file
whose content changed (`CHANGED`, exit 1), a break in the chain (`BROKEN`, exit 1), files the retention removed,
files gone before the retention would have removed them (the limits of the event store remove the oldest earlier,
rules 100594 and 100595), and closed files without a seal yet. The self-check runs the same check once a day, at
the lowest priority as it reads the whole event store, and warns when a sealed file changed or the chain is broken
(rule 100629, level 12).

A seal shows that a file has not changed since it was sealed, nothing more: whoever is root on the appliance can
write a file and its seals anew. The seals are worth something as evidence through the copy at the manager, which
the appliance cannot change once the manager has confirmed it: seals written anew after the manager holds the old
ones leave a gap or a branch in the chain there, or a second chain of the appliance's agent
(`eset-syslogger-check.sh index`, [wazuh/README.md](../wazuh/README.md) section 7). Each node of an HA pair seals its
own files, in a chain of its own.

## Delivery to the manager

The receiver does not depend on the Wazuh agent: rsyslog keeps accepting events and writing them to the hourly files
while the agent is stopped or the manager is unreachable, also across reboots.

The agent does not read the hourly files. The delivery guard (`esetlog-watchdog`) feeds their events to it: it
copies them, in order, into a feed file the agent reads (`/var/log/eset/feed/`), in doses of at most 500 events, the
next dose once the agent has read the last one. It looks every second while it feeds or waits for the manager's
confirmation, and every five seconds once everything is confirmed, so the first event after a quiet time is fed
within five seconds. It works this way with every Wazuh 4 agent version, whichever way the agent was installed or
changed ([DESIGN.md](DESIGN.md), "Why the appliance feeds the agent" and "Agent versions").

The Wazuh agent gets no acknowledgement per event, so the guard keeps its own account of what has arrived: it notes
the positions in the event files up to which the manager has confirmed everything by answering the agent's
keepalives (`/var/lib/esetlog/delivered.json`; how, is described in [DESIGN.md](DESIGN.md)). `esetlog status` shows
that moment; while events come in it lies 10 to 25 seconds back. Whenever something may have been lost on the way,
the guard starts a new feed file and feeds again from the confirmed positions. An event can therefore reach the
manager twice (the second copy is identical to the first); it is not lost between the appliance and the manager. To
store such copies only once in the Wazuh indexer, see [wazuh/README.md](../wazuh/README.md), section 6.

| Situation | What the appliance does | What arrives twice |
|---|---|---|
| the manager stops answering (down, unreachable, frozen) | nothing more is fed within 5 to 25 seconds; the events wait on disk within the retention, the agent holds at most the last dose | |
| the manager answers again and the agent still holds its connection | feeding goes on where it stopped | nothing |
| the manager answers again over a new connection, or the agent has moved to another node | the guard feeds again from the confirmed positions | the events of the last 10 to 25 seconds before the manager fell silent |
| a backlog after an outage | fed in doses, held back while the agent's send buffer fills up | nothing |
| `esetlog wazuh-restart`, an upgrade of the agent, a restart or shutdown of the appliance | the stop waits up to 45 seconds for the manager's confirmation of what was fed; the next start feeds from there. A restart or shutdown of the appliance stops the receiver only after that wait: it keeps accepting events meanwhile | the events fed in the last seconds before the stop, if any |
| a process of the agent ends or is restarted without the service (a crash, the agent's own control script), the agent reports a message it dropped, its reader passes over lines | the guard feeds again from the confirmed positions; the agent keeps running | the events of the last 10 to 25 seconds |
| power loss or crash of the appliance | the next start feeds again from the confirmed positions; what the receiver had read and not yet written to its files is lost (nothing or a few events at the usual rates, see "Sizing" in [DEPLOYMENT.md](DEPLOYMENT.md)) | the events of the last 10 to 25 seconds before it |
| a line of an event file cut short (the receiver killed while it wrote, a power cut) | the guard passes over it with a warning (the agent would drop it), and before the receiver starts again `esetlog-precreate` ends such a line in the current hour's file, so the next event is not appended to it; the cut line stays in the event file only | nothing |

The manager counts as not answering when neither the agent's state file nor its connection shows an answer: no
connection, a keepalive that stayed without an answer for more than 5 seconds, or the last answer older than 25
seconds (keepalives go every 2 seconds). `esetlog status`, `esetlog doctor` and the banner show that feeding is
paused. When the manager has answered again for 8 seconds and the agent has sent what it had buffered, feeding goes
on, or the guard feeds again from the confirmed positions over a new connection.

A backlog is fed in doses of at most 500 events, the next each time the agent has read the last one (the guard looks
every second): about 420 events a second when measured ([DEPLOYMENT.md](DEPLOYMENT.md), "Sizing"), within the
agent's send rate of 1000 events per second. Size the retention for the longest outage you want to bridge
(`RETENTION_DAYS` and `EVENTS_MAX_MB`). `esetlog status` shows how fast events were written, fed and confirmed over
the last five minutes and how fast the feed went the last time it had a backlog, and from that what waits: when it is
fed, or that it grows (more comes in than the feed carries) or waits while feeding is held back, and then when the
oldest files go at that rate: when the event store reaches its limit, or earlier when the oldest file that waits
reaches `RETENTION_DAYS` (the same as `catches_up` and `store_limit_s` in the state as JSON). The self-check warns
when the agent is connected and nothing has been confirmed for 30 minutes, when nothing has been fed for 10 minutes
although events wait, and when the agent has not opened the feed file for 10 minutes; the guard itself restarts the
agent when it does not take up the feed within a minute (rule 100616).

`journalctl -t esetlog-watchdog -t esetlog-agent` shows what the guard and the hooks of the agent's unit decided
and why; the same lines reach the manager (rules 100611-100626).

With several Wazuh nodes (`esetlog status` lists them in the configured order and names the node the agent is
connected to) the same guard bridges the switch to another node. Feeding stops when the current node stops answering
(within seconds when its connection ends, otherwise within a quarter of a minute, when a keepalive stays unanswered);
the agent moves to the next node of its list: about half a minute after the Wazuh services of its node stopped, about
a minute and a half after the node was shut down, about two minutes and forty seconds after it vanished without
closing its connections (power loss, network cut) and about five and a half minutes after it began to accept
connections without answering. The guard then feeds again from the confirmed positions over the new connection: the
events the old node had not confirmed arrive a second time, none is lost (see "Delivery to the manager" in
[SECURITY.md](SECURITY.md)). `journalctl -t esetlog-watchdog` shows the pause, the feeding again and the node the
agent came back at. The agent does not return to an earlier node by itself: it stays where it is until that node
fails too. `esetlog wazuh-restart` makes it start again with the first node of the list that answers: at every start
of the agent the nodes that answer are put first, in the configured order (`journalctl -t esetlog-agent`; `esetlog
status` shows the order of the last start when it differs from the configured one). While no node answers, the agent
keeps going round the list and the events wait on disk. Behind a load balancer the appliance has one address, and it
is the balancer that leaves a failed node or does not. Details, measurements and requirements on the cluster:
[wazuh/README.md](../wazuh/README.md) section 3.

### Delivery guard

`DELIVERY_GUARD` in `/etc/esetlog/config` (`esetlog set-delivery-guard`, the same on both nodes of a pair):

| Setting | The guard |
|---|---|
| `auto` (default) | feeds the events, holds them back while the manager does not answer or the agent's send buffer fills up, and feeds again from the confirmed positions after a failure |
| `off` | only feeds them: no holding back, no feeding again. What the agent holds when a connection breaks, a process ends or a queue overflows is lost, as with any log file the agent reads (alert 100624 when set, rule 100599 every day; the banner, `esetlog status` and `doctor` say it). A switch for the administrator, should holding back ever stand in the way |

Besides the system's own view of the agent's processes, the guard reads two statistics files Wazuh documents, the
agent's state file and its reader's statistics, and checks them against that view for every process of the agent. A
file that is missing, out of date or does not fit (another form in another agent version) is left aside for that
process and the guard goes by the system's view alone: confirmations then come later (about half a minute) and a
failure feeds a few more events again; nothing is lost. `esetlog status` shows which views are in use and the
installed agent's version, and whether this release was tested with it:

| Agent versions | With this release (`tests/agent-contract`, against a manager 4.14.12) |
|---|---|
| 4.0.4, 4.1.5, 4.2.7, 4.3.11, 4.4.5, 4.5.4, 4.6.0, 4.7.5, 4.8.2, 4.9.2, 4.10.3, 4.11.2, 4.12.0, 4.13.1, 4.14.0, 4.14.9, 4.14.11, 4.14.12 | tested: every event arrives through a crash of the agent, a restart outside its service, a frozen manager, a backlog of 5000 events, dropped messages and another agent version installed under the running appliance |
| other Wazuh 4 versions | the same mechanism (nothing version-specific is assumed: what a version does not show is left aside) |

Agents before 4.12.0 drop the line that follows a full batch of 2000 lines they read from one file in one go (a
Wazuh bug): the feed never gives them one; an appliance log the agent catches up with after a long stop can lose a
line in 2001 (`esetlog status` notes it).

## Updates

A daily window (`UPDATE_HOUR` local, random delay up to 45 minutes) first finishes what an apt run that a power cut
or a restart cut off left unfinished in dpkg (`dpkg --configure -a`; every later install would stop until then),
then installs a package the appliance needs that is missing (a first boot whose Debian mirror did not answer could
finish without one before version 1.5.0; a package removed by hand, or one such a cut left half-installed; cron
comes without the packages it recommends, so without a mail server) and notes the restart it needs as due; then it
writes the configured mirror into apt's mirror lists, resolves the mirror names, opens them in the firewall for the
run (closed again when it ends), runs `apt-get update` with every warning treated as a failure (rule 100593; a
blocked mirror never passes as "no new packages"), installs again what such a cut left half-installed while dpkg
unpacked it (the same packages, without what they recommend), then runs `apt-get dist-upgrade`, and reboots if
the kernel, libc, OpenSSL, rsyslog, nftables or systemd changed or Debian requests a reboot (`AUTO_REBOOT`). A
restart that has to wait, because feeding is paused for an outage or because `AUTO_REBOOT` is `no`, stays noted
until the machine restarts: the next window makes it (with `AUTO_REBOOT=yes`), and `esetlog doctor` and the
banner show it meanwhile.

A package whose unpacking such a cut ended stays half-installed: `dpkg --configure -a` does not finish it, and an
upgrade that needs it (a new kernel's metapackage) fails until it is installed again. One whose removal such a cut
ended (an old kernel that the window's autoremove purges) is left to apt: the Debian upgrade finishes the removal,
and the window does not install it again; on the active node of an HA pair a removal alone is nothing to install and
waits for a window that installs something. What the window installs again, and what `dpkg --configure -a` finished,
count as changed (`updated:` in `update.log`): a kernel among them notes the restart, gets ESET's kernel modules as a
new one does, and on the active node of an HA pair has the shared address handed over first. `esetlog agent-upgrade`
leaves an apt run that a cut ended to the window, which counts what it finishes: it changes nothing while dpkg's
journal holds such a run. A Wazuh agent that a cut of `esetlog agent-upgrade` left half-installed is the exception:
none of the window's sources has the agent, and apt installs and updates nothing until it is installed again, so the
window logs `ERROR: the Wazuh agent was left half-installed ...` first ("Troubleshooting" below).

The Wazuh agent the first start installed (the one the installer medium carried, or the version chosen in the
installer: [INSTALLER.md](INSTALLER.md)) is pinned (`apt-mark hold`) and its repository is not enabled between
upgrades; an upgrade of the appliance never changes it, so an appliance upgraded to a newer release keeps its agent.
Change it deliberately with `esetlog agent-upgrade <version>`: after upgrading the manager, or to an older version
for an older manager (Wazuh refuses an agent of a newer minor version than the manager; a 4.14 manager takes every
4.14 agent). A dropped SSH session does not end `esetlog agent-upgrade` once dpkg runs; Ctrl-C does, and the command
then pins the agent again and closes the repository. Any Wazuh 4 agent from 4.0.4 on works: the agent's configuration
is written for the version installed, and the delivery guard feeds it as any other ("Delivery guard" above). From
Wazuh 4.1 on, the appliance does not take agent upgrades sent by the manager (the agent's upgrade module is off). apt
verifies packages.wazuh.com with the repository key shipped in the appliance (`/usr/local/lib/esetlog/wazuh.gpg`,
valid until 2027-05-15); a renewed key comes with an upgrade package (see below). The two nodes of an HA pair update
in step, so that one of them always holds the shared address: the standby node first, then the active node, which
hands the address over first when its update restarts the receiver or the machine ([HA.md](HA.md), "Updates"). With
ESET's products on the appliance a new kernel gets ESET's kernel modules built and signed before the restart
([EDR.md](EDR.md)).

The vulnerability detection of the Wazuh manager matches the package inventory the appliance's agent reports against
Wazuh's feed; Debian's security tracker says what Debian has fixed and in which version ([SECURITY.md](SECURITY.md),
"Vulnerabilities in the appliance's components").

## Upgrading the appliance

The appliance's own code comes with each release as a signed upgrade package, `eset-syslogger-update-<version>.pgp`.
Copy it to the appliance (on an HA pair to either node) and run:

```
sudo esetlog upgrade eset-syslogger-update-<version>.pgp
```

The appliance checks the signature with the release key built into it and the version (newer than the installed
one, not older than the package allows), keeps the package and starts the update window at once; while a window
runs already, it says that the next window installs the package (`esetlog update-now` once the running one has
ended). The window installs the new version first, then the OS updates, and restarts the machine (also with
`AUTO_REBOOT=no`). The new version number is written last: an installation that a power cut or a restart cut short
leaves the old one, so the package stays waiting and the next window installs it again (from the upgrade to 1.5.2
on). After the restart the appliance checks itself every minute: the receiver listens and completes a TLS
handshake, the firewall is loaded, the services run and none of the appliance's own units has failed, but for the
hourly seals (`esetlog-seal`, whose failure the self-check reports: "Seals of the event store"). If it is not
healthy 10 minutes after the start, it puts the previous version back and restarts again (rule 100683, level 12). On
an HA pair the other node receives the package over the channel and checks the signature itself; the standby node
upgrades first, and only when it runs the new version and is healthy does the active node hand the shared address
over and upgrade. If the standby node fails, the active node keeps its version and the package is dropped. A pair
that ends on two versions (`esetlog ha status` shows both) is finished by running the upgrade again on the node with
the older version ([HA.md](HA.md), "Updates").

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

The root CA stays the same in both cases, so nothing changes in the ESET console, unless `esetlog cert-renew` warns
that the CA key on the appliance belongs to another root CA than the one it presents (a reinstalled node A of a pair
without the imported key, an appliance that became node B; `esetlog status` says so on its `root CA key` line).
Import that CA's key first (`esetlog cert-import-ca`), or answer `yes` and paste the new root CA (`esetlog show-ca`)
and chain (`esetlog show-chain`) into the ESET consoles at once: until then ESET cannot connect, to either node of a
pair. Renew well before the expiry date shown by `esetlog status` and the banner; the self-check warns 30 days
before.

Other settings are changed on the appliance with the `set-*` and `ssh-*` commands above. `AUTO_REBOOT`,
`EVENTS_MAX_MB` and `DISK_HIGHWATER` have no command: the update window and the retention job read them from
`/etc/esetlog/config` at every run, so change them there (`sudoedit /etc/esetlog/config`); on a node of an HA pair
the change goes to the other node too. A file that no longer parses (a quote left open) stops the tools that read
it, the retention, the update window, the state report, the banner and the pair's daemon among them, until it is
corrected: `esetlog`, doctor included, names the file (`sh -n /etc/esetlog/config` shows where) and runs only
`show-config`, `support-bundle`, `help` and `version`, the self-check warns (rule 100597) and checks nothing else,
the Wazuh agent starts with the nodes of its own configuration, and the hourly seals are made as before (they need
none of it). Network addressing has no command: redeploy, or edit the systemd-networkd files in
`/etc/systemd/network/` together with the same values in `/etc/esetlog/config`, then run `esetlog fw-reload` and
reboot. The resolvers and the time servers have theirs: `esetlog set-dns` and `set-ntp`.

## What ESET sends

The appliance keeps a summary of what arrives, from the receiver's own records: `eset-audit.log` names the
sender's address and the type of each message, `heartbeat.log` each heartbeat. The ESET services are told apart
by their source addresses: ESET PROTECT (`set-region`, `set-sources`) and ESET Cloud Office Security
(`set-ecos-region`); the test sources and addresses in neither list count apart. For each service the summary
holds the last heartbeat and the last event, for each event type of a service its last event and its count in the
last full hour. `esetlog status` shows it ("by sender and event type"), the state report carries it ("The state as
JSON" below). The self-check brings it up to date every 10 minutes (`/var/lib/esetlog/seen`) and warns:

* when both services are configured and one of them has sent no heartbeat for 30 minutes while the other one
  sends (rule 100598, level 12): the heartbeats of one service do not hide the silence of the other. A service
  that has never sent a heartbeat is not watched this way;
* when a service that sent events on each of the last 7 days has sent none for 48 hours (rule 100598): ESET
  stopped sending, whether or not the connection is still up;
* when an event type of a service that came on each of the last 7 days has not come for 48 hours (rule 100597,
  level 7): its category was most likely unticked in the syslog export settings of the ESET console. The warning
  comes once a day and ends 7 days after the last event of that type, so that a change made on purpose is not
  reported for ever.

A type that does not come every day (detections in a quiet network, for one) is not watched: the warnings are for
what was regular. Each node of an HA pair keeps its own summary of what it received; on the active node the
silence counts from when it became active at the earliest. The 48 hours are `SILENCE_WARN_H` in
`/etc/esetlog/config`.

## The state as JSON

`esetlog status --json` prints the state of the appliance as one JSON object, for scripts and for monitoring that
reaches the appliance over the administrative SSH. Every 15 minutes the appliance also writes the same object to
`/var/log/esetlog/state.log`, which the Wazuh agent reads: on the manager each report is an alert with the values as
`data.collector_state.*`, of rule 100627 (level 3, no mail), or of rule 100688 (level 5, not mailed) in its place
when the receiver did not listen on 6514; a report with `no` while a 100688 of the same appliance is at most 30
minutes old, the second of two reports in a row, is rule 100689 (level 12, mailed; while the receiver does not
listen, about every second report): it is the alert that comes while the receiver does not run, when the self-check's
warnings wait until it runs again ([wazuh/README.md](../wazuh/README.md), "A receiver that does not listen"). A
search for `data.collector_event:state` finds every report. The backlog and the confirmations can so be followed over
time on the manager, without any access to the appliance. `esetlog set-state-report off` ends the reports (on a pair
on both nodes), and with them these alerts; the command keeps working.

The object is `{"collector_event":"state","collector_state":{...}}`. Every key is always there; a number that is
not known is -1.

| Key | Value |
|---|---|
| `time`, `version`, `uptime_s` | when the state was taken (UTC), the appliance's version, seconds since the start |
| `agent_version`, `agent_service`, `agent_status`, `agent_node` | the Wazuh agent: its version, its service (`active`, ...), what its state file says (`connected`, ...; the file keeps its last word after a stop, a failure or a power cut, so it counts only while `agent_service` is `active`), the node it is connected to |
| `agent_reads_feed` | `yes` when the agent's reader holds the feed file open |
| `guard`, `feeding`, `held_reason`, `held_since` | the delivery guard `on` or `off`; feeding `on` or `held`, then why (`outage`: the manager does not answer; `buffer`: the agent sends a backlog) and since when |
| `unfed_bytes`, `unfed_files` | what the receiver wrote and the guard has not fed to the agent yet |
| `unconfirmed_bytes`, `unconfirmed_files` | what the manager has not confirmed yet (fed again after a failure) |
| `oldest_unconfirmed`, `oldest_unconfirmed_age_s` | the hour the oldest event that is not confirmed yet was written in, and the seconds since the start of that hour (empty and -1: nothing waits) |
| `written_bytes_per_s`, `fed_bytes_per_s`, `confirmed_bytes_per_s` | bytes a second over about the last five minutes: written to the event files, fed to the agent, confirmed by the manager (the guard takes a sample every minute) |
| `feed_speed_bytes_per_s` | how fast the feed goes: the fastest minute of the last hour in which it had a backlog all along (kept when there was none; -1: not measured yet) |
| `catches_up`, `catch_up_s`, `store_limit_s` | `yes`: nothing waits, or the feed carries more than is written, and `catch_up_s` says when all is fed; `no`: as much is written as the feed carries, or more; `held`: feeding is held back, and `catch_up_s` is the time it takes once the manager answers; `unknown`: the feed's speed is not measured yet. With `no` and `held`, `store_limit_s` says when the oldest files go at the current rate: when the event store reaches its limit (`EVENTS_MAX_MB` or `DISK_HIGHWATER`), or earlier when the oldest file that waits reaches `RETENTION_DAYS` |
| `confirmed_time`, `confirmed_age_s` | the last confirmation and its age |
| `receiver_listens`, `heartbeat_time`, `heartbeat_age_s` | the receiver's port 6514 (`yes` or `no`: whether a socket listened on it when the state was taken; `no` is rule 100688, the second of two in a row 100689); the last heartbeat of ESET and its age |
| `protect_heartbeat_age_s`, `ecos_heartbeat_age_s`, `protect_event_age_s`, `ecos_event_age_s` | the seconds since the last heartbeat and since the last event of ESET PROTECT and of ESET Cloud Office Security, each on its own (-1: none in the last 35 days) |
| `events_last_hour` | the ESET events the receiver wrote in the last full hour, without heartbeats and without the appliance's own objects (`task_run`, seals) |
| `senders_last_hour`, `types_last_hour` | in the same hour: the messages of each sender (`protect`, `ecos`, `test`: the test sources, `other`: an address in none of the source lists) and the events of each type of the two ESET services, as `name:count` separated by spaces (empty: none) |
| `types_last_event`, `types_daily` | the last event of each type of the two ESET services in the last 35 days (`type:time`), and the types that came on each of the last 7 days, which the self-check watches ("What ESET sends" below) |
| `heartbeats_last_hour`, `truncated_last_hour`, `unparsed_last_hour` | in the same hour: ESET's heartbeats; the events ESET cut short (`collector_truncated`); the messages in another format than JSON (`collector_event` `unparsed`) |
| `store_mb`, `store_cap_mb`, `store_files`, `store_oldest`, `disk_pct` | the event store: its size and cap, its files, the hour of the oldest one; use of the disk |
| `ha_mode`, `ha_role`, `ha_role_since`, `ha_hold`, `ha_paired` | `single`, or node `a` or `b` of a pair with its role (`MASTER`, `BACKUP`, `FAULT`, ...), since when, held as standby, paired |
| `ha_peer_role`, `ha_peer_age_s`, `ha_settings`, `ha_certificate` | the other node: its role when it last answered and how long ago; shared settings and certificate `same` or `differ` |
| `warnings`, `warning_keys` | what the self-check has found and not seen gone yet: how many, and their short names |
| `restart_due`, `upgrade_staged` | a restart the update window still owes; the version of an upgrade package that waits |

On the manager the values arrive as text, as every decoded field does in Wazuh: searches and tables work at once,
a chart of a number needs that field mapped as a number in the index template of the alerts:
`wazuh/eset-syslogger-check.sh template install` stores such a template ([wazuh/README.md](../wazuh/README.md),
"Checks on the manager").

## Where an event is

`esetlog trace-event "<text>"` looks for the text (a file name, a hash, a user, the uuid of a detection) in the
event files of the retention and says for each event that holds it where it is on its way: `written by the
receiver, not fed to the agent yet`, `fed to the agent, not confirmed yet` or `confirmed by the manager`, with its
hourly file, its position there and its `collector_id`. At most 20 events are shown. An event that is not found is
not in the event files: it is older than the retention, or it never reached the receiver (`eset-rejected.log`
tells of the tenant filter, `esetlog fw` shows the firewall counters).

Confirmed means that the Wazuh manager received the event. Whether its rules made an alert of it, and the alert
reached the indexer, shows a search in the Wazuh dashboard for `data.collector_id:<its collector_id>`: every ESET
event in JSON raises an alert (rule 100500 and the rules after it), a copy that arrived twice has the same value.
A packed file (`.gz`, after `COMPRESS_AFTER_DAYS`) holds only what the manager confirmed; one packed while the
delivery guard was off holds what was fed to the agent, and `trace-event` says so.

## Replaying events

`esetlog replay --from <time> --to <time>` sends the events of the event files of those hours (UTC, as `date`
takes them, e.g. `"2026-12-16 08:00"`; packed files too) to the manager once more, for example after the indexer
lost them or after rules were changed. `--type` (an `event_type`, or `task_run` for the appliance's objects of client
task runs), `--tenant` and `--id` (a `collector_id`) narrow the choice, `--dry-run` only counts the events by type.
The events go through the receiver again, each with the `collector_id` it had and the mark `collector_replay` (the
number of the replay), and the delivery guard feeds them like new events. `--rate` (1 to 200 a second, default 100)
leaves room for the events that keep coming in: the guard feeds about 420 a second ([DEPLOYMENT.md](DEPLOYMENT.md),
"Sizing").

On the manager a replayed event raises the alert of its rule; for the rules that mail, rules 100850-100889 take it
over at level 3 without mail ([wazuh/README.md](../wazuh/README.md), "Replayed events"). Not replayed: heartbeats,
messages in another format, events ESET cut short and earlier replays. The replay runs as the unit
`esetlog-replay` and survives the end of the SSH session; `esetlog replay status` shows how far it got, `esetlog
replay stop` ends it. Its start and its end go to the system log (and so to the manager). On an HA pair a node
replays what it received itself.

## Support bundle

`esetlog support-bundle` writes an archive for whoever helps with the appliance to `/var/lib/esetlog/support/`
(readable by the administrator's account; fetch it with `scp` over the administrative SSH). The next bundle
replaces it.

* In it: the output of `esetlog status`, `doctor`, `upgrade status`, `show-config` (without its secrets) and, on a
  pair, `ha status`; the state as JSON; the end of the logs of the appliance's tools and of the Wazuh agent and of
  the receiver's counters (how many messages came in, how many waited in its queue); the agent's configuration; the
  firewall ruleset with its counters; interfaces and routes; units and timers; the list of the event files (names
  and sizes); the positions and flags of the delivery and of the pair; the versions of the installed packages and
  the checksums of the appliance's own files.
* Not in it: the events and the receiver's records of single messages (`eset-audit.log`, `eset-nonjson.log`), the
  keys of the certificates and of the CA, the keys of an HA pair and the requests between its nodes, the enrollment
  password and the agent's key, SSH keys. Whatever a tool printed, the values of the appliance's secrets are removed
  from what was collected (also with a configuration that does not parse: the values are read from the file, as are
  the administrator's account, whose group may read the bundle, and the LAN address of its `scp` hint).
* It names addresses, host names, the agent's name and ESET tenants: read it before you pass it on.

## Restoring an appliance

The events are in the Wazuh indexer once the manager has confirmed them; until then they wait on the appliance's
disk, seconds while the manager answers and everything since it stopped answering during an outage of the manager.
A backup of the appliance's virtual machine, or the hypervisor's replication of its disk (Hyper-V Replica, the
storage replication of Proxmox), keeps those as well: that is the reason to back the appliance up ("From a backup of
the virtual machine" below). Without one, an appliance whose disk is lost is installed again. Keep, outside the
appliance:

* the settings as an answers file of the installer, from `sudo esetlog config-export > answers.env` (after every
  change: it holds what was set later with `esetlog set-...` as well, no password, key or certificate, and is
  kept like an inventory record: addresses and tenant identifiers). An appliance of the build-host workflow names
  ESET Cloud Office Security by its address only: the export names its data center, or says in a comment that the
  address is none the installer offers (then set it after the installation, `esetlog set-ecos-region`);
* the passwords it leaves empty, and the passphrase of the root CA; for an HA pair also the export of node A's CA
  key (`esetlog cert-export-ca`).

A single appliance: fill in the passwords in the exported file and install it again from the ISO with it as the
answers file ([INSTALLER.md](INSTALLER.md), "Unattended installation"; check `TARGET_DISK`, `WAN_IF` and `LAN_IF`
against the new virtual machine), then

1. on the Wazuh manager remove the agent of the lost appliance, or give the new one another agent name (the manager
   refuses a second agent of the same name; `esetlog doctor` names that case);
2. paste the new root CA into the ESET consoles again (`esetlog show-ca` for ESET PROTECT, `esetlog show-chain`
   for ESET Cloud Office Security; [ESET.md](ESET.md)). The wizard makes a new root CA, and the CA key exported
   from the lost appliance cannot be imported: an appliance takes only the key of the root CA it presents;
3. run the `esetlog` commands listed at the end of the exported file: what the installer does not take (the task
   types set by hand, the learned ones are learned again; the delivery guard and the state report when they were
   switched off; the manager's CA certificate). The file names the agent version the lost appliance ran
   (`WAZUH_AGENT_VERSION`): the new installation installs that agent, downloaded at the first start when the ISO
   carries another one; empty it to take the agent of the ISO.

From the start of the unattended installation to a ready appliance, the first start and its restart included, the
test of the restore took 3 to 3.5 minutes (tests/vm: KVM, one virtual processor, 1 GB of memory; it measures it on
every run of the machine tests). A slow virtual DVD drive or mirror takes longer; the ESET consoles and the manager are
the steps by hand around it.

What the lost appliance had received and the manager had not confirmed is lost with its disk: seconds of events
while the manager answered, everything since the manager had stopped answering otherwise. What ESET could not
deliver in the meantime depends on ESET ([HA.md](HA.md), "Roles": it delivered the events of breaks of up to 22
minutes in the tests; longer breaks are not known).

A node of an HA pair: [HA.md](HA.md), "Replacing a node". The node that kept running gives the reinstalled one the
certificate of the pair and the shared settings, so the ESET consoles need nothing new. Both nodes lost at once:
as two new nodes, with a new root CA for the consoles.

### From a backup of the virtual machine

* Give the appliance's network adapters static MAC addresses: the appliance finds its interfaces by the MAC
  addresses it saw at its first start, and comes up without network when they change. Hyper-V gives dynamic ones by
  default, which can change when a machine is restored or moved; Proxmox and VMware keep them in the machine's
  configuration.
* The restored appliance feeds what had not been confirmed at the time of the backup, and goes on as before. What it
  received after the backup and the manager had not confirmed is lost; what the manager confirmed between the
  backup and the restore comes a second time. The indexer can keep each ESET event once
  ([wazuh/README.md](../wazuh/README.md), section 6); a copy of a mailing alert that comes more than 15 minutes
  later is mailed again (section 1 there, "The same event twice").
* Its chain of seals goes on from the newest seal in the backup, while the manager's index also holds the seals made
  after it: `eset-syslogger-check.sh index` shows that as a branch, with the line counts of both seals of the hour
  of the backup.
* A node of an HA pair restored this way comes back as standby: it takes the newer shared settings and certificate
  from the other node and feeds its own waiting events through its agent. When the pair was upgraded after the
  backup, upgrade the restored node too (`esetlog ha status` shows the versions of both nodes).

## Troubleshooting

| Symptom | Where to look | Typical cause |
|---|---|---|
| ESET console: "refused the connection", nothing in `heartbeat.log` | `esetlog fw-log`, edge firewall | region addresses wrong, port forwarding missing, edge rewrites the source address |
| TLS handshake errors in `rsyslogd.log` | `esetlog show-cert`, `esetlog test-tls` | certificate without the SAN ESET expects, expired certificate |
| events in files but no alerts on the manager | `esetlog status` (agent state), `esetlog wazuh-log` | agent not enrolled (duplicate name on the manager), 1514/1515 blocked on the LAN |
| agent not connected, "the manager refuses an agent newer than itself" in `esetlog doctor` | `esetlog wazuh-log` | the appliance runs an agent of a newer minor version than the manager: `esetlog agent-upgrade <the manager's version>` (for example 4.12.0), or upgrade the manager; the events wait on disk and are fed once the agent is connected; choosing the manager's version in the installer avoids it ([INSTALLER.md](INSTALLER.md)) |
| "not opened by the agent yet" in `esetlog status`, rule 100616 or 100625 | `journalctl -t esetlog-watchdog`, `esetlog wazuh-log` | the Wazuh agent does not read the feed file: the guard writes the agent's configuration again when it lacks the feed and restarts the agent; when that does not help, the agent itself fails (its log says why); the events wait on disk |
| agent connected to another node than the first of the list | `esetlog status` ("connected to"), `journalctl -t esetlog-watchdog`, `journalctl -t esetlog-agent` | the earlier node did not answer at some point (or at the last start of the agent) and the agent moved on; it stays there by design. `esetlog wazuh-restart` returns it to the first node once that node is healthy |
| growing `eset-nonjson.log` | `esetlog nonjson` | messages that were not a complete JSON event: shortened by ESET (longer than about 8000 characters, for example Inspect alerts with long trigger events), or the syslog export of the ESET console set to CEF or LEEF. They reach the manager all the same (`collector_truncated`, `collector_event: unparsed`); the file is a local copy |
| no updates / rule 100593 | `/var/log/esetlog/update.log` | DNS or mirror addresses blocked, proxy required. An apt run that a power cut or a restart cut off inside dpkg is finished by the next window before anything else (`dpkg --configure -a`), and what it left half-installed while dpkg unpacked it is installed again before the upgrade ("Updates"): `ERROR: dpkg --configure -a failed` in the log, with dpkg's own lines above it, needs a look, and so does `ERROR: apt-get dist-upgrade cannot be planned` on the active node of a pair, with apt's lines above it |
| `ERROR: the packages a cut left half-installed could not be installed again: <packages>` in `update.log` (rule 100593) | `/var/log/esetlog/update.log` | a package whose unpacking a cut ended that apt could not get again although `apt-get update` passed: no source has that version any more (a kernel that the mirror has replaced since the cut): remove it with `sudo dpkg --remove --force-remove-reinstreq <package>`, then run `sudo esetlog update-now` (a mirror that does not answer stops the window before, at `apt-get update`: the row above) |
| `ERROR: the Wazuh agent was left half-installed` in `update.log` (rule 100593) | `/var/log/esetlog/update.log`, `esetlog show-config` | an `esetlog agent-upgrade` that a power cut or a restart ended: apt installs and updates nothing until the agent is installed again, and the window's `apt-get update` also fails at packages.wazuh.com, whose list the cut left behind. Run `sudo esetlog agent-upgrade <version>` again, with the version the agent had (`WAZUH_VERSION` in `esetlog show-config`, which the ERROR names) or the one it was installing: it installs the agent again also in the same version. If it says that an apt run a cut ended is not finished, let the update window finish it first (`sudo esetlog update-now`), then run it again |
| retention warnings (rules 100594, 100595) | `esetlog retention-now` | more events than planned: lower `RETENTION_DAYS` or grow the disk |
| "event feeding PAUSED" in `esetlog status` | `esetlog wazuh-log`, `journalctl -t esetlog-watchdog` | manager unreachable from the LAN interface (1514/tcp), manager down, or the manager refuses the enrollment (`esetlog doctor` names the reason: agent name still registered, group missing, wrong password); the events wait on disk |
| rules 100590-100592 (firewall drops) | `esetlog fw-log` | scans from the internet or the LAN; an outbound drop (100592) means unexpected traffic from the appliance |
| FIRST BOOT FAILED on the banner | `/var/log/esetlog/firstboot.log`, `esetlog doctor` | the Debian mirror or the DNS servers did not answer during the first boot (the log names the packages it could not install), a wrong value in the configuration, or a restart, a power cut or a shutdown of the host ended the first boot (the log says so); fix the cause, then `sudo esetlog firstboot-retry`: it runs the first boot again, finishes what an apt run cut off left in dpkg, installs again what that run left half-installed while dpkg unpacked it, installs what is missing and restarts the appliance when it has finished ([INSTALLER.md](INSTALLER.md)) |
| PACKAGES MISSING on the banner, rule 100687 | `esetlog doctor` | a package the appliance needs is not installed: a first boot whose Debian mirror did not answer (before version 1.5.0 it could finish so), a package removed by hand, or one that a power cut or a restart left half-installed or unconfigured. Without `rsyslog-openssl` the receiver runs but does not listen; without `jq` the delivery guard keeps no confirmed positions and an HA pair does not pair. The update window installs it once the mirror answers (`esetlog update-now`) and restarts the appliance (rule 100593 when it cannot) |
| `rsyslog: active, NOT listening on 6514` on the banner, rule 100686 | `journalctl -u rsyslog`, `esetlog doctor` | the receiver could not load its TLS driver (`rsyslog-openssl` missing, see the row above) or its certificate; ESET cannot deliver until it listens |
| rule 100689 (the receiver did not listen in two state reports in a row) | `esetlog doctor`, `journalctl -u rsyslog` | the receiver does not run (it cannot start, for example while the firewall cannot be loaded) or runs without its listener (rule 100686, the row above); ESET cannot deliver until it listens again |
| rule 100596 (tenant rejected) | `esetlog rejected` | another ESET tenant sends to your appliance, or your own tenant identifier changed (compare `esetlog status`) |
| rule 100597/100598 (self-check) | `esetlog selfcheck-now` | the message names the condition: silent ESET feed (no heartbeat, of either service while both are configured; a service or an event type that came every day and fell silent, "What ESET sends"), certificate, processes, the agent not reading the feed, long pause, feeding stalled, storage, test sources, tenant not pinned, `/etc/esetlog/config` that does not parse ("Certificate renewal and configuration changes"), the hourly seals not made (`esetlog-seal` failed: `journalctl -u esetlog-seal`, "Seals of the event store"), an agent that can neither enroll nor connect (no enrollment password or key: node B before the pairing, otherwise `esetlog set-enroll-password`) |
