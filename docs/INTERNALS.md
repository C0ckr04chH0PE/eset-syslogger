# Internals

For whoever changes the appliance's code: where it keeps its state, who writes and who reads each file, which
services run when, and the states of the delivery guard and the HA pair. The reasons are in [DESIGN.md](DESIGN.md),
the administration in [OPERATIONS.md](OPERATIONS.md). `scripts/check-internals.py` (part of `scripts/validate.sh`
and of CI) fails when the code names a state file under `/run/esetlog`, `/var/lib/esetlog` or `/etc/esetlog/state`
that this page does not list: a new file needs its row here.

## Code

| Path | What |
| --- | --- |
| `rootfs/usr/local/sbin/esetlog` | the administrator's tool (`esetlog help`); also applies the settings the other HA node sends. The dispatcher: its commands are the `cmd_<command>` functions of its parts in `lib/esetlog/cli/` |
| `rootfs/usr/local/sbin/esetlog-watchdog` | the delivery guard: a look every second (every 5 s after a quiet look: everything fed read and confirmed, nothing to feed or held back), feeds the next dose, holds back while the manager does not answer, feeds again after a failure, moves the checkpoint, repairs an agent that does not read the feed, and once a minute notes how fast events are written, fed and confirmed (`rates_sample`). Its look runs in stages (`feed_file`, `observe`, `losses`, `hold_back`, `feed_next`, `slower_checks`, `quiet_look`); the stages act on what the `decide_*` functions of `delivery/decide.sh` answer |
| `rootfs/usr/local/sbin/esetlog-agent-prestart`, `-prestop` | `ExecStartPre` and `ExecStop` of `wazuh-agent`: the order of the nodes, a new feed file fed from the confirmed positions; no more doses and a wait for a confirmation before a stop |
| `rootfs/usr/local/lib/esetlog/delivery.sh` | the feed (doses, feed files), the checkpoint of confirmed positions, the views of the agent (its statistics files, `/proc`, `ss`): its constants, then its parts in `lib/esetlog/delivery/` |
| `rootfs/usr/local/lib/esetlog/guard.sh` | the delivery guard's setting (`DELIVERY_GUARD`), the views it trusts for each agent process, the agent version notes |
| `rootfs/usr/local/lib/esetlog/outage.sh` | feeding held back (the flag the tools respect), the size of the event store |
| `rootfs/usr/local/lib/esetlog/packages.sh` | the Debian packages the appliance needs and which of them are missing: the base packages of cloud-init's package stage (both seeds take the list from here), what the first boot checks before it finishes, what doctor, the self-check, the banner and `esetlog status` report and what the update window installs; the packages the installer medium carries so that the first boot can install nftables without a mirror (`ESETLOG_MEDIUM_PACKAGES`: the build downloads them into `appliance/nft/` on the medium, the installer copies them to `/var/cache/esetlog/nft`, the first boot installs them when nftables is missing and deletes the files either way) |
| `rootfs/usr/local/lib/esetlog/seen.sh` | what ESET sends, by sender and by event type: a summary of the receiver's audit log and heartbeat log, which the self-check keeps up to date and the state report and `esetlog status` read |
| `rootfs/usr/local/lib/esetlog/seal.sh`, `sbin/esetlog-seal` | the hourly seals of the event store and their chain, what is sent of them to the receiver, `esetlog verify-store` |
| `rootfs/usr/local/lib/esetlog/nodes.sh` | the Wazuh nodes: checks, order, the `<server>` blocks |
| `rootfs/usr/local/lib/esetlog/addr.sh` | lists of addresses and networks as the firewall takes them: an entry inside another one is refused (also used by the installer wizard) |
| `rootfs/usr/local/lib/esetlog/agentconf.sh` | writes `ossec.conf` (from `rootfs/etc/esetlog/ossec.conf.tpl`) and `local_internal_options.conf` for the agent version installed |
| `rootfs/usr/local/lib/esetlog/ha.sh`, `sbin/esetlog-ha` | the HA pair: shared settings, roles, the channel to the other node, the update order. `esetlog-ha` keeps its helpers, the daemon's round and the dispatcher; its commands are in its parts in `lib/esetlog/ha/` |
| `rootfs/usr/local/lib/esetlog/edr.sh`, `sbin/esetlog-edr` | ESET's products on the appliance |
| `rootfs/etc/rsyslog.conf` | the receiver |
| `rootfs/usr/local/sbin/esetlog-*` (others) | one job each: `-precreate`, `-cleanup`, `-selfcheck`, `-smoke` (doctor), `-banner`, `-update`, `-upgrade`, `-tasks`, `-firstboot`, `-render`, `-trim`, `-fwlog`, `-rotate-ok`, `-state` (the state as JSON: `esetlog status --json` and the report for the manager) |

### Code layout

Three tools are built from parts, POSIX sh files in folders of `/usr/local/lib/esetlog` that the tool (or library)
sources before it does anything; a part defines functions and, at most, the initial values of the variables it owns.

| Part | Sourced by | What |
| --- | --- | --- |
| `cli/common.sh` | `esetlog` | output, input checks, the configuration file (`setcfg`, `stage`, `undo`) |
| `cli/status.sh`, `certs.sh`, `network.sh`, `receiver.sh`, `updates.sh`, `wazuh.sh`, `ha.sh`, `edr.sh`, `diag.sh`, `help.sh` | `esetlog` | the commands of one subject each (`cmd_<command>`), with the helpers only they use |
| `delivery/agent.sh` | `delivery.sh` | the agent as the guard sees it: statistics files, processes, the connection (`ss`), its state file |
| `delivery/store.sh` | `delivery.sh` | the event store and the positions in it: what was fed since the last rewind, what the manager confirmed |
| `delivery/feed.sh` | `delivery.sh` | the feed file, its doses and the reader holding it open |
| `delivery/transport.sh` | `delivery.sh` | messages the agent dropped, whether the manager answers |
| `delivery/checkpoint.sh` | `delivery.sh` | the candidate position and its confirmation |
| `delivery/decide.sh` | `delivery.sh` | the guard's decisions as pure functions (below) |
| `delivery/rates.sh` | `delivery.sh` | how fast events are written, fed and confirmed (a sample a minute), the feed's speed, and what follows for what waits (`esetlog status`, the state report) |
| `ha/config.sh` | `esetlog-ha` | keys, keepalived's and the channel's configuration, the placeholder certificate, setting a node up |
| `ha/health.sh` | `esetlog-ha` | keepalived's health check and the role changes keepalived reports |
| `ha/sync.sh` | `esetlog-ha` | what this node publishes, sends and answers; keeping the two nodes in step |
| `ha/pairing.sh` | `esetlog-ha` | the pairing over TLS keyed by the pairing password |
| `ha/control.sh` | `esetlog-ha` | planned switchover, hold and the status |

Conventions the parts follow (`scripts/check-contracts.py`, part of `scripts/validate.sh`, checks the first two):

- each function says what it takes and what it does, in a comment on its first line or on the line above it (a
  library's header may list its functions instead, as `pki.sh` does);
- each part names in its header what sources it, and the variables it reads from there (`shellcheck` checks each
  part on its own; a name that comes from another file is declared there with `# shellcheck disable=SC2154`);
- POSIX sh has no local variables: a function's temporaries begin with `_`, those of `ha.sh` with `_ha_`. What a
  function hands to its caller is named by prefix: `S_` the agent's state file (`agent_state_read`), `R_` its
  reader's statistics (`reader_stats`), `L_` its connection (`agent_link`), `FR_` the reader of the feed file
  (`feed_reader`), `D_` the last dose (`feed_dose`), `V_` the views the guard trusts (`guard_views`), `P_` the other
  node's last state (`peer_fields`), `C_` what this node publishes (`publish`), `DECISION` the answer of a
  `decide_*` function;
- a `decide_*` function takes everything it decides on as arguments, reads and writes nothing else, never fails and
  sets `DECISION` to one word; the guard's stages observe first, ask, then act. `tests/decide/run.sh` checks the
  decisions in tables;
- errors: an `esetlog` command checks its input before it changes anything (a usage line, exit 1); a failed step
  says `ERROR: ...` and puts the configuration back (`undo`), or works on a copy kept only once it succeeded
  (`stage`). `esetlog-ha` ends a command with `die` (`ERROR:` on stderr, exit 1). The services (`esetlog-watchdog`,
  the pair's daemon) log what failed and carry on with the next round. A library function reports a failure by its
  exit status; what it prints, its comment says (`nodes_check`, for one, prints the reason of a refusal).

## Services and timers

| Unit | Runs | When, ordering |
| --- | --- | --- |
| `rsyslog` | the receiver, as the user `esetlog` | `ExecStartPre` `esetlog-precreate`; not ordered after the agent |
| `wazuh-agent` | the agent (the package's own `ExecStart`), `TZ=UTC` | after `esetlog-precreate` and the receiver (a shutdown stops the receiver only after the agent's stop, which waits up to 45 s for the confirmation); `ExecCondition`: the enrollment password or a key (`authd.pass`, `client.keys`; node B until node A sends the password); hooks `esetlog-agent-prestart` and `-prestop`; `Restart=on-failure` after 10 s |
| `esetlog-watchdog` | the delivery guard, `--loop` | after `esetlog-precreate` and before the agent, so a shutdown stops it after the agent (whose stop waits for the confirmation the guard records); always restarted; `WatchdogSec=120` (a look that hangs restarts it) |
| `esetlog-precreate` (+ timer) | the event store and its rights, empty hourly files for this and the next hour, the appliance's own log files (the agent opens a file that appears while it runs at its end, so they are there before it starts); while no receiver runs, a line end after a cut last line of the current hour's file | at boot before the agent and the receiver, hourly at :45 |
| `esetlog-cleanup` (+ timer) | retention of the event files | every 15 minutes |
| `esetlog-rotate` (+ timer) | rotation of the logs the agent reads | hourly, `ExecCondition` `esetlog-rotate-ok` |
| `esetlog-selfcheck` (+ timer) | warnings to `selfcheck.log`, repairs | 5 minutes after boot, then every 10 minutes |
| `esetlog-state` (+ timer) | the state as one JSON line to `/var/log/esetlog/state.log`, which the agent reads (rules 100627, 100688 and 100689); nothing with `STATE_REPORT=no` | 4 minutes after boot, then every 15 minutes |
| `esetlog-seal` (+ timer) | seals every closed hourly event file without a seal and sends the seals the receiver has not taken yet into its local socket (`seal.sh`); a seal it cannot make ends the run with 1 and leaves the unit failed until a later run ends with 0 (the self-check warns; the check of an upgrade after its restart leaves the unit out) | 7 minutes past every hour (`Persistent=true`) |
| `esetlog-replay` (transient) | `esetlog-replay send`: the events of a span of hours into the receiver's local socket once more (`esetlog replay`), `ProtectSystem=strict`, writable only `/run/esetlog` and `/run/esetlog-inject` | started by `esetlog replay`, ended by `esetlog replay stop` or when all is sent |
| `esetlog-banner` (+ timer) | the console's login screen and the SSH message | at boot, every minute (after a first start that finished; before, once when a first start fails, and at the next start after a cut) |
| `esetlog-update` (+ timer) | the update window: `dpkg --configure -a`, a missing package the appliance needs, what a cut left half-installed while dpkg unpacked it installed again (one whose removal a cut ended is left to apt), `apt-get dist-upgrade` (on a pair in the order of the pair); a Wazuh agent left half-installed is an error that names `esetlog agent-upgrade` with the version the agent had | daily at `UPDATE_HOUR` |
| `esetlog-upgrade-verify` (+ timer) | after an upgrade: keeps it, or rolls it back (the check: the receiver's TLS handshake, the firewall, the services, no failed unit of the appliance's own but `esetlog-seal`, sudo and PAM) | every minute while an upgrade waits for its check |
| `esetlog-fwlog` | copies kernel drops into `firewall.log` and `kernel.log` | always |
| `esetlog-dns` | the local resolver while ESET's products use it | on demand |
| `keepalived`, `esetlog-ha`, `esetlog-peer-sshd`, `esetlog-ha-pair` | the HA pair | HA nodes only |
| `esetlog-trim`, `esetlog-firstboot-console` | after the installation | once |

## State files

`/run` is lost at every boot, `/var/lib` and `/etc` are kept. "Guard" is `esetlog-watchdog`, "start" and "stop" the
agent unit's hooks.

### Holding back

| File | Written by | Read by | Meaning |
| --- | --- | --- | --- |
| `/run/esetlog/feed-paused` | guard; removed by start | guard, rotate-ok, update, selfcheck, banner, status | feeding is held back; holds the time |
| `/run/esetlog/pause-reason` | guard; removed by start | guard, banner, status | `outage` (the manager does not answer) or `buffer` (the agent's send buffer fills up) |
| `/run/esetlog/reconnected-since` | guard; removed by start and stop | guard | the manager answers again, feeding goes on once it has for 8 s |
| `/run/esetlog/agent-started` | start | guard | the agent's last start through its service: 30 s for its handshake before a silent manager counts as an outage |
| `/run/esetlog/guard.lock` | guard, start (`flock`) | | one of them at a time |
| `/run/esetlog/said-incident`, `/run/esetlog/said-repair`, `/run/esetlog/said-enroll-old` | guard | guard | when that was last said or done (an incident with the guard off, a repair of the agent, the enrollment of an agent before 4.1 through `agent-auth`) |
| `/run/esetlog-inject/inject.sock` | rsyslog (its runtime directory) | `esetlog-tasks`, `esetlog-seal`, `esetlog-replay` | the receiver's local socket for the appliance's own objects (task runs, the seals of the event store); and the events `esetlog replay` sends once more (program `esetlog-replay`) |

### The feed and the checkpoint (`delivery.sh`)

| File | Written by | Read by | Meaning |
| --- | --- | --- | --- |
| `/var/log/eset/feed/eset-<time>-<n>.json` | guard, start | the Wazuh agent | the feed file the doses go to (one at a time; created empty, written once the reader holds it open) |
| `/var/lib/esetlog/feed.seq` | guard, start | guard, start | the last number a feed file got: no name is used twice |
| `/run/esetlog/feed-current` | guard, start | guard, status, doctor, selfcheck | `<feed file> <epoch created>` |
| `/run/esetlog/feed-reader` | guard | guard, status, doctor, rotate-ok | `<pid> <fd> <epoch>`: the agent's process holding the feed file open |
| `/run/esetlog/feed-dose` | guard, start | guard, status, selfcheck | `<bytes> <lines> <epoch>` of the feed file after the last dose |
| `/run/esetlog/feed-read` | guard | guard | `<bytes> <epoch>`: the reader seen at that position since |
| `/run/esetlog/feed-read-prev` | guard | guard | `<bytes> <epoch>`: the reader's position at the last look (what it has worked through since) |
| `/run/esetlog/feed-base` | guard, start | guard | `/run/esetlog/fed` when the current feed file was made |
| `/run/esetlog/feed-journal` | guard, start | guard | `<feed bytes> <feed lines> <offset> <inode> <event file>` after each dose into the current feed file: what a candidate takes for what the reader has read through |
| `/run/esetlog/fed` | guard, start | guard, stop, cleanup (guard off), status | `<offset> <inode> <event file>`: fed since the last rewind |
| `/var/lib/esetlog/delivered.json`, `delivered.json.prev` | guard | guard, start, stop, cleanup, selfcheck, status, doctor | the positions in the event files the manager has confirmed, with each file's inode; the confirmation before |
| `/var/lib/esetlog/packed-fed` | cleanup | trace-event | the packed event files that were packed with the delivery guard off: fed to the agent, not confirmed |
| `/run/esetlog/checkpoint-candidate` | guard | guard | `/run/esetlog/fed` as it was when the candidate was taken |
| `/run/esetlog/checkpoint-candidate.state` | guard | guard | its step: connection, times, counters, the view it goes by (`doc` or `sys`) |
| `/run/esetlog/flowing-since` | guard; removed by start | guard | start of the current open way to the manager |
| `/run/esetlog/agent-connection` | guard; removed by start | guard | `<agentd pid>|<connection>` the guard follows |
| `/run/esetlog/agent-processes` | guard; removed by a new feed file | guard | `<agentd pid> <reader pid>` the doses since the rewind went to |
| `/run/esetlog/delivery-uncertain` | guard; removed by a rewind and by start | guard, stop | something may have been lost: a rewind is due (holds what) |
| `/run/esetlog/rewind-at` | guard, start | guard, selfcheck | the last rewind (at most one in 30 s) |
| `/run/esetlog/agent-stopping` | stop; removed by start | guard, selfcheck | `<agentd pid>`: an orderly stop of that process, no dose meanwhile |
| `/run/esetlog/agent-log-position` | start, guard | guard | how far the agent's own log has been examined |
| `/run/esetlog/reader-drops` | guard; removed by start | guard | `<reader pid> <drops>`: the drops of the feed the reader's statistics counted |
| `/run/esetlog/rates` | guard | status, state | a sample a minute, the last 60: `<epoch> <s> <written> <fed> <confirmed> <not fed> <held> <busy>` (bytes; busy: the feed had a backlog all along) |
| `/run/esetlog/rates-last` | guard | guard | the positions at the last sample: `t <epoch> <not fed> <held>`, then `<w\|f\|c> <bytes> <inode> <event file>` per file (written, fed, confirmed) |
| `/var/lib/esetlog/feed-capacity` | guard | status, state | `<bytes a second> <epoch>`: the feed's speed, the fastest busy minute of the last hour that had one |
| `/run/esetlog/replay` | `esetlog-replay` | `esetlog replay status` and `stop` | `<run> <sent> <total> <started> <rate>`: the last replay and how far it got |

### The views of the agent (`guard.sh`)

| File | Written by | Read by | Meaning |
| --- | --- | --- | --- |
| `/run/esetlog/agent-views` | guard; removed by start | guard, stop, selfcheck, status, doctor | per process of wazuh-agentd and of the reader: looks in a row their statistics file did not fit, and whether it is left aside |
| `/run/esetlog/agent-clock` | guard | guard | `<agentd pid> <s>`: the zone offset of the times in the agent's state file |

The setting `DELIVERY_GUARD` (`auto` or `off`) is read from `/etc/esetlog/config` at every look; nothing else of it is
kept.

### The agent's own files the guard reads

| File | Meaning |
| --- | --- |
| `/var/ossec/var/run/wazuh-agentd.state` (`ossec-agentd.state` before 4.2) | Wazuh's statistics file: status, last keepalive and answer, messages sent and buffered (every 2 s: `agent.state_interval`) |
| `/var/ossec/var/run/wazuh-logcollector.state` (from 4.2) | Wazuh's statistics file: bytes and lines read per file, messages dropped per target (every 2 s: `logcollector.state_interval`) |
| `/var/ossec/logs/ossec.log` | the lines of dropped messages (`ESETLOG_DROP_RE`), a second source |
| `/proc/<pid>/fd`, `/proc/<pid>/fdinfo` | which process holds the feed file open, and how far it has read it |
| `ss -tnpi`, `ss -xanp` | the agent's connection to a node (its process, the bytes not yet acknowledged, when data last came back) and the local socket it takes the reader's messages from |

### Self-check, banner, update, upgrade

| File | Written by | Read by | Meaning |
| --- | --- | --- | --- |
| `/run/esetlog/selfcheck/<key>` | selfcheck | selfcheck | when a warning was last written (one file per condition) |
| `/run/esetlog/ha-versions-since` | selfcheck | selfcheck | since when the nodes of a pair run two versions (the warning comes after a quarter of an hour) |
| `/run/esetlog/hour-counts` | state | state | the counts of the last full hour's event file (name, size, events, heartbeats, shortened, other format): counted once |
| `/var/lib/esetlog/heartbeat-seen`, `/var/lib/esetlog/events-seen` | selfcheck | selfcheck | ESET has sent a heartbeat, an event, at least once |
| `/var/lib/esetlog/seen` | selfcheck (`seen_update`, every 10 minutes) | selfcheck, state, `esetlog status` | what ESET sends (`seen.sh`): for each sender (ESET PROTECT, ESET Cloud Office Security, the test sources, other addresses) and for each event type of a sender, its last time, on how many days in a row it came, its counts in the hour of that time and in the hour with messages before; how far the audit log and the heartbeat log were read (their inode and offset, so that a rotation is followed). The readers add what the logs gained since, without writing |
| `/var/lib/esetlog/seals.log` | seal | seal, `esetlog verify-store`, selfcheck, `esetlog status` | the seals of the event store, one JSON object a line, oldest first, never rewritten (`seal.sh`) |
| `/var/lib/esetlog/seal-chain`, `/var/lib/esetlog/seal-sent` | seal | seal, `esetlog status` | the identifier of this appliance's chain of seals; the hash of the last seal handed to the receiver |
| `/var/lib/esetlog/seal-verified` | selfcheck | selfcheck | when the self-check last checked the event store against its seals (once a day) |
| `/run/esetlog/seal.lock` | seal | seal | held while a run seals (the timer's and one by hand never seal at the same time) |
| `/run/esetlog/motd` | banner | the SSH login message | the status for SSH logins |
| `/run/esetlog-banner.redraw`, `/run/esetlog-banner.key`, `/run/esetlog-banner.shown` | banner | banner | when and what the console's login screen last showed |
| `/run/esetlog/reboot-due` | update | update, banner, doctor | a restart is due (updated packages) |
| `/run/esetlog/update.lock` | update | update | one update window at a time |
| `/var/lib/esetlog/upgrade/staged.pgp`, `/var/lib/esetlog/upgrade/staged.version` | `esetlog upgrade` | update | a signed upgrade package waiting for the update window |
| `/var/lib/esetlog/upgrade/rollback` | upgrade | upgrade | the files of the version before, for a rollback |
| `/var/lib/esetlog/upgrade/verify`, `/var/lib/esetlog/upgrade/check`, `/var/lib/esetlog/upgrade/restore-failed` | upgrade | upgrade-verify, status | the upgrade waits for its check; the check; a rollback that failed |
| `/var/lib/esetlog/upgrade/work` | upgrade | upgrade | the unpacked package |
| `/var/lib/esetlog/support` | `esetlog support-bundle` | the administrator (scp) | the last support bundle (0640, group of the administrator; the directory 0711 root): one at a time |
| `/etc/esetlog/state/firstboot.done`, `/etc/esetlog/state/firstboot.failed` | firstboot; the `bootcmd` of both seeds (`installer/esetlog-install`, `seed/user-data.tpl`) writes failed at a boot that finds `firstboot.log` without either marker (a first start that a restart, a power cut or a shutdown ended) | firstboot, status, banner, doctor, `esetlog firstboot-retry`, `esetlog-firstboot-console` (its unit's condition) | the first boot finished, or failed (with the time) |
| `/run/esetlog/firstboot.lock` | firstboot (`flock`) | firstboot | one run of the first boot at a time (cloud-init's, or `esetlog firstboot-retry`) |
| `/run/esetlog/client.keys` | firstboot | firstboot | the Wazuh agent's key while the first start removes an agent that a cut left half-installed (dpkg removes the key with the package); put back right after the removal |
| `/etc/esetlog/state/trim-pending` | firstboot | trim | packages left to remove after the installation |
| `/var/lib/esetlog/edr/mok-pending` | edr, firstboot | edr, selfcheck | ESET's kernel module waits for its signing key to be confirmed (holds the one-time password) |
| `/var/lib/esetlog/edr/mok` | edr | edr | the key that signs ESET's kernel module (`MOK.der`, `MOK.priv`, `hash`) |
| `/var/lib/esetlog/edr/packages`, `/var/lib/esetlog/edr/history` | edr | edr | the Debian packages installed for ESET's products (removed with them); what was installed when |
| `/var/lib/esetlog/edr/work` | edr | edr | an installer while it is checked and run |
| `/var/lib/esetlog-tasks/learned` | `esetlog-tasks` (as the receiver) | `esetlog-tasks`, `esetlog task-types` | the types of client tasks learned from the console |
| `/var/lib/esetlog-tasks/taught` | none (an earlier version kept the task types set by hand there) | the upgrade (`installer/update-apply.sh`) | moved by an upgrade to `/etc/esetlog/tasks-taught` (root's file: `esetlog set-task-type`, `del-task-type`, the settings from the other node of a pair; read by `esetlog-tasks` with the receiver's rights) and removed |
| `/var/lib/esetlog-tasks/unknown`, `/var/lib/esetlog-tasks/pending`, `/var/lib/esetlog-tasks/unsent` | `esetlog-tasks` | `esetlog-tasks`, `esetlog task-types` | runs written without a type; runs waiting for their creation entry when the helper stopped; objects the socket did not take |

### HA pair (`ha.sh`, `esetlog-ha`)

| File | Meaning |
| --- | --- |
| `/etc/esetlog/ha/` | `peer.env`, the channel's keys (`peer_ed25519`), `known_hosts`, the channel's own sshd (`ssh_host_ed25519_key`, `sshd_config`) |
| `/var/lib/esetlog/ha/paired`, `/var/lib/esetlog/ha/keys-exchanged` | the pairing is done |
| `/var/lib/esetlog/ha/settings.version`, `/var/lib/esetlog/ha/identity.version` | which node's settings and certificate are newer |
| `/var/lib/esetlog/ha/identity-ok`, `/var/lib/esetlog/ha/identity-placeholder` | the pair's certificate is in place, or a placeholder waits for node A's |
| `/var/lib/esetlog/ha/fresh` | this node was installed anew (the other node's settings count) |
| `/var/lib/esetlog/ha/hold` | held as standby (`esetlog ha hold on`) |
| `/var/lib/esetlog/ha/yield-until` | gives the active role away until this time (both nodes were active) |
| `/var/lib/esetlog/ha/update.state`, `/var/lib/esetlog/ha/update-verify` | the update order of the pair: `running`, `rebooting`, `done-ok`, `skipped` or `failed` (date, time, note); a node checking itself after its update restart |
| `/var/lib/esetlog/ha/eth0-dns` | the WAN resolvers to set once the interface is up |
| `/var/lib/esetlog/ha/inbox`, `/var/lib/esetlog/ha/outbox`, `/var/lib/esetlog/ha/work.<id>` | requests of the other node and their answers; the request being handled |
| `/run/esetlog/ha/role`, `/run/esetlog/ha/role-since`, `/run/esetlog/ha/role-prev` | the role (`MASTER`, `BACKUP`, `FAULT`) keepalived gave, since when, before |
| `/run/esetlog/ha/check-reason` | why this node is not eligible (empty: it is) |
| `/run/esetlog/ha/state.json`, `/run/esetlog/ha/peer.json` | this node's published state, the other node's last one (the self-check and the state report take this node's digest of the shared settings from `state.json`: the digest covers the administrator's SSH keys, which their sandbox cannot read) |
| `/run/esetlog/ha/agent-down-since` | the agent has had no manager since |
| `/run/esetlog/ha/takeover-planned`, `/run/esetlog/ha/switchover-out` | a planned switchover in progress |
| `/run/esetlog/ha/update-requested`, `/run/esetlog/ha/settings.applied` | the other node asked for the update window; settings it sent were applied |
| `/run/esetlog/ha/send-settings.err`, `/run/esetlog/ha/send-identity.err`, `/run/esetlog/ha/send-tasks.err` | the answer of the other node to the last send of the settings, the certificate or the task types that did not work (gone after one that did); while `send-settings.err` is there, the settings are sent again after 15 seconds instead of a minute |
| `/run/esetlog/ha/send-settings.lock`, `/run/esetlog/ha/send-identity.lock`, `/run/esetlog/ha/send-tasks.lock` | a send of that kind runs (one at a time; a lock older than 90 s counts for nothing) |
| `/run/esetlog/ha/update-ready` | the rounds in a row in which this node was found healthy after its update restart (it reports after fifteen) |
| `/run/esetlog/ha/upgrade-runs-here` | the other node sent a package of the version this node runs already: its next update window is answered at once |
| `/run/esetlog/ha/pair-status`, `/run/esetlog/ha/pair-www` | the pairing's progress |
| `/run/esetlog-peer-sshd.pid` | the channel's sshd |

## The guard's look

| Step | What |
| --- | --- |
| feed file | the current one is there (else a new one; when doses were in it, a rewind) |
| views | the agent's processes, its connection, its statistics files checked against them (`guard_views`) |
| failures | another agent process, another connection, a message dropped, lines passed over, the send buffer full, the feed file not as left: a rewind is due (with the guard on) |
| holding back | the manager not answering in any view: no dose; answering again on the same connection: on; the send buffer at 40 %: no dose until 5 % |
| checkpoint | a step (below) |
| dose | the next one, once the reader's position is at the end of the feed file (the last dose read); only the lines that are one JSON object (from `{` to `}`): another line, cut short or after zero bytes, is passed over with a warning and the position moves past it; a new feed file past 32 MiB |
| repair | a feed file the running agent has not opened for a minute, a dose unread for two: the agent's configuration written again if it lacks the feed, the agent restarted (at most every 15 minutes) |

## The checkpoint

Every look of the guard moves one checkpoint a step (details in DESIGN.md, "Delivery to the manager"):

| Step | Reached when (with the agent's state file) | Reached when (the system's view alone) |
| --- | --- | --- |
| candidate | the reader has read everything fed, after 6 s of an open way (answered, the reader holding the feed file, the agent's local socket empty) | the same |
| settled | the way stayed open 4 s more: those lines are in the send buffer, its count is noted | the same, nothing counted |
| ready | the buffer was seen empty since, or that many messages and more were sent | 25 s later, with nothing unacknowledged in the connection |
| confirmed | a keepalive went out after "ready" and a later one was answered more than 5 s after it, on the same connection | data came back from the node later than 5 s after "ready", twice at least 2 s apart, on the same connection |

A replaced connection, a failure (above) or a manager that does not answer drops the candidate (`checkpoint_drop`).

## Tests

| Test | Where it runs | What |
| --- | --- | --- |
| `scripts/validate.sh` | CI (`checks`), the build | syntax and shellcheck of every script and part, the rules' references, firewall, rsyslog and unit files, pins, the release keys (none of them a test key, but in a test build; `--release-key <file>` runs that check alone, and the `checks` workflow uses it to show that a test key behind the release keys is refused), this page (state files, the contracts of the functions) |
| `tests/decide/run.sh` | CI (`checks`), dash | the guard's decisions (`delivery/decide.sh`): tables of inputs and the word each case decides |
| `tests/rates/run.sh` | CI (`checks`), dash | the rates (`delivery/rates.sh`): samples on event files and positions made up in a directory of their own (growth, feeding again, a gap, a busy minute, held back), a table of what follows for what waits, and the retention's limit on how long the event store holds what waits (`RETENTION_DAYS`) |
| `tests/seen/run.sh` | CI (`checks`), dash | what ESET sends (`seen.sh`): the summary of an audit log and a heartbeat log made up in a directory of their own (the rotated copies on the first run, lines added, a line still being written, rotations, the limits), what the state report takes from it and what the self-check finds silent |
| `tests/seal/run.sh` | CI (`checks`), dash | the seals (`seal.sh`): hourly files made up in a directory of their own (closed and not, packed, empty, one still written), the chain, what is sent and sent again after a refusal, and what `esetlog verify-store` finds (a changed file, a broken chain, files removed); a seal that cannot be made (a file that cannot be read, `seals.log` that cannot be written, no `jq`) ends the run with exit 1 once the others are sent, and each seal is synced to the disk |
| `tests/cli/run.sh` | CI (`checks`), a throwaway container | `esetlog` on a single appliance: a fixed list of commands, valid and not; exit code, output, what changed and which stand-ins were called must equal `tests/cli/golden.txt` |
| `tests/ha/run.sh` | CI (`checks`), a throwaway container | `esetlog-ha` on node A, node B and a single appliance, shared settings changed with `esetlog` on a node of a pair and taken from the other node (also those the receiver does not use, the administrator's keys alone, Wazuh nodes and SSH sources outside the LAN subnet), node B's health check while node A is silent on the channel, the state report's `ha_settings` with the home directories out of its reach (as in its unit), and the update window (`esetlog-update`: a single appliance, the standby and the active node, an upgrade of the pair, one that stopped half-way and one that waits for the other node's own window, the packages the appliance needs, an interrupted dpkg, packages a cut left half-installed or unconfigured (a kernel, `jq`, the Wazuh agent, also with the list of Wazuh's repository left behind), a kernel whose removal a cut ended, the check after an update restart with the agent's service not active, a restart deferred while the node holds the shared address, a result written after midnight); stand-ins for keepalived, systemd, apt, dpkg, the mirrors, the upgrade tool, ESET's kernel modules (`esetlog-edr`), the date and the other node; the transcript must equal `tests/ha/golden.txt` |
| `tests/agent-start/run.sh` | CI (`checks`), a throwaway container | the start hook and the feed without an agent: doses (a line that is not one JSON object passed over), feeding again, the checkpoint by either view, the views, the agent configuration for older versions, `esetlog-precreate` ending a cut last line, a configuration that does not parse, the repair of an agent that does not open the feed (in any local time zone) |
| `tests/receiver/run.sh` | CI (`checks`) | rsyslogd with the appliance's configuration: what lands in the event files |
| `tests/fuzz/run.sh` | CI (`fuzz`, ten minutes drawn from the commit), by hand for longer | generated and damaged input: messages over TLS to rsyslogd with the appliance's configuration, `esetlog-tasks` with its input and state files, what a node takes from the other node of a pair (its settings, its state, its task types), the address checks of the installer and of `esetlog` against each other (the installer's checks of the ESET and test source lists take every list `esetlog` takes) and nft; what must hold is in `tests/fuzz/fuzz.py`, and every case it found stays in `tests/fuzz/cases` and runs first |
| `tests/rules/run.sh` | CI (`rules`, several manager versions) | the Wazuh rules on a real manager: rule and level of prepared events, also of the detection that completes a correlation, of copies of an event (those the repeat rules recognize, and the copy of a correlation's newest counted detection, which is mailed again) and of state reports in which the receiver does not listen, one and several in a row; `wazuh/eset-syslogger-check.sh` there (`rules`, `logtest`; `index` and `template` against a stand-in of the indexer, `tests/rules/fake-indexer.py`) |
| `tests/agent-contract/run.sh` | CI (`agent-contract`, every tested agent version, and weekly the newest) | the appliance's delivery through real agents: every event arrives through a crash, a restart outside the service, a frozen manager, a backlog, dropped messages, another agent version installed and an event file cut in its last line, and a state report written while the agent is stopped arrives too (from agent 4.2 on: for 4.0 and 4.1 the run shows whether it arrived; counted in the manager's archives, those of earlier days included) |
| `tests/vm/run.sh` | CI (`vm`, weekly and on request), before a release | the appliance installed from a test build's ISO (`tests/vm/build.sh`: a key made for the run) on virtual machines, QEMU with KVM in a container, with a real manager: `single` (unattended installation on UEFI with Secure Boot or on BIOS, health check, every event of a stream counted at the manager, `trace-event`, the state as JSON and at the manager, a support bundle without the run's passwords, with the receiver's log free of the errors of the package stage's start and the installed packages only in its package list, a port scan from an allowed and a foreign source, restart (the receiver refusing connections for at most 10 s before the reset), power cut (the login screen of the next start names the last event and no state of an agent that does not run) and a manager cut off under a stream, upgrade packages that must be refused, upgrade and rollback under a stream), `pair` (pairing, node B's installation summary without test sources of its own, no getty restart on a node's console after its HA step, no enrollment refused at the manager, a setting carried over, the active node's power cut with the login screen as in `single`, and the pair's upgrade under a stream), `store` (a full event store while the manager is away), `firstboot` (installed while the way out to the Debian mirrors is refused: the first start installs nftables from the medium and stops without a restart (the hypervisor's events), its banner says FIRST BOOT FAILED (read through the serial port from a login on the console), from both networks the appliance answers no ping and shows 22 and 6514/tcp filtered, also after a restart (whose login screen names nftables active), and only the resolver listens, on loopback; `esetlog firstboot-retry` typed on the machine's console finishes it, and after it nothing of the Debian image is left to upgrade; two packages removed, the self-check, doctor, the banner and the manager say so, the update window installs them, and the login screen after its restart names what it did; then installed again with the way out open and cut off by a power cut as its first start begins the agent's step: FIRST BOOT FAILED and the way back on the login screen of the next start (as the getty of the serial console prints it), `esetlog firstboot-retry` typed on the console finishes it and the appliance restarts by itself; then once more, with a power cut while cloud-init's package stage unpacks: at the next start the first start finishes dpkg's interrupted run and goes on, and `dpkg --audit` finds nothing), `agent-choice` (installed with an agent version that does not exist, then with an older one whose download is refused: both first starts stop without a restart, the banner of the second is read as in `firstboot`, and `esetlog firstboot-retry` finishes it once packages.wazuh.com answers; the older agent held, named by `esetlog status` and `esetlog config-export`, kept by an upgrade of the appliance with a test build; `esetlog agent-upgrade` to the manager's version end to end), `restore` (an appliance exported with `esetlog config-export`, a network among its test sources, lost, installed again from its export, the time measured, the same settings), `from-release` and `pair-from-release` (an appliance and a pair installed from the last published ISO, upgraded to the tree; `from-release` with what 1.5.1 leaves on some appliances, a `WAZUH_VERSION` of another agent and chrony's `leapsectz right/UTC`, which the upgrade puts right); every upgrade of an appliance leaves its agent as it was and counts as kept only when the upgrade to its own version finished healthy, every package list of a run names the installed packages only, and no first start of the tree leaves `/var/cache/esetlog` behind; `load` and `outage` measure and are not part of CI |
| `scripts/release-gate.py` | before a release | whether `checks`, `vm` and, when it ran, `agent-contract` passed on the release commit, asked from GitHub (the weekly run of `agent-contract`, which tests the newest agent only, does not count); nothing is built from a commit that is not green ([RELEASING.md](../RELEASING.md)) |
| `tests/load/send.py`, `count.sh` | anywhere | numbered test events at a chosen rate and size, and which of them a file holds (the manager's alerts or archive, the event files): used by `tests/vm`, and by hand against an appliance and a manager of your own (wazuh/README.md, section 5) |
| `tests/vm-smoke.sh`, `esetlog doctor` | an installed appliance | the whole appliance |
