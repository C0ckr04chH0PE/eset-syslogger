# Changelog

## 1.5.1 (2026-12-28)

* The Wazuh agent 4.14.12 on the installer medium, the newest agent this release was tested with
  (`tests/agent-contract`; the rules also on a manager 4.14.12). The build takes it from `installer/build.env` now,
  not the newest agent of Wazuh's repository, so a new agent never changes a build of the tree. An appliance
  upgraded to 1.5.1 keeps the agent it runs: `esetlog agent-upgrade 4.14.12` moves it, with a manager 4.14 or newer.
* The installer asks for the Wazuh agent version (the wizard, `WAZUH_AGENT_VERSION` in the answers file): the agent
  on the medium, or another Wazuh 4 version from 4.0.4 on for an older manager, downloaded at the first start from
  packages.wazuh.com and verified with the repository key shipped in the appliance. A first start that cannot
  download it ends as FIRST BOOT FAILED; `esetlog firstboot-retry` once the cause is fixed.
* `esetlog agent-upgrade` refuses a version older than 4.0.4, the oldest agent tested.
* `esetlog config-export` names the agent the appliance runs (`WAZUH_AGENT_VERSION`). Before, a comment named the
  agent of the installer medium, also after `esetlog agent-upgrade` had installed another one.
* The build-host workflow (`build.sh`) installs the agent version `WAZUH_AGENT_VERSION` names: its first boot
  took the newest agent of the repository instead.
* Fuzzing of the input handling: `tests/fuzz/run.sh`, ten minutes in the `checks` workflow drawn from the commit,
  longer by hand. It sends generated and damaged input to the receiver (real rsyslogd with the appliance's
  configuration), the helper of the client tasks, what a node takes from the other node of a pair, and the address
  checks of the installer and of `esetlog`, and checks what must always hold. Every case it finds stays in
  `tests/fuzz/cases` and runs first. What it found, fixed in this release:
  * the receiver: a whole JSON object followed by other text was written as an event, also when such a message was cut
    (libfastjson, rsyslog's JSON parser, reads the object and leaves the rest unread); an object with a raw tab in a
    string was written as received (the receiver keeps tabs for LEEF); bytes that are not UTF-8 in a message without a
    header, or in its envelope, stayed in the line written for it, which the agent then skipped. A line wraps such a
    message with its message part alone now (`collector_envelope`), and a message whose object begins in that envelope
    (text without a header) is other text. A message longer than 32 400 bytes was cut in bytes, inside a character
    when one stood there, and the values its CEF or LEEF header names had no limit, so a line could be longer than the
    agent forwards: the message is cut at 32 000 bytes now and the values at a few dozen, none inside a character;
  * the installer took 0.0.0.0, networks with a prefix below 8 and lists split at tabs or line ends, which `esetlog`
    refuses (a tab or a line end made one element of the firewall's set); it checks as `esetlog` does now;
  * `esetlog-tasks`: a run in a damaged pending file whose deadline was not a number waited for ever, and one whose
    deadline lay years ahead waited until then; the first goes out at once now, the second waits at most the hold
    (300 seconds). A line that ended inside a character, as only a damaged state file could (the receiver ends its
    lines with a quote), was read together with the next one (bash's `read` in a UTF-8 locale); it reads bytes now;
  * the settings of the other node of a pair: a Wazuh node list with a network in it, and SSH sources that are not
    addresses, ended the apply with a shell error; a shared address equal to this node's WAN address or gateway,
    or with another prefix, was taken; task types out of format were installed. Each is refused now, nothing
    applied, as `esetlog`'s own commands refuse them.

## 1.5.0 (2026-12-21)

* First boot without a Debian mirror: when the access to the mirror was blocked during the first start, cloud-init's
  package stage installed nothing, and the first start went on all the same. Run again as the documentation said, it
  finished without the packages that only that stage installs, and the appliance came up looking healthy: without
  `rsyslog-openssl` the receiver ran but did not listen on 6514 (`rsyslogd -N1` does not notice the missing TLS
  driver), without `jq` an HA pair never paired. Now:
  * the first start installs the base packages that stage could not, and does not finish while a package the
    appliance needs is missing (FIRST BOOT FAILED with the packages and the mirror named, no restart);
  * `esetlog firstboot-retry` runs the first start again once the cause is fixed, and restarts the appliance when
    it has finished;
  * `esetlog doctor`, `esetlog status`, the banner and the self-check (rule 100687, level 10) name a missing
    package; the daily update window installs it once the mirror answers and restarts the appliance (`esetlog
    update-now` does it at once);
  * the banner and the self-check (rule 100686, level 12) show a receiver that runs without listening on 6514;
  * `esetlog ha pair` and `ha enable` refuse without `jq`, and the pairing service says so instead of waiting;
  * an upgrade installs a missing package before its restart: an appliance without `rsyslog-openssl` would otherwise
    fail the check after the restart, and the upgrade would go back;
  * both seeds take the list of base packages from one file (`packages.sh`).
* `esetlog config-export`: the settings as an answers file of the installer, for a new installation that takes them
  over; no password (left empty to be filled in), key or certificate; what the installer does not take follows as
  the `esetlog` commands that set it (docs/OPERATIONS.md, "Restoring an appliance").
* Tests:
  * `tests/ha`: the update window (`esetlog-update`) with stand-ins: a single appliance, the standby and the
    active node of a pair, an upgrade of the pair and one that stopped half-way, a node not eligible, the packages
    the appliance needs; the stand-in of `logger` reads a message on its input to the end (a writer into the pipe
    lost its line now and then).
  * `tests/vm`: `firstboot` (installed while the way out to the Debian mirrors is refused, the first start run again
    from the machine's console, then two packages removed and installed again by the update window) and `restore`
    (an appliance exported, lost and installed again from its export, with the time it takes).
* The update window of the active node of a pair named its critical packages with a space before the bracket.
* Documentation:
  * Continuing the project in a fork (docs/TAKEOVER.md): what it depends on, building a release, your own release
    keys and how installed appliances move to them, the dates that do not wait.
  * ESET Cloud Office Security (docs/SECURITY.md): no field of its messages names the customer reliably, so a
    filter by mail domain would not help; the residual risk stays as described.

## 1.4.1 (2026-12-20)

* SBOM of an installed appliance: the Wazuh agent was listed twice, once from the appliance's package list as if it
  were a Debian package (`pkg:deb/debian/wazuh-agent`); it is now listed once, as Wazuh's package with its hash
  (`pkg:deb/wazuh/wazuh-agent`). The list of the installer medium did not change.
* `wazuh/eset-syslogger-check.sh index` shows a branch in a chain of seals (a seal followed by two, or a file sealed
  twice: the event store written anew, or the appliance back from an older copy of its disk), with the line counts
  of both seals of the file; in 1.4.0 it looked for gaps and wrong hashes only and reported such a chain as
  without a gap. A second chain under the same agent name is named (an appliance installed again, or seals started
  anew). `tests/rules/run.sh` fails a check that ends in a Python error.
* HA pair, shared settings: a change made on a node always counts as newer than the settings it took from the other
  node, also when its clock is behind the other node's (the version of a change is the time, but always above the
  version held). When the other node keeps its own, newer settings (both nodes changed before either heard of the
  other), `esetlog` says that this change will be undone and exits with 1; before, it said that the other node had
  taken the change. A send of the settings that did not work is tried again after 15 seconds instead of a minute.
  The pair test of `tests/vm` shows the pair log, the clocks and the settings version of both nodes when a setting
  does not reach the other node.
* `tests/vm`: the test build has a third key, which the ISO trusts and the later version takes away; a package
  signed with it is refused after the upgrade and still after its rollback (the trusted keys never go back with
  one).
* Documentation:
  * Restoring from a backup of the virtual machine (docs/OPERATIONS.md, "Restoring an appliance"; docs/HA.md): the
    backup keeps the events that wait for the manager, static MAC addresses, what comes a second time, what the
    seals show.
  * Vulnerabilities in the appliance's components (docs/SECURITY.md): the manager's vulnerability detection with
    the appliance's package inventory, Debian's security tracker, the Wazuh agent, the lists of components, no VEX.
  * A compromised release key (RELEASING.md): the advisory, the revocation certificate, the release with the other
    key, what administrators do, both keys lost.
  * Rebuilds of the releases (docs/AUDIT.md): a table of every release's rebuild, how anyone builds a release again
    outside GitHub, and how this compares with SLSA provenance.

## 1.4.0 (2026-12-19)

* Seals of the event store: at 7 minutes past every hour the appliance seals each closed hourly event file, with
  its count of lines and bytes, the SHA-256 of its content (of a packed file unpacked), up to three `collector_id`
  of its ESET events and the hash of the seal before, a chain (`esetlog-seal`, `/var/lib/esetlog/seals.log`).
  Each seal goes to the Wazuh manager like an event, confirmed by the delivery guard (rule 100628, level 3): a copy
  of the chain off the appliance. `esetlog verify-store` checks every file against its seal and the chain; the
  self-check does it once a day and warns when a sealed file changed or the chain is broken (rule 100629, level
  12). A seal shows that a file has not changed since it was sealed; whoever is root on the appliance can write a
  file and its seals anew, which the copy at the manager shows (docs/OPERATIONS.md, "Seals of the event store").
  Replay does not send seals again, and the state report does not count them as events.
* `tests/seal/run.sh` (in `checks`): the seals, their chain, what is sent, and what `esetlog verify-store` finds.
* Tests: `tests/receiver/run.sh` waits for the receiver's audit log before it checks it (the receiver writes it
  after the event files, and the checks could come too early); `tests/seen/run.sh` and `tests/seal/run.sh` also run
  as root where the account `esetlog` exists, and `tests/seal/run.sh` no longer depends on the minute it runs in.
* `wazuh/eset-syslogger-check.sh`, run by hand by the administrator of the Wazuh manager (wazuh/README.md, "Checks
  on the manager"): `rules` (the installed rules against the `SHA256SUMS` of a release, and the version they name:
  the rules file now names its release in its header), `logtest` (sample events through `wazuh-logtest`), `index`
  (the seals as the indexer holds them: hashes, the chain, and their sample events found among the alerts),
  `template install|status` (the numbers of the state report mapped as numbers in new alerts indices). It is part of
  the release's files. `tests/rules/run.sh` runs it on the manager, `index` and `template` against a stand-in of
  the indexer.
* SBOM: the list of components of the installer medium (`eset-syslogger-installer-<version>.cdx.json`, written by
  the build) and of an installed appliance (`eset-syslogger-appliance-<version>.cdx.json`, made when the release is
  signed from the appliance's package list) in CycloneDX 1.6: every Debian package with its version, the Debian
  image and the Wazuh agent with their hashes (`scripts/sbom.py`). Both depend on the package lists and the
  build-info only, are covered by `SHA256SUMS` and its signature, and `scripts/rebuild-release.sh` compares them bit
  for bit.

## 1.3.0 (2026-12-17)

* `esetlog status` and the state as JSON say how fast events are written, fed and confirmed (over about the last five
  minutes; the delivery guard takes a sample every minute) and how fast the feed goes when it has a backlog, and from
  that what waits: when it is fed, that it grows because as much comes in as the feed carries or more, or, while
  feeding is held back, how long the event store holds what comes in meanwhile. New keys: `written_bytes_per_s`,
  `fed_bytes_per_s`, `confirmed_bytes_per_s`, `feed_speed_bytes_per_s`, `catches_up`, `catch_up_s`, `store_limit_s`
  (docs/OPERATIONS.md, "The state as JSON").
* The delivery guard feeds the Wazuh agent in doses of 500 events instead of 250 (`logcollector.max_lines` 2000
  instead of 1000; an upgrade writes the agent's configuration again): the feed carries about 420 events a second
  instead of 220, a million waiting events are fed in 37 minutes instead of 74, and after an outage of the manager
  of 30 minutes under 50 events a second the backlog is fed in 4 minutes instead of 8.6, with 910 events delivered
  twice instead of 802 (docs/DEPLOYMENT.md, "Sizing", new measurements; doses of 1000 were measured too and were
  not taken: they bring the agent close to its send rate and deliver more twice). For measuring other doses the
  environment of the delivery guard may set `ESETLOG_MAX_LINES` (100 to 100000; a dose is a quarter of it), and
  `tests/vm/run.sh` sets it on a test appliance with `MAX_LINES` for the scenarios `load` and `outage`.
* `tests/rates/run.sh` (in `checks`): the samples of the rates and what follows from them.
* `esetlog replay --from <time> --to <time> [--type] [--tenant] [--id] [--rate] [--dry-run]`, `status`, `stop`: the
  events of a span of hours (packed files too) sent to the manager once more, for example after the indexer lost
  them. They go through the receiver again with the `collector_id` they had and the mark `collector_replay`, at most
  `--rate` a second (default 100), so that the events coming in meanwhile are not held up; the replay runs as the
  transient unit `esetlog-replay` and survives the end of the SSH session (docs/OPERATIONS.md, "Replaying events").
  On the manager a replayed event raises the alert of its rule, and for every rule that mails an ESET event a new
  rule (100850-100889) takes it over at level 3 without mail: install the new `eset-syslogger-rules.xml`. The
  optional indexer pipeline leaves `collector_replay` out of the document id (install it again to take this).
* What ESET sends, by sender and by event type: for ESET PROTECT and ESET Cloud Office Security each, the last
  heartbeat and the last event, and for each event type its last event and its count in the last full hour, in
  `esetlog status` and in the state as JSON (new keys `protect_heartbeat_age_s`, `ecos_heartbeat_age_s`,
  `protect_event_age_s`, `ecos_event_age_s`, `senders_last_hour`, `types_last_hour`, `types_last_event`,
  `types_daily`). The self-check keeps the summary (`/var/lib/esetlog/seen`, from the receiver's audit log and
  heartbeat log) and warns when, with both services configured, one sends no heartbeat while the other does; when a
  service that sent every day has sent nothing for 48 hours (both rule 100598, level 12: install the new
  `eset-syslogger-rules.xml`); and when an event type that came every day has not come for 48 hours (rule 100597,
  once a day, for at most 7 days) (docs/OPERATIONS.md, "What ESET sends").
* The audit log of the receiver names as the type of a message of ESET Cloud Office Security its `LogType`, of a
  CEF or LEEF message its category (spaces as `_`); until now the type was empty for them.
* `tests/seen/run.sh` (in `checks`): the summary of what ESET sends and what the self-check finds silent.
* `installer/sign-release.sh` writes `out/SHA256SUMS` beside the old file and moves it over it: a file of an earlier
  release that shares it by a hard link keeps its content (until now it was rewritten in place).
* README: how the appliance differs from ESET's own Wazuh integration, which pulls the events from ESET's API, and
  that Wazuh 5 is not supported yet (planned for a separate line).

## 1.2.1 (2026-12-16)

* Fixed: `esetlog trace-event` called the events of a packed file confirmed by the manager also when the file was
  packed while the delivery guard was off, when only what was fed to the agent counts. Such a file is now noted when
  it is packed and named for what it holds. The command also says how to find the alert of an event in the Wazuh
  dashboard (`data.collector_id`): confirmed means that the manager received the event, not yet that an alert of
  it reached the indexer (docs/OPERATIONS.md, "Where an event is").
* The state as JSON: `events_last_hour` counts the ESET events only; until now it counted every line of the hour's
  file, ESET's heartbeats and the appliance's own `task_run` objects included. New: `heartbeats_last_hour`,
  `truncated_last_hour` (events ESET cut short) and `unparsed_last_hour` (messages in another format than JSON), and
  `oldest_unconfirmed` with `oldest_unconfirmed_age_s`: the hour the oldest event the manager has not confirmed yet
  was written in, also in `esetlog status`. A backlog that does not shrink shows there as an age that grows.
* The workflow `vm` fails when its runner has no KVM; until now such a job ended with a notice and counted as passed
  although it had tested nothing.
* docs/DEPLOYMENT.md, "Sizing": measured also with 2 vCPU and 2 GB. Such a machine takes bursts faster (2150 events
  a second instead of 1700) with half the processor's share, but feeds the Wazuh agent at the same rate of about 220
  events a second: the dose of the delivery guard sets it, not the machine. Also measured: a day without the manager
  at 5 events a second. About 432 000 events waited on the disk (115 MB), were fed within 32 minutes of the
  manager's return and all reached it; the 91 fed in the last 18 seconds before the break arrived twice.
* Releases are built only from a commit on `main` on which the workflows passed: `checks`, `vm` and, when the
  delivery code changed, `agent-contract` (RELEASING.md; `scripts/release-gate.py` asks GitHub for the runs of a
  commit). The tags v1.1.1 and v1.2.0 show failed workflows: `checks` on both (tests/cli compared the padding of
  `df`'s columns, which depends on the runner's disk; a case of tests/ha depended on how long the runner's host had
  been up) and `vm` on v1.2.0 (the runner's AppArmor profile of rsyslogd stopped the validation of the build). The
  tests and the workflows were at fault, not the appliance; they were fixed on `main` after those releases.
* docs/SECURITY.md: the appliance's disk is not encrypted, as the appliance starts unattended and its key would lie
  next to the data; encrypt the virtual disk and its backups where they are kept.

## 1.2.0 (2026-12-14)

* The state of the appliance as JSON and at the manager. `esetlog status --json` prints one object: agent, delivery
  guard, what waits to be fed and to be confirmed, the last confirmation, the receiver, the event store, the HA
  role, warnings (docs/OPERATIONS.md, "The state as JSON"). Every 15 minutes the same object goes to the Wazuh
  manager through the agent (`/var/log/esetlog/state.log`, rule 100627, level 3): the backlog and the confirmations
  can be followed there over time without access to the appliance. `esetlog set-state-report off` turns the report
  off (a shared setting on a pair). The agent's configuration is written again for the new log.
* `esetlog trace-event "<text>"` says where the events holding a text are: written by the receiver, fed to the
  agent, confirmed by the manager (also in the packed files of earlier days).
* `esetlog support-bundle` writes one archive for whoever helps: the output of the tools, the appliance's logs, the
  positions of the delivery, the agent's configuration, the firewall, the units. It holds no events, no keys and no
  passwords; a test fills every secret of an appliance with marks and searches the archive for them.
* Source lists whose entries overlap are refused with a plain message that names the entry (an address inside a
  listed network, a network inside a wider one): `set-region`, `set-ecos-region`, `set-sources`,
  `set-test-sources` and `ssh-enable`, the settings a pair's other node sends, and the installer. The firewall
  keeps these lists as sets of ranges and refused such a list with a message of its own; the change was taken back
  then as now.
* Fixed: a restart or shutdown of the appliance while events come in took up to 45 seconds longer than needed and
  delivered the events of the last 10 to 25 seconds a second time. The agent's stop waits for the manager's
  confirmation of what was fed, the delivery guard records it, and the guard was stopped at the same moment. The
  guard now stops after the agent. Found by the new tests on virtual machines.
* Fixed: the upgrade of an HA pair could stop half-way, with the standby node on the new version and the active
  node on the old one. The upgraded node reported itself healthy seconds after its restart, and the active node
  asked it once to take the shared address: when it was not ready at that moment, the active node gave up
  (`UPDATE STOPPED`, rule 100659), and running the upgrade again was refused because the other node already ran
  the version. Now the upgraded node reports only after half a minute of passing checks, the active node asks for
  five minutes before it gives up, the self-check warns of a pair that has run two versions for a quarter of an
  hour, and the upgrade run again on the node with the older version finishes it (docs/HA.md, "Updates"). While
  a pair upgrades from 1.0 or 1.1 its active node still runs the old code and asks once, so look at
  `esetlog ha status` after that upgrade. No event was lost in either case. Found by the tests on virtual machines.
* Services: the helpers of the event store (the delivery guard, the retention, the hourly files, the self-check,
  the state report) run with `/usr`, `/boot` and `/etc` read-only, without the home directories, with temporary
  files of their own and without a way to gain privileges or load kernel modules (docs/SECURITY.md, "Hardening
  measures").
* No mail server on the appliance any more. Since 1.0.0 the CIS settings installed cron, and Debian installed a mail
  server with it (exim4 and bsd-mailx, for the output of cron jobs; it listened on the loopback address only). cron
  now comes without it, and an upgrade removes it from installed appliances; nothing on the appliance sends mail.
  Found by the package list of an installed appliance, which a release now carries.
* Tests on virtual machines (`tests/vm`, the workflow `vm` weekly and on request): a test build of the tree, signed
  with a key made for the run, is installed from its ISO in QEMU with KVM, with a real Wazuh manager that counts
  every event: installation on UEFI with Secure Boot and on BIOS, streams, a restart, a power cut and a manager
  cut off under a stream, a port scan from an allowed and from a foreign source, upgrade packages that must be
  refused, an upgrade and a rollback, an HA pair (pairing, the active node's power cut, the pair's upgrade), a full
  event store, and the upgrade of an appliance and of a pair from the last published release, with an upgrade of the
  pair that is stopped half-way and run again. `tests/load` holds the sender of numbered test events and their
  counter; wazuh/README.md, section 5, uses them for a counted check of an installation of your own.
* Releases: a published release can be built again from its tag and compared with its signed checksums by one
  script (`scripts/rebuild-release.sh`, the workflow `rebuild`; 1.1.1 came out bit for bit). A release now carries
  what its ISO was built from (`.build-info`) and the package list of an appliance installed from it.
  `scripts/check-stale.sh` (the workflow `stale`, weekly) fails when the key of Wazuh's package repository that the
  appliances carry expires within 90 days, and notes a newer agent, the age of the pinned build inputs and newer
  packages for the installer's live system.
* Documentation: docs/AUDIT.md collects, for an audit, the controls, where each is described and how to check it,
  and the evidence about a release. docs/SECURITY.md states which versions are supported; docs/OPERATIONS.md how
  to bring an appliance back after a loss; docs/DEPLOYMENT.md, "Sizing", the measured rates.
* On the manager: install the new `eset-syslogger-rules.xml` (rule 100627 for the state report; the other rules are
  unchanged). Without it the state lines arrive and match no rule.

## 1.1.1 (2026-12-12)

* The code of the appliance's tools is built from parts (docs/INTERNALS.md, "Code layout"). The administration tool
  (`esetlog`), the pair's tool (`esetlog-ha`) and the delivery library (`delivery.sh`) source POSIX sh files of one
  subject each from `/usr/local/lib/esetlog/cli/`, `ha/` and `delivery/`; the delivery guard's look runs in stages,
  and what it decides comes from pure functions (`delivery/decide.sh`), tested in tables. Every function of the
  shared code says what it takes and what it does, and every part what sources it (`scripts/check-contracts.py`,
  part of `scripts/validate.sh`). The behaviour stays as in 1.1.0 apart from the fixes below: the moved code is the
  same function by function, and transcripts of the tools recorded with 1.1.0 must match (`tests/cli`, 62 commands
  on a single appliance; `tests/ha`, 101 commands on both nodes of a pair). The state files, the privileges, the
  locks, the update mechanism and what the appliance depends on are unchanged.
* Fixed: on a node of an HA pair, `esetlog ssh-enable` and `esetlog ssh-keys-only` send the change to the other node at
  once and say so, as every other shared setting does (since 1.0 they left it to the pair's daemon, which sent it
  within a minute without a word).
* Fixed: `esetlog ha status` says "none yet" for the updates of a node that has had no update window (it said
  nothing).
* Security: the Wazuh agent's file integrity monitoring watches `/usr/local/lib/esetlog` in real time as well: the
  libraries and the parts of the tools, and the keys that the upgrades and apt trust (`release-key.pgp`,
  `wazuh.gpg`). Until now only `/usr/local/sbin` was watched, and this version moved most of the tools' code into
  the libraries' folder. An upgraded appliance writes the agent's configuration again with it.
* `esetlog help`: `tail` follows the file the receiver writes (the current UTC hour's), `wazuh-restart` queues a
  restart whose stop waits up to 45 s for the manager's confirmation (two descriptions left from 1.0).
* Tests: `tests/cli` and `tests/ha` compare the tools with their golden transcripts, `tests/decide` the guard's
  decisions with tables, all in CI; `scripts/check-internals.py` reads a part with the variables of the script that
  sources it.
* Documentation: docs/DEPLOYMENT.md states the feed's rate (up to 250 events a second, one dose a second); docs/HA.md
  adds what this release's tests lost while the shared address moved, at twenty events a second (1.2 seconds in a
  planned switchover, 4.8 seconds when the active node lost its power).

## 1.1.0 (2026-12-11)

* Delivery independent of the Wazuh agent's version (docs/DESIGN.md, "Why the appliance feeds the agent" and "Agent
  versions"). The agent no longer reads the hourly event files: the delivery guard copies their events, in order,
  into a feed file the agent reads (`/var/log/eset/feed/`), in doses of at most 250 events, the next once the agent
  has read the last. It confirms what the manager has received as before (keepalive answers) and, whenever something
  may have been lost (another connection, a crash or restart of the agent, a message the agent dropped, lines its
  reader passed over), starts a new feed file and feeds again from the confirmed positions. Nothing is written to
  the agent's own files any more (1.0 set the read positions of its reader at every start), no process of the agent
  is paused or found by its name, no file of the agent is opened at its end. Any Wazuh 4 agent works,
  whichever way it was installed or changed: the guard checks the two statistics files Wazuh documents
  (`wazuh-agentd.state`, `wazuh-logcollector.state`) against the system's own view of the agent's processes
  (`/proc`, `ss`) and leaves aside what does not fit, confirming then from the system's view alone; dropped messages
  are counted from the reader's statistics, the agent's log is a second source. The doses are at most a quarter of a
  batch of the reader (`logcollector.max_lines`, now 1000), so the agents before 4.12, which drop the line after a
  full batch (a Wazuh bug, found by `tests/agent-contract` on every version from 4.0 to 4.11), lose no event either.
  The guard looks every second while it feeds or waits for the manager's confirmation, every five seconds once
  everything is confirmed (about 1.5 % of one CPU while nothing happens).
* The agent's configuration is written for the version installed (an older agent refuses to start with an element
  it does not know): by the first boot, by `esetlog agent-upgrade` (now any Wazuh 4 version, also older, as
  4.14.11 or 4.14.11-1) and, when the running agent does not read the feed, by the guard, which then restarts it
  (rule 100616). The files the appliance puts into the agent's directory belong to its group (`ossec` before 4.2),
  the agent finds the enrollment password by the file's full path (an agent before 4.2 runs in `/` and missed it),
  and an agent of 4.0, which knows no enrollment of its own, is enrolled through `agent-auth`.
* The installer medium carries the newest Wazuh 4 agent of the repository when the ISO is built (the published ISOs),
  or the version chosen with `WAZUH_AGENT_VERSION` in `installer/build.env`; apt verifies the package with the key
  shipped in the appliance, and the build names the version in `BUILD-INFO`. The build-host workflow (`build.sh`)
  takes the same setting; without a version the first boot installs the newest agent from the repository.
* `DELIVERY_GUARD` (`auto`, the default, or `off`): off, the guard only feeds the agent, without holding back and
  without feeding again (alert 100624, then rule 100599 every day); a shared setting of an HA pair (`esetlog
  set-delivery-guard`).
* The receiver always writes the hourly files: no file is pinned while the agent is stopped, the start of rsyslog
  waits for nothing of the agent, and the agent's start waits for no node (the nodes that answer are still put
  first). Removed: `esetlog-wait-agent`, the lookup table `freeze.json`.
* Root takes nothing from the event store that the receiver could have placed there: the guard makes its feed
  directory itself (removing whatever else it finds under that name), reads only regular files named
  `eset-YYYYMMDD-HH.json`, never through a symbolic link and only as the file it listed, and writes only to the feed
  file it made. The retention touches no other name either: in 1.0.x a file with a line end in its name, which the
  receiver can create there, made the size limit try to delete a piece of that name again and again.
* The appliance's own logs are read by the agent itself, as on any host with the agent; they are rotated while the
  agent runs and the manager answers.
* Self-check, doctor, status and banner: the feed (the agent not reading it, nothing fed for 10 minutes, the views
  the guard goes by), rule 100625 (level 12) when the ESET events do not reach the agent; `esetlog-watchdog` has a
  systemd watchdog (a look that hangs for two minutes restarts it).
* Rules: a single failed login to the ESET console (100581) is level 7 and a computer connected for the first time
  (100784) level 6, so neither is mailed; a run of failed logins still is (100582). ESET Cloud Office Security
  (100633, 100634) looks at the scan result only: a sender named "Malware Analysis", a copy to malware@ or an
  attachment named malware.pdf no longer raise a malware alert. The repeat rules (100800-100833) compare
  `collector_id` only, so ESET's two spellings of the time field (`occured`, `occurred`) no longer matter. The rules
  of the delivery guard follow its new messages (100612-100620, 100624, 100599); new are 100625 and 100626.
* Tests: `tests/agent-contract/run.sh` runs the appliance's guard against real agents of every tested version (4.0.4
  to 4.14.11) and a real manager, whose archive must hold every event after a crash of the agent, a restart outside
  its service, a manager frozen for a minute, a backlog of 5000 events, dropped messages and another agent version
  installed under the running appliance; GitHub Actions runs it for these versions and every week for the newest
  agent and manager. `tests/agent-start/run.sh` checks the feed without an agent, `tests/rules/run.sh` the rules on
  the managers 4.9.2, 4.14.9 and 4.14.11, `tests/receiver/run.sh` the receiver with rsyslogd.
* docs/INTERNALS.md for whoever changes the code: the state files with who writes and reads them, services and
  timers, the guard's look and checkpoint, the tests; `scripts/check-internals.py` (in `scripts/validate.sh`) fails
  for a state file the code names and the page does not list.

## 1.0.1 (2026-12-10)

* Agent start: when the read positions the manager confirmed cannot be written for the new reader, the start
  fails and systemd tries again every 10 seconds (`esetlog-agent-prestart`). Before, the reader started on the
  positions it had saved itself, and could skip events it had read but not delivered, while the start counted as
  one on the confirmed positions.
* Upgrades: a rollback no longer puts back the trusted keys (`release-key.pgp`) of the previous version, so a key
  a newer version removed stays removed. The installed version makes the copy for the rollback, so this holds for
  upgrades from 1.0.1 on.
* README and docs/DESIGN.md state the delivery guarantee with its conditions: at least once, as long as the manager
  answers a keepalive within five seconds and the two other assumptions listed there hold; a confirmation means
  the manager's receipt, not the indexer's.
* Checks on GitHub Actions (`.github/workflows/checks.yml`, in Debian 13): `scripts/validate.sh` with the new
  `scripts/check-rules.py` (the rules parse, every id once and within 100500-100999, every `if_sid`,
  `if_matched_sid`, `if_group` and `if_matched_group` resolves, correlations have a timeframe, the pipeline is
  JSON), and `tests/agent-start/run.sh`: the start hook, unchanged, against prepared files (confirmed positions,
  NUL bytes and a shorter log after a power loss, a rotated log, a first start, a failed write), each case with the
  invariant that no read position lies past the confirmed one.
* Pinned build inputs (`installer/build.env`, RELEASING.md): a dated Debian cloud image with its SHA-512, a
  snapshot.debian.org time for the build tools and the live system, the build container by digest.
  `SOURCE_DATE_EPOCH` (default: the snapshot time) dates the archives, the files of the medium and BUILD-INFO; the
  live system keeps no package indices and no binary caches of APT. Built twice from the same tree, 1.0.1 gave the
  same ISO, package list and upgrade package bit for bit. `eset-syslogger-installer-<version>.packages` lists the
  packages of the live system and is part of the release.

## 1.0.0 (2026-12-09)

Initial release.

* HA pair of two appliances (docs/HA.md): the wizard and the answers file offer one appliance, node A or node B
  (`HA_MODE`, `HA_PEER`, `HA_VIP`, `HA_PAIR_PASSWORD`); one shared address on the WAN side, held by the active node
  (keepalived, VRRP unicast between the LAN addresses, no preemption); the firewall accepts ESET's connections to
  the shared address only; the nodes pair with a password (TLS with a key derived from it) and then talk over a
  dedicated sshd with one forced command; shared settings (also DNS, time servers, time zone and the administrative
  SSH with the administrator's keys), the certificate and learned client task types stay the same on both nodes, a
  node installed again takes them from the node that kept running; `esetlog ha status|switchover|hold|sync|pair|
  enable|prefer`, `esetlog set-dns|set-ntp|set-timezone`; the update window updates the standby node first and hands
  the address over before an update that restarts the receiver or the machine, or before a restart that is due
  (`HA_PREFER` for a preferred node); manager rules 100650-100662; the role of each node (MASTER or BACKUP, as
  keepalived names them) is the first line of the console banner and of the SSH login message (the same status as
  the banner), and `esetlog ha role [--short]` prints it; the self-check judges whether both nodes or neither hold
  the shared address from the other node's state only while it is recent, and by an ARP probe of the shared address
  when the channel is down (a node cut off from the LAN no longer reports that no node holds it).
* ESET's own products on the appliance (docs/EDR.md), recommended and optional: `esetlog edr-install` from the
  download link of an ESET PROTECT installer (its live installer runs unattended) or from a file, or by the wizard
  of the installer at the first start (`EDR_INSTALL_LINK`, `EDR_MOK_PASSWORD`), `edr-remove`, `edr-status`,
  `edr-recommend`; outbound
  only to the addresses of ESET's domains (a local resolver fills a firewall set); Secure Boot module signing; the
  banner, `esetlog doctor`, the self-check and manager rules 100670-100676 show their state; `set-update-hour`.
* The size of the event store counts the hourly event files only (ESET's own logs live in a subdirectory).
* The receiver syncs every batch of events to the disk (`sync` of the event file output): a power loss keeps what
  was received.
* Upgrades of the appliance itself: `esetlog upgrade <eset-syslogger-update-<version>.pgp>` installs a signed
  upgrade package (OpenPGP, checked with the release key built into the ISO, `sqv`), in the update window with a
  restart; an HA pair upgrades node by node, the standby node first. The installed version is copied aside first;
  a version that is not healthy 10 minutes after its restart is rolled back by itself (rule 100683), and
  `esetlog upgrade rollback` goes back by hand. `installer/build-iso.sh` builds the package next to the ISO
  (`--update-only` builds only the package), `installer/sign-update.sh` signs it (RELEASING.md). Release keys: two
  OpenPGP keys, each on its own smartcard, either of which signs; `installer/sign-release.sh` signs the checksums
  of a release (`SHA256SUMS`, `SHA256SUMS.asc`; README, "Verifying a download").
* Optional on the Wazuh side: `wazuh/eset-syslogger-dedup.sh install|status|repair|watch|unwatch|remove` stores
  every ESET event once in the indexer. An ingest pipeline derives the document id from the event as ESET sent it
  and is called at the end of the Wazuh alerts pipeline, so copies sent again after a failure, by the appliance or
  by ESET, through either node of a pair or of a Wazuh cluster, replace the first document instead of becoming
  second alerts. `watch` keeps the call in place across Wazuh upgrades (a timer runs `repair` every 10 minutes
  with an indexer account that may only read and store ingest pipelines).
* A copy of an event no longer mails again: every JSON event carries `collector_id` (a hash of the event as
  received, added by the receiver), and each mailing rule for a single event has a group of its own and a repeat
  rule (100800-100833) that logs a copy of one of its alerts from the last 15 minutes at level 3, without a mail.
  The index keeps one document per event and rule. The correlations over ESET events count both nodes of a pair
  together (`global_frequency`); 100782 is defined before them, so detections in memory count too, and firewall
  events ESET rates Critical have a rule of their own (100522) that the network attack correlation counts. The
  agent sends a keepalive every 2 seconds instead of 10, so a failure leaves less to send again.
* Fixes from a code review: root no longer writes or reads through paths the receiver controls (the receiver's
  state directory, the event store, which is now root's with the sticky bit); the HA daemon accepts only plain
  values in the other node's state; `esetlog ha hold on` no longer leaves the hold set when the switchover is
  refused; a node whose agent lost the manager gives the shared address up only to a healthy standby node; node B
  gives way for five minutes when the shared address answers from elsewhere; an upgrade that failed is no longer
  tried every day, the standby node installs a staged upgrade only in the window the active node starts, the
  rollback brings the configuration back and does not restart after a failed restore, and an active node hands
  the address over before it rolls back; one update window at a time; `esetlog set-update-hour` moves the timer
  again; `esetlog seed-apply` checks the chain and the root CA and keeps the old certificate when the new one is
  refused; `esetlog cert-import-ca` takes encrypted keys only; `esetlog edr-install` asks for the link instead of
  taking it from the command line; the retention no longer deletes every file under disk pressure while the paused
  reader holds them open; a confirmation needs an answer later than 5 seconds after the checkpoint was ready; a
  build with the test release key fails unless marked as a test build; the receiver may reach 127.0.0.1 only.
* The installation of ESET's products no longer leaves a mail transfer agent that fails at every start (exim4,
  pulled in by ESET's dependencies, binds ::1 and IPv6 is off): it is removed again, also by an upgrade.
* CIS Debian Linux 13 settings (`esetlog-harden`, run by the first boot and by every upgrade; docs/SECURITY.md):
  `/tmp` and `/dev/shm` as tmpfs with `nodev,nosuid,noexec` from fstab, unused file systems and protocols not
  loadable, no system name before the login, SSH banner and MACs, sudo log and timeout, `su` for root only, cron
  installed (the benchmark asks for it) with crontab for root only,
  pam_faillock (the administrator is never locked out), password history and quality (14 characters, every class;
  the installer asks for that length and the classes),
  auditd with the CIS rules (the audit log goes to the manager; the rules for setuid programs are written again at
  every start, so a program removed by an update cannot stop their loading), AppArmor and auditing on the kernel
  command line,
  `grub.cfg` and cron readable by root only, journald on the disk and compressed. A failed step raises rule 100685
  (level 7).
* After a power loss the Wazuh agent no longer reads the appliance's own logs from their beginning again: the
  confirmed read positions carry the inode of each file, and a log a power loss left shorter, or with NUL bytes
  where its last lines were, is read on from the confirmed position or its end (before, the whole system log of
  the day could arrive a second time). The start hook compares Wazuh's stored SHA-1 line by line up to NUL bytes,
  as Wazuh builds it, and gives the reader the SHA-1 over the bytes, as Wazuh checks it.
* The installer restarts and powers off by the direct system call (an orderly shutdown could hang on a medium that
  was just ejected).

* Debian 13 appliance built from the unmodified "generic" cloud image (full kernel, any hypervisor; the smaller
  "genericcloud" variant is selectable) plus a cloud-init seed.
* rsyslog TLS receiver for ESET PROTECT: RFC 5425 framing, both envelopes (RFC 5424 and BSD), BOM-safe JSON
  extraction; one imtcp worker thread. Everything received is forwarded to the manager as one JSON object per line:
  a JSON event unchanged but for an added `collector_id`, an event ESET shortened (above 8000 characters) with the
  members that arrived complete and the rest of the text, a CEF or LEEF message, any other text and every heartbeat
  as received inside a small JSON object (manager rules 100600-100610); invalid UTF-8 is repaired; heartbeats are
  recognised before the tenant filter and also logged to `heartbeat.log`; a local copy of what was not a complete
  JSON event stays in `eset-nonjson.log`. The fields of an RFC 5424 header after its time stamp may be empty (the
  test message of the ESET PROTECT console comes with an empty host name; rule 100508).
* ESET Cloud Office Security as a second ESET cloud source: the wizard asks for the ESET PROTECT region (or none)
  and for the ECOS data center (or none), at least one of them; `ECOS_REGION` in an answers file, `ECOS_SOURCES`
  in `config.env`, `esetlog set-ecos-region`, `esetlog set-region none`; the firewall and the receiver admit the
  addresses of both; the ESET PROTECT tenant filter leaves the ECOS addresses alone; `esetlog show-chain` prints
  the certificate chain ECOS takes (server certificate and root CA) and `cert-renew` reminds of it; manager rules
  100630-100637 for its scan results, its test message and its audit messages (failed operations level 6).
* The tenant filter takes several ESET PROTECT tenants (up to eight, separated by spaces; `esetlog set-tenant`,
  `ESET_TENANT_ID`): a console with several companies sends the endpoint events under the company's tenant and its
  audit log under the tenant above it. `esetlog status` lists the ESET PROTECT tenants seen, without the ECOS host.
  The console's test message, which names no tenant, passes the filter like a heartbeat.
* Manager rule levels set against Wazuh's e-mail threshold (level 12 and above) and checked on 1012 real ESET
  messages (71 mails): mail for every malware detection, also one ESET removed (100510), malware left on an
  endpoint (100511), a web shell (100504, 100519), ransomware (100518, level 14), a detection that requires a
  restart (100512), repeated malware on one endpoint (100514) or the same malware on 3 endpoints in an hour
  (100513), ESET Inspect rated Critical (100561), scored 90-100 (100565) or in a burst (100564), a new incident of
  severity Warning or higher (100571), a failed console login (100581) and a run of them (100582), a change of a
  console account (100583), the syslog export switched off or deleted (100588, 100589), no ESET heartbeat
  (100598), the manager not answering the appliance (100612), ECOS malware and scan errors (100633, 100634);
  below it potentially unwanted or unsafe applications (100516, 100517, 100506, 100507), incident updates
  (100570), exclusions (100585), policies (100586) and changes of the syslog export (100587).
* Client tasks by type: one manager rule per task type for the creation of a task (100700-100739, from ESET's
  audit entry) and for its runs (100740-100771). ESET names only the task in the entry of a run: the appliance
  (`esetlog-tasks`, started by the receiver) learns the types from the entries that create tasks and writes for
  every run one more object with the type (`collector_event: task_run`, `task_type_source` learned, taught or
  unknown), waiting up to 5 minutes for a creation ESET sends late; `esetlog task-types`, `set-task-type` and
  `del-task-type` for tasks created before the appliance. Mail for tasks that isolate an endpoint, stop managing
  it, delete or restore ransomware remediation backups or run anti-theft actions, and for the runs of "Run
  command" tasks (their creation is level 12 without a mail, `no_email_alert`); a run of unknown type level 8.
* A Live Terminal session to an endpoint raises two mails: the session (100640, from ESET's audit entry "Terminal
  connection"; its end 100641) and the run of the task "Live Terminal" that opens it (100771, level 12; its
  creation 100739, level 10).
* ESET PROTECT's default notifications as manager rules, with ESET's thresholds: malware outbreak (100 detections in
  10 minutes, 100780), network attack (100 firewall events in a minute, 100781), detection in memory (100782), HIPS
  of high severity (100783), a new computer (100784). Those notifications can then be switched off in ESET; what
  only the console knows (a subscription about to expire, outdated modules, computers not connecting) stays an
  ESET notification, and Wazuh shows each one that fires from its audit entry, without a mail (100785, level 10).
  Rule 100515 (detection rated Critical, level 10) is gone: ESET rates a detection it left
  on the endpoint Critical, and 100511 and its children cover that. MITRE ATT&CK techniques on the rules for
  ransomware, web shells, failed logins, exclusions and the syslog export.
* A deliberate restart of the receiver (every `esetlog set-...` that changes what it accepts, a new certificate,
  the self-check finding it stopped) first resets systemd's start counter: several configuration changes in a row
  no longer leave the receiver stopped by the start limit (5 starts in 10 seconds) until the next self-check.
* Hourly JSON files in UTC, live pickup by a pinned Wazuh agent (4.14.9-1; manager 4.14.9 or newer), retention by
  age and disk usage.
* nftables default-deny firewall with ESET source allow-list (no rate limit on it; SYN cookies and the receiver's
  session limit bound it), SSH limited to 10 new connections per minute, update window with dynamic mirror
  allow-list opened for the run only; drops copied from the kernel log into `firewall.log` by `esetlog-fwlog`
  (`esetlog fw-log`, rules 100590-100592), the other kernel messages into `kernel.log`.
* Static addressing only, on both interfaces (no DHCP client on the appliance); names are resolved through the
  configured DNS servers only (LLMNR and multicast DNS are off).
* Wazuh server nodes: `WAZUH_MANAGER` holds one address or the nodes of one cluster in the order the agent tries
  them (wizard: up to five, one per screen); one `<server>` block per node in the agent configuration with
  `max_retries` 3 and `retry_interval` 10, enrollment follows the same list (no fixed enrollment address), the
  firewall admits exactly these nodes, host routes through `LAN_GW` only for nodes outside the LAN subnet, the
  agent's start waits until any node answers and writes the nodes that answer first (in the configured order);
  `net.ipv4.tcp_syn_retries = 3` ends a connection attempt at a node that is down after about 19 seconds, so the
  next node is tried about a minute and a half after a node was shut down and less than three minutes after it
  vanished without closing its connections (defaults of Wazuh and Linux: about a quarter of an hour); the restart
  the outage guard makes after a switch keeps the node the agent has moved to;
  `esetlog set-wazuh <ip>[,<ip>...]`, `esetlog set-lan-gw`; one set of rules for the wizard, an answers file,
  `config.env` and `set-wazuh` (at most five nodes, none twice, none of the appliance's own addresses, none in the
  WAN subnet, no network or broadcast address); status, banner, doctor and the outage guard's log name the nodes
  and the one in use. Measured with two and three nodes and with a load balancer in front of the cluster
  (`wazuh/README.md` section 3): no event lost in any of the failures tried.
* Accounts: root locked, administrator account with password-protected sudo, rsyslog as an unprivileged user.
* Wazuh enrollment password mandatory.
* Delivery at least once: the Wazuh agent gets no acknowledgement per event, so the outage guard
  (`esetlog-watchdog`, a service that looks every two seconds) records the read positions the manager has
  confirmed by answering the agent's keepalives (`/var/lib/esetlog/delivered.json`; `esetlog status` shows the
  moment). Every start of the agent puts the reader on the confirmed positions; the guard restarts the agent when
  its connection was replaced, when the agent reports a message it dropped, when its processes were restarted
  without the service (as the manager can do) or when one of them is missing. An event can arrive twice (the
  events of the last 10 to 25 seconds before such a restart); it is not lost between the appliance and the
  manager. An orderly stop of the agent waits up to 45 seconds for the confirmation, so that a restart repeats
  only the events of the last seconds.
* Outage guard: the receiver does not depend on the agent and keeps accepting events during a manager outage, also
  across reboots; as soon as the manager stops answering (a keepalive unanswered for 5 seconds, no answer for 25
  seconds, or the agent not connected), the receiver keeps writing one file (also across hour boundaries) and the
  reader is paused; when the manager is back over the same connection, the reader continues where it stopped,
  otherwise the agent reads again from the confirmed positions; the reader is also held back while the agent's
  send buffer fills up; the receiver returns to hourly files once the reader lists the current one; the pinned
  file is never compressed or deleted by the retention (and is replaced by a new one above 1 GB); the agent's
  start waits for the manager; its stop hook ends a paused reader without continuing it; the agent runs in UTC
  (its log and state timestamps); one reading thread, a reader queue of 16384 lines and a rate below the agent's
  send rate, so that a backlog overflows neither the reader's queue nor the agent's buffer.
* The appliance's own logs reach the manager too, from their beginning: `syslog`, `auth.log`, `kernel.log`,
  `firewall.log`, `dpkg.log`, the agent's `ossec.log`, `eset-rejected.log`, `rsyslogd.log`, `selfcheck.log`,
  `update.log`, `firstboot.log`, `trim.log` (manager rules 100611-100623 for the outage guard, the agent's hooks
  and the agent's log). They are rotated only while the reader runs and the manager has confirmed read positions
  to the agent processes that run now, within the last two minutes (`esetlog-rotate`); otherwise the rotation
  waits for its next hour.
* Receiver sandbox: no journal access, no devices, no view of other processes, system-call filter, may bind 6514
  only and talk to the ESET sources only; starts only with the firewall up. Root never writes into directories
  owned by the receiver (symlink-safe file maintenance, root-owned diagnostic directory).
* Optional ESET tenant filter (`esetlog set-tenant`), tenant identifier in the audit log, rejected messages
  reported (rule 100596). The tenant is the HOSTNAME of the Syslog envelope or the `tenant_uuid` of a JSON event;
  with the BSD envelope, which names none, the tenant field of a CEF or LEEF message counts too, so a pinned
  tenant works with every envelope and format ESET offers.
* Self-check timer (heartbeat, certificate, processes, agent waiting for the manager, outage pause, missing
  confirmations, storage, configuration hygiene) with manager rules 100597-100598 and automatic restarts; a
  restart of the agent that is in progress gets a minute to finish before the self-check reports the agent; the
  "heartbeat seen" marker in `/var/lib/esetlog` survives log rotation.
* Updates: configured mirror written into apt's mirror lists and used by the first start as well (the seed names it
  to cloud-init, so a country mirror is never bypassed), apt warnings treated as failures, Wazuh repository enabled
  only during `esetlog agent-upgrade`, reboot deferred during an outage pause and made by the next window; a
  restart that is due (deferred, or left to the administrator with `AUTO_REBOOT=no`) is shown by `esetlog doctor`
  and the banner.
* First start on the console: a notice on the login screen for its duration, a status line with the elapsed time
  and the last package manager message while cloud-init installs the packages (`esetlog-firstboot-console`), one
  line per step of the first-boot script, then one restart and the status banner (a unit whose start is still
  queued shows as `activating`, not as `inactive`); nothing is written while somebody is logged in or logging in
  there. In the build-host workflow the appliance's files arrive with cloud-init, so that notice is not shown;
  the console stays quiet meanwhile (only kernel errors are written to it, the image's SSH generator is masked
  before the package stage).
* First boot: cloud-init masks the image's SSH server before its package stage; the first-boot script loads the
  firewall before it contacts the network and fails closed (FAILED banner instead of a reboot; a fallback ruleset
  without inbound access when it fails before the firewall is loaded); the Wazuh agent package is shipped on the
  installer medium and verified against a pinned checksum; the Wazuh repository key (valid until 2027-05-15) ships
  with the appliance, nothing is downloaded for it.
* Configuration values written single-quoted and validated, a change the firewall rejects is undone; administrator
  password hashed with yescrypt; CA key encrypted with PKCS#8 and 600 000 PBKDF2 iterations, passphrases never on
  command lines; SSH key installed without following links, `DisableForwarding`, `ssh-disable` removes the key.
* A boot of the installed appliance logs no failure of its own: no failed unit (the signal that makes the receiver
  reload its table goes to the receiver's main process only, and only once the receiver has started: sent during
  its start, it ended the start; the same for log rotation; the Hyper-V daemons are started by their package's udev rules, not by enabled units that start
  before their devices exist), no error line of its tools (the outage guard and the agent's start hook can pin the
  receiver's file at the same moment, each through a temporary file of its own) and no dropped packet of the
  appliance's own (rule 100592).
* Hourly logrotate with size limits for the diagnostic logs; rotation of `syslog`/`auth.log` re-creates the files
  for the unprivileged receiver; martian logging off.
* Login screen banner in lines of at most 80 columns, redrawn within a minute when a state changed and otherwise
  at most every 10 minutes.
* Installer live system without any network (`nonetworking`, DHCP clients masked), full kernel hardening options.
* Event store capped by retention (7 to 14 days), size and disk usage; diagnostic logs rotated.
* First-boot hardening and post-boot trimming (cloud-init, netplan, python removed when safe).
* Private PKI (offline root CA, SAN with FQDN and optional IP, or IP-only when the identity is a bare public IPv4).
* Optional LAN-only administrative SSH for the administrator account: by key, or by the account password until a
  key is added (`ssh-copy-id`, then `esetlog ssh-keys-only`), so that no key has to be typed at a console; when SSH
  is off the server stays installed, disabled and masked (`esetlog ssh-enable` needs no download), and it starts
  only with the firewall up.
* Hyper-V and Proxmox deployment helpers (Proxmox: disk import with `import-from`, a half-created VM is removed on
  failure), serial console helper. The platforms the installer was run on from start to end (Hyper-V Generation 2
  and 1, QEMU/KVM with BIOS and UEFI firmware and five kinds of disk controller) and those it was not run on are
  listed in `deploy/README.md`.
* Wazuh manager rules 100500-100623 with tiered levels and correlations over every detection and EDR alert
  (groups `eset_threat`, `eset_edr`).
* Test tools: ESET-like TLS sender (verifies the chain and the certificate name), public exposure check (exit
  status 1 when anything answers or a check did not complete), on-appliance smoke test (`esetlog doctor`; while the
  agent is not connected it names a refusal by the manager, such as an agent name that is still registered, a
  missing group or a wrong password, even when a node that is down logged its connection error afterwards).
* Installer ISO (BIOS/UEFI hybrid, Secure Boot): console wizard for disk, network (interfaces, addresses, Wazuh
  manager or cluster nodes, the LAN-side gateway when a node or an SSH source lies outside the LAN subnet, DNS,
  NTP), identity, ESET region, Debian mirrors, update hour (the screen says that an update can restart the
  appliance in that window), retention, Wazuh agent, administrator account, SSH (default No), certificate validity
  and CA passphrase; offline installation with media integrity check (`BUILD-INFO` on the medium); the top line of
  every screen names the part of the wizard (1 to 8) and the keys; Cancel/Esc steps back with answers prefilled,
  invalid input repeats the question with the reason (addresses outside their subnet, network and broadcast
  addresses, overlapping WAN and LAN subnets, a node listed twice or equal to the appliance's own address), the
  summary offers to jump back to a section (in the order of the parts, the Wazuh nodes among them); destructive
  questions default to No and stray keystrokes are discarded; progress mirrored on the serial console; unattended
  mode with an answers file (on the medium or on a volume labelled ESETANS, which the installer ejects before the
  reboot when it sits in a virtual DVD drive of its own; every value validated, a missing or invalid one stops the
  installation with a message; the network interfaces named by MAC address or by their name in the live system,
  which differs between hypervisors; `AUTO_REBOOT`, `EVENTS_MAX_MB`, `DISK_HIGHWATER` and `ESET_TENANT_ID` are
  set by an answers file only and shown in the summary; an ISO built with `--answers` is named
  `...-unattended.iso`); the boot menu of the medium (GRUB, the same for BIOS and UEFI) names the product and
  what its entries do ("Install eset-syslogger") and starts an appliance it finds on a disk by default; after the
  installation the wizard registers the disk as the first UEFI boot entry of the firmware (`efibootmgr`) and
  ejects the medium, so the machine starts the appliance directly instead of working through its other boot
  devices first; firmware that takes no entry keeps the medium and gets the appliance through that menu; with
  BIOS the medium is ejected, and a hypervisor that puts it back at the reset (QEMU/KVM) gets the appliance
  through the menu as well; No at "Reboot now?" powers the machine off; `esetlog set-agent-name` for a second
  appliance on the same manager.
* On-appliance PKI: root CA key stored encrypted; `esetlog cert-renew` (whole days; restores the TLS file
  ownership and checks a local handshake), `cert-export-ca`, `cert-forget-ca`, `cert-import-ca` (only the key of
  the appliance's root CA); configuration changes with `esetlog set-region`, `set-sources`, `set-wazuh` (also the
  LAN routes), `set-retention`, `ssh-enable`, `ssh-keys-only` (refused without a key), `ssh-disable`;
  `esetlog seed-apply` takes only the identity (`FQDN`, `CERT_IP_SAN`, `CERT_DAYS`) and the TLS material from a
  seed; `esetlog doctor` reports the SSH login mode from `sshd -T`; `esetlog status` says why a service is off by
  choice (`chrony` without an NTP server, `ssh` while administrative SSH is not enabled) and names the ESET
  region also when only its addresses were configured; `esetlog tail` follows the file being written.
* Build: `build.sh` reads `config.env` with the shell (comments after values are fine), writes with umask 077 and
  deletes the seed's working files once `seed.iso` exists; `CERT_DAYS` and `CERT_IP_SAN` stay in the appliance
  configuration; `config.env.example` ships without SSH; `installer/build-iso.sh` rejects unknown arguments and
  runs `scripts/validate.sh` in its container before building; `validate.sh` checks the fingerprint of the shipped
  Wazuh key and fails when a pattern of its file list matches nothing; both build scripts stop when the copied
  payload does not match a second listing of `rootfs/` (a folder shared into a container can list a directory
  incompletely while its files change).
* Installation guides with screenshots of a test installation, its addresses blurred (docs/INSTALL-SINGLE.md: one
  Wazuh manager and one appliance; docs/INSTALL-HA.md: a Wazuh cluster of two nodes and an HA pair): the Wazuh side,
  the boot menu, every screen of the wizard, the first start, the settings in ESET PROTECT and ESET Cloud Office
  Security, and the checks on the appliance and in Wazuh, with the alerts of the test messages of both consoles and
  of a heartbeat.
