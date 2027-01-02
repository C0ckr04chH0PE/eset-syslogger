# Changelog

## 1.5.2 (2027-01-02)

* Fixed (a known issue of 1.5.0 and 1.5.1): after a first start that failed, the hypervisor's console kept the first
  start's notice ("Please wait: there is nothing to do, do not reset or power off the machine") and ended with a bare
  FAILED, without the remedy (since 1.0.0). The banner wrote FIRST BOOT FAILED into the login screen, but the first
  start called it without the redraw of the screen, and the banner's timer runs only after a first start that
  finished. Now a first start that fails redraws the login screen while nobody is logged in on that console: the
  status banner with FIRST BOOT FAILED and its time, `/var/log/esetlog/firstboot.log` and `sudo esetlog doctor`,
  `sudo esetlog firstboot-retry`, and a login prompt, as docs/INSTALLER.md describes. The whole lines of the steps
  stay in `/var/log/esetlog/firstboot.log` and on the serial console, and `sudo esetlog edr-status` shows a password
  for the key of ESET's kernel modules that was printed on the screen before a later step failed. A first start that
  finishes keeps its steps on the screen until its restart, as before.
* Fixed (a known issue of 1.5.0 and 1.5.1): a first start that no Debian mirror answered left the appliance without
  any packet filter, not with the fallback ruleset the documentation describes (since 1.0.0): nftables is one of the
  base packages, and only the mirror delivered it. The installer medium now carries `nftables` and the two libraries
  the Debian image lacks for it, `libnftables1` and `libjansson4`, from the build's pinned package snapshot
  (`appliance/nft/`, covered by the medium's checksums and named in `BUILD-INFO`; the ISO grows by about 450 kB).
  When cloud-init's package stage could not install nftables, the first start installs it from there before the
  other missing packages, without a download, and deletes the package files either way. A failure before
  the appliance's firewall is loaded then leaves the fallback ruleset loaded: nothing inbound but loopback and
  replies. The fallback is also written as the ruleset nftables loads at boot, so a restart keeps it until
  `esetlog firstboot-retry` has loaded the appliance's own firewall, and nftables.service is started with it, so
  that the banner shows nftables active; the first start starts it with the appliance's own firewall too (on the
  build host nothing had started it, and a later failure showed nftables inactive). The build-host workflow
  (`build.sh`) has no medium: there the fallback still needs nftables from the Debian mirror.
* Fixed: an appliance installed with another Wazuh agent version than the one on the medium (the wizard,
  `WAZUH_AGENT_VERSION` in the answers file, since 1.5.1) kept the medium's version as `WAZUH_VERSION` in
  `/etc/esetlog/config`, and `esetlog show-config` and the support bundle showed it. The first start now writes the
  version it installed there, as `esetlog agent-upgrade` does. The upgrade to 1.5.2 corrects it on the appliances
  that 1.5.1 installed so.
* Fixed: a first start that a restart, a power cut or a shutdown of the host ended was never marked failed: the
  console kept the first start's notice ("Please wait: there is nothing to do") for good, and nothing named the
  cause (since 1.0.0). From the next start on, the login screen shows FIRST BOOT FAILED with
  `sudo esetlog firstboot-retry`, and `/var/log/esetlog/firstboot.log` names the cause (new installations: the seed
  the installer writes and the one `build.sh` builds).
* Fixed: an apt run that a restart or a power cut ended left dpkg's work unfinished, and apt then refused every
  install ("dpkg was interrupted"): after such a cut in the first start, or in cloud-init's package stage before it,
  every first start and `esetlog firstboot-retry` failed with an error that blamed the Debian mirror, and after one
  in an update window every later window failed (rule 100593) (since 1.0.0). The first start and every update window
  now finish the interrupted run first (`dpkg --configure -a`), and install again, before their Debian upgrade, the
  package whose unpacking the cut ended: dpkg leaves that one half-installed, and a new kernel left so made the
  upgrade of its metapackage fail, and every apt run after it. The first start takes it from the Debian mirror (a cut
  while it installed nftables from the installer medium is repaired from the medium), and removes a Wazuh agent left
  so, with the list of Wazuh's repository that such a cut leaves behind, keeping its key, the enrollment password and
  the manager's CA certificate (the password and the certificate also when a power cut ended that removal): its agent
  step installs the agent again. Without a Debian mirror it stops with an ERROR that names the half-installed
  packages, as it does for missing base packages. A package whose removal the cut ended is half-installed too (an old
  kernel that the window's autoremove purges, the mail server that `esetlog-harden` purges, systemd-timesyncd, which
  chrony replaces in cloud-init's package stage): the first start and the window leave it to apt, which finishes the
  removal, and do not install it again. An update window counts what it installs again, and what
  `dpkg --configure -a` finishes, as updated (`update.log`): a kernel notes the restart and gets ESET's kernel
  modules before it, and on the active node of an HA pair the shared address goes to the other node first.
* Fixed: a power cut in the moment after the first start had written the manager's enrollment password for the agent
  (`/var/ossec/etc/authd.pass`) and removed it from `/etc/esetlog/config` could leave neither: the file was not yet
  on the disk, `esetlog firstboot-retry` then logged that `WAZUH_ENROLL_PASSWORD` is empty, and the agent could not
  enroll until `esetlog set-enroll-password` (since 1.0.0). Such a cut could also leave the first start's copy of the
  manager's CA certificate (`WAZUH_MANAGER_CA`, build-host workflow) empty with its source removed: the agent then
  enrolled without verifying the manager, and only doctor's note "enrollment does not verify the manager's identity"
  said so (since 1.0.0). The first start now writes both to the disk before it removes the configuration's copy of
  the password and the source of the certificate.
* Fixed: a first start whose cloud-init package stage found no Debian mirror, and `esetlog firstboot-retry` after
  it, installed only the missing packages and left the Debian updates of that stage to the first update window, up
  to a day later and with one more restart for the kernel (since 1.5.0). It installs them too now.
* Fixed: on a node of an HA pair, keepalived's first report redrew the console in the middle of the first start:
  the notice not to reset the machine gave way to the status banner of that moment (the receiver not listening, the
  agent inactive, packages missing) and a login prompt, while the first start went on below it (since 1.0.0). A
  role change redraws the console only once the first start has finished.
* Fixed: node B of an HA pair started its Wazuh agent before node A had sent it the enrollment password, and the
  manager logged failed enrollments from the appliance ("Invalid password") every few seconds until then (since
  1.0.0). The agent now starts only with an enrollment password or a key, and the arrival of the password starts it;
  doctor on a node B that is not paired yet says that the password, and with it the agent's start, come from node A
  after the pairing. The self-check says so too (rule 100597: "Wazuh agent not started: no enrollment password or
  key yet").
* Fixed: the receiver's log (`/var/log/esetlog/rsyslogd.log`, in the support bundle too) began with permission,
  listener and disk queue errors of the receiver that the rsyslog package started during the first start, before
  its files were its own (since 1.0.0). The first start empties the log, so that it begins with the start after the
  restart (new installations).
* Fixed: chrony got the leap second zone `right/UTC` (the first start, `esetlog set-ntp`), which Debian 13 no longer
  ships, and logged "Timezone right/UTC failed leap second check, ignoring" at every start (since 1.0.0). It takes
  tzdata's list now (`leapseclist /usr/share/zoneinfo/leap-seconds.list`), and the upgrade rewrites the line on
  installed appliances (chrony reads it at the upgrade's restart).
* Fixed: the installer took only addresses in `TEST_SOURCES` and in a custom list of ESET PROTECT sources
  (`ESET_SYSLOG_SOURCES`), where `esetlog set-test-sources` and `set-sources` take networks too, so the restore from
  an `esetlog config-export` that held a network stopped (since 1.5.0). The wizard and the answers file take
  addresses or networks `a.b.c.d/nn` (prefix 8 to 32) now and, as those commands do, refuse an entry of the ESET
  PROTECT, ECOS and test sources that lies inside another one.
* Fixed: the installation summary of node B of an HA pair showed test sources, which node B does not take (since
  1.0.0). It says that they come from node A after the pairing.
* Fixed: the installer's final screen on UEFI said without exception that the firmware starts the appliance from the
  disk first and that the medium is ejected (since 1.0.0). QEMU/KVM puts the medium back at the reset and takes the
  boot order of the virtual machine, so with the DVD drive first the boot menu of the medium starts the appliance
  after 5 seconds: the final screen and the reboot question say so now, as docs/INSTALLER.md did.
* Fixed: the package lists of an installed appliance named systemd-timesyncd, which every first start removes (dpkg
  keeps it in its records with its configuration files): the published list
  (`eset-syslogger-appliance-<version>.packages`, which `tests/vm` writes) and the list of components made from it,
  the support bundle's `packages.txt` and the count in `trim.log` (since 1.2.0; the count since 1.0.0). They name the
  installed packages only now; the signed lists of 1.2.0 to 1.5.1 keep the entry, and the count in `trim.log`, written
  once, changes on new installations only.
* Fixed: an upgrade whose install script a power cut or a restart cut short left the new version number with part
  of its steps missing, no check after the restart and no rollback (since 1.0.0). The version number is written
  last now, so the package stays waiting and the next window installs it again (for the upgrade to 1.5.2 and
  later).
* Fixed: an event file whose last line was cut (the receiver killed while it wrote, a power cut) made the delivery
  guard feed everything after that line again about every 35 seconds, without end (rule 100614), and an event that
  the restarted receiver appended to the cut line never reached the manager (since 1.1.0). The guard now passes over
  a line that is not one JSON object and says so, and `esetlog-precreate` ends a cut last line of the current hour's
  file before the receiver starts.
* Fixed: an orderly restart or shutdown of the appliance stopped the receiver at once, while the agent's stop waited
  up to 45 seconds for the manager's confirmation, so ESET's connections were refused for that time as well, half a
  minute in the tests (since 1.0.0). The agent is ordered after the receiver now, which stops only once the agent's
  stop has ended.
* Fixed: when the receiver stopped (a restart, a shutdown), `esetlog-tasks` ended at once on its TERM signal, and
  the audit entries of client tasks still in its input got no `task_run` object (rules 100740 to 100771, seven of
  them mailed) and taught no task type; the entries themselves are in the event store (since 1.0.0). It handles its
  input to the end now.
* Fixed: in the time zone of Guam and the Northern Mariana Islands (ChST) the delivery guard never restarted an
  agent that did not open the feed, and neither the self-check nor the banner reported a receiver that runs without
  listening on 6514 (since 1.1.0 for the guard, 1.5.0 for the receiver). The start time of a service is read in UTC
  now.
* Fixed: after the clock was set back (a host whose time had been ahead), `esetlog-fwlog` copied no kernel message
  and no firewall drop into `kernel.log` and `firewall.log` until the clock reached the time of the newest line it
  had copied, so rules 100590 to 100592 (the firewall's drops) saw nothing of that span (since 1.0.0). Such a start
  takes the lines of the current boot now (a restart of the service within the same boot copies them again).
* Fixed: state reports written while the Wazuh agent did not run (an agent upgrade, `esetlog wazuh-restart`, an agent
  that failed) never reached the manager (since 1.2.0). An agent from Wazuh 4.2 on takes `state.log` up at its saved
  position now, as the appliance's other logs (an agent before 4.2 keeps no read positions and begins at the end of
  each file at every start); the upgrade writes the agent's configuration again.
* Fixed: deleting a packed event file at the size cap or the disk high-water mark was logged without a number, as
  for a plain file without a confirmed position ("the Wazuh manager has confirmed  of N bytes", rules 100594 and
  100595), although a file is packed only once the manager has confirmed all of it (since 1.0.0; in these words
  since 1.1.0). The warning says so now, and a plain file without a confirmed position shows 0.
* Fixed: a seal that could not be made (an event file that cannot be read, `seals.log` that cannot be written, `jq`
  missing) still ended `esetlog-seal` with exit 0, and a power cut shortly after the hourly sealing could leave
  `seals.log` ending in zero bytes, after which the next seal began a chain anew (since 1.4.0). The unit fails now,
  once the seals that were made are sent, and each seal is synced to the disk as it is written. While the unit stays
  failed, the self-check warns at most every hour (rule 100597) until a later run ends without such a failure, and
  the check after the restart of an upgrade leaves the unit out: seals that cannot be made are a matter of the data,
  which an upgrade does not repair, and do not roll it back.
* Fixed: while feeding was held back or the backlog grew, `esetlog status` and the state report (`store_limit_s`) told
  how long the event store holds new events from its size limits alone, although the retention deletes the oldest
  waiting file once it is `RETENTION_DAYS` old, confirmed or not (since 1.3.0). The retention counts too now, and
  `esetlog status` says so: "at this rate the oldest files go in ... (the event store reaches its limit, or the oldest
  file that waits reaches RETENTION_DAYS)".
* Fixed: a hand-edited `/etc/esetlog/config` that does not parse (a quote left open with `sudoedit`) made every
  `esetlog` command, doctor included, end with exit 2 and no message, ended the self-check without a word and kept
  the Wazuh agent from starting at its next start (since 1.0.0), and no hourly seal was made until the file was
  corrected (since 1.4.0). `esetlog` and doctor name the file now (`show-config`, `support-bundle`, `help` and
  `version` still run; the support bundle reads from the file itself the values of the secrets it removes, the
  administrator's account that may read the bundle and the LAN address its `scp` hint names), the self-check warns
  (rule 100597) and checks nothing else, the agent starts with the nodes of its own configuration, and the seals are
  made every hour, as they need none of the settings. The other tools that read the file stop until it is corrected,
  as before (docs/OPERATIONS.md, "Certificate renewal and configuration changes").
* Fixed: `DELIVERY_GUARD="off"` with a comment after it, as `build.sh` copies the line of `config.env.example` into
  the appliance's configuration, ran the delivery guard on: the tools read that setting without the shell, and the
  comment made it `auto`, while `esetlog show-config` showed `off` and the other node of a pair took `off` (since
  1.1.0). A comment after the value counts for nothing now, as for the shell: such an appliance runs the guard off
  after the upgrade, as configured, and the banner, `esetlog status`, doctor and rule 100599 say so.
  `config.env.example` puts its comment above the line now.
* Fixed: after a power cut, the banner on the console and over SSH showed "last ESET HEARTBEAT: none" and "last
  event: none" until two more lines had arrived, `esetlog status` and doctor showed the zero bytes the cut left at
  the end of the heartbeat and audit logs (doctor: "no ESET heartbeat yet"), and the state report's `heartbeat_time`
  was empty (since 1.0.0). They show the last line that is there now.
* Fixed: the Wazuh agent's state file, which keeps its last word ("connected") after a power cut, a failed start or
  a stop, counted whatever the state of the agent's service: the banner showed "agent: connected" while the agent
  did not run, doctor "OK Wazuh agent connected" next to "FAIL wazuh-agent not active", and the HA pair's daemon
  published such an agent as connected, took it so in its check after an update restart, and did not give way for a
  node whose agent never started (since 1.0.0). The file counts only while the agent's service is active now; the
  state report's `agent_status` still gives the file's word, next to `agent_service`.
* Fixed: after an update window that restarted the machine, the banner said "last update window: ... rebooting: a
  restart is due since ..." until the next window, instead of the result of its update (since 1.0.0). It shows
  "updated: ..." or "no new packages" now (the packages a window installed because they were missing are named in
  `/var/log/esetlog/update.log`, not there).
* Fixed: `esetlog status` listed the appliance's own objects, such as the hourly seals (one more message an hour
  since 1.4.0), as an ESET PROTECT tenant without a name, and showed an empty heartbeat section for an empty
  heartbeat log instead of "none yet" (since 1.0.0).
* Fixed: on an HA pair whose administrator has an SSH key, the self-check warned every hour that the shared settings
  differ between the nodes (rule 100662, level 8) and the state report said `ha_settings` "differ", while doctor and
  `esetlog ha status` said "same" (since 1.2.0). Both compare with the digest this node's pair daemon publishes now.
* Fixed: `esetlog cert-renew` on an appliance whose root CA key belongs to another root CA than the one it presents
  (a reinstalled node A of a pair that took the pair's certificate, an appliance that became node B) issued the
  certificate under that other CA and replaced the root CA that ESET trusts, on both nodes of a pair, so that ESET
  could not connect any more (since 1.0.0). It says so now and renews only when the administrator answers `yes`;
  `esetlog status` names such a key.
* Fixed: `esetlog config-export` of an appliance of the build-host workflow, whose configuration names ESET Cloud
  Office Security by its address only, exported `ECOS_REGION='none'`, so that the restored appliance closed ECOS's
  address without a word (since 1.5.0). The data center is read off the address now.
* Fixed: `esetlog set-task-type` took a task name with a line break and wrote a broken line into
  `/etc/esetlog/tasks-taught`, after which the other node of a pair refused every push of the shared settings (since
  1.0.0; before 1.5.1 the other node took the broken file instead). Such a name is refused now, also by `trace-event`
  and `replay`.
* Fixed: `esetlog set-tenant`, `set-test-sources`, `set-ntp` and `set-lan-gw` without an argument cleared their
  setting: the tenant filter, the test sources and the time servers, on a pair on both nodes, and the LAN-side
  gateway (since 1.0.0). They show their usage now; `""` still clears (`set-ntp` also takes `none`).
* Fixed: an `esetlog agent-upgrade` ended by Ctrl-C, a dropped SSH session or a TERM left Wazuh's repository enabled
  and the agent unpinned, so that every later update window failed (rule 100593) (since 1.0.0). Every end of the
  command pins the agent again now, and every end but one by SIGPIPE closes the repository: with its output in a pipe
  (`| tee`, for one) a dropped SSH session still ends the command, and Wazuh's repository stays enabled until it runs
  again. Otherwise a dropped SSH session no longer ends the command once dpkg runs: apt completes the install
  regardless, and the command now also writes `WAZUH_VERSION` and the agent's configuration for that version and
  restarts the agent, which it skipped before (since 1.0.0; an older agent then kept a configuration with elements it
  refuses, and did not start). Ctrl-C and a TERM still end it, and so does a dropped session before dpkg runs
  (during `apt-get update` or the download), which ends apt-get.
* Fixed: an `esetlog agent-upgrade` that a power cut or a restart ended while dpkg unpacked the agent left it
  half-installed: every update window failed from then on (rule 100593), at its `apt-get update` on the list of
  Wazuh's repository that the cut left behind (doctor: "Wazuh repository left enabled"), and once that list was
  removed with apt's "The package wazuh-agent needs to be reinstalled, but I can't find an archive for it", on the
  active node of an HA pair with "nothing to install". Neither named the remedy, and `esetlog agent-upgrade` with the
  version the agent had left it half-installed (apt: "wazuh-agent is already the newest version") although the
  command said that it had installed it (since 1.0.0). The window now logs an ERROR first that names the remedy with
  the version the agent had, `WAZUH_VERSION` in `esetlog show-config` (for example
  `sudo esetlog agent-upgrade 4.14.11-1`), and `esetlog agent-upgrade` installs the agent again also in the version
  it has (`apt-get install --reinstall`), so that this version repairs it as well as the one the interrupted upgrade
  was installing (docs/OPERATIONS.md, "Troubleshooting"); an intact agent of that version is installed again too,
  where apt installed nothing before. The active node reports a window whose upgrade apt cannot plan as failed.
* Fixed: `esetlog agent-upgrade` run after a power cut or a restart had ended an apt run inside dpkg (an update
  window's, for example), before the next window had finished it: with the agent pinned, as the appliance keeps it,
  the command's `apt-mark` took dpkg's journal into its status and its install then finished that run in passing, so
  that the next window did not count what it finished (a kernel: no restart noted, no ESET kernel modules built for
  it); with the agent not pinned (after a cut of the command itself) it failed with apt's "dpkg was interrupted, you
  must manually run 'dpkg --configure -a'", whose remedy hides that run from the window the same way (since 1.0.0).
  It changes nothing now and says "an apt run that a cut ended is not finished: the next update window finishes it
  (sudo esetlog update-now runs one now), then run this command again"; while dpkg runs (an update window), it asks
  to be run again once that has ended.
* Fixed: on a full or read-only file system the `esetlog set-...` commands reported success although the
  configuration was not written, and on a pair said that the other node took the change (since 1.0.0). They report
  the error and exit with 1 now. So do `esetlog edr-install` and `edr-remove` when the configuration cannot be
  written (`EDR_EGRESS`, and the one-time `EDR_MOK_PASSWORD` of the key of ESET's kernel modules): `edr-remove` said
  "outbound to ESET closed" while the configuration kept `EDR_EGRESS='yes'` (since 1.0.0).
* Fixed: `esetlog set-lan-gw` took the network or the broadcast address of the LAN subnet as the gateway, and
  `esetlog ha enable` and the settings from the other node of a pair took such an address as the other node (LAN)
  or the shared address (WAN), all of which the installer refuses: a restore from `config-export` with such a
  gateway stopped, and keepalived held a shared address the edge cannot forward to (since 1.0.0). They take host
  addresses only now.
* Fixed: `esetlog trace-event` copied every match of an hourly file into `/tmp`, a small file system in memory, before
  it showed the first 20 (since 1.2.0). It reads at most one match more than it shows (to say that there are more).
* Fixed: `esetlog set-wazuh <nodes> <group>` did not say that the group counts only when the agent enrolls next
  (another manager, a new agent name), and docs/OPERATIONS.md said it changed the agent group: an agent enrolled
  already keeps its groups (since 1.0.0). The command says so now and names the `agent_groups` command for the
  manager.
* Fixed: settings from the other node of a pair that the receiver does not use (resolvers, time servers, Wazuh
  nodes, mirrors, SSH sources, the shared address) restarted the receiver, on the active node too, and broke ESET's
  connection, which ESET opens again only with its next event (since 1.0.0). They reload the firewall only now, as
  the same `esetlog set-...` does on the node where it is typed.
* Fixed: a node of a pair that took the shared address during its own update window (the other node failed
  meanwhile) restarted all the same, and no node held the address until it was back (since 1.0.0). It hands the
  address over first now, and defers the restart to the next window when the other node does not take it.
* Fixed: while the administrative SSH allowed the password login, a key added with `ssh-copy-id` turned the other
  node of a pair to keys only, and the two nodes never agreed on the settings again, or the other node ended the
  password login (since 1.0.0). Only the keys are written there now, and the login mode stays. A pair already in
  that state settles once `esetlog ssh-keys-only` or `ssh-enable` runs on the node that still allows the password.
* Fixed: the active node's update window missed a result of the standby node written after midnight
  (`UPDATE_HOUR` 23, or `esetlog update-now` late in the evening), waited an hour, reported UPDATE STOPPED (rule
  100659, mailed) and did not update that day (since 1.0.0).
* Fixed: with the LAN between the nodes of a pair cut and both links up (a switch behind the hypervisors' virtual
  switches), node B took the shared address every five minutes and gave it up again, each time with up to a minute
  in which the edge could send to the node that no longer held it (since 1.0.0). Node B stays not eligible now while
  the address answers from another machine and node A is silent on the channel.
* Fixed: node B of a pair took Wazuh nodes outside its LAN subnet from node A although it had no LAN-side gateway, so
  that its agent could not reach them and after a failover the events waited on its disk (since 1.0.0). It refuses
  them now, as `esetlog set-wazuh` does, and the command on node A says that the other node did not take the change.
* Fixed: SSH sources outside the LAN subnet, which `esetlog ssh-enable` takes with a note, made the other node of a
  pair refuse every shared setting while it had no LAN-side gateway (since 1.0.0). It takes them now and reaches them
  once it has a gateway.
* Fixed: an upgrade of a pair requested while the standby node ran an update window of its own ended with UPDATE
  STOPPED (rule 100659) and the package dropped, and `esetlog upgrade` while a window ran said that it had started
  the window that installs the package (since 1.0.0). The active node waits for the other node's window to end now,
  at most an hour, and asks then; `esetlog upgrade` during a window says that the next window installs the package.
* Fixed: installing a missing cron in the update window, and in an upgrade of the appliance, brought back the mail
  server (exim4) that 1.2.0 removed (since 1.5.0; in an upgrade `esetlog-harden` removed it again in the same step,
  and its libraries stayed until the next window). cron comes without its recommended packages, as `esetlog-harden`
  installs it. An upgrade from 1.5.0 or 1.5.1 still gets the mail server from the update window of that release,
  which installs a missing cron before it applies the upgrade; the upgrade removes it again, as before.
* Fixed: an upgrade of the appliance that found a package the appliance needs half-installed (a cut left it so) wrote
  "installed the packages the appliance needs that were missing: <package>" to `/var/log/esetlog/upgrade.log` and
  left it as it was (since 1.5.0). It installs such a package again now (`apt-get install --reinstall`), as the
  update window does.
* Fixed: a detection that completed a correlation was alerted as that correlation: a ransomware detection that was
  the third of one malware within an hour on more than one endpoint (100513), the fourth on one endpoint (100514) or
  the hundredth within 10 minutes (100780) came at level 12 or 13 without the ransomware group and T1486, a
  potentially unwanted application that ESET did not handle fell from level 9 to 8 or 7 when it completed 100506 or
  100507, and so did, unmailed, a handled one that another rule mails: a web shell (100504), ransomware (100518), one
  found in memory (100782) or one that needs an endpoint restart (100512) (since 1.0.0). They keep their rule and
  level now and still count for the correlations; 100506 and 100507 are children of 100516 alone (`if_sid`, as in
  the repeat rules). wazuh/README.md explains what a correlation does to the alert of the detection that completes
  it.
* Fixed: a receiver that did not run (it could not start, for example while the firewall could not be loaded) raised
  no alert on the manager until it ran again: the self-check's warnings, "no ESET heartbeat" (100598) among them, go
  through the receiver's system log, and the state report (100627, level 3) only recorded `receiver_listens: no`
  (since 1.0.0). New rules on the manager: a state report in which the receiver did not listen on 6514 is 100688
  (level 5, not mailed: a report taken while the receiver restarts says so), and one while a 100688 of the same
  appliance is at most 30 minutes old, the second of two reports in a row, is 100689 (level 12, mailed; about every
  second report while the receiver does not listen). The agent reads the report from its own file, so the alert comes
  while the receiver is down. `esetlog help` and the usage of `esetlog set-state-report` name the three rules of the
  state report. A restart of the receiver by an `esetlog` command, or a receiver stopped by hand, raises at most one
  100688, not mailed; the first start, a restart by the update window or an upgrade and node B of a pair before the
  pairing raise no alert (wazuh/README.md, "A receiver that does not listen").
* Fixed: `eset-syslogger-check.sh template install` built the template's index pattern by putting `4.x-*` in place
  of the first `*` of `ALERTS`, so with `ALERTS=wazuh-alerts-4.x-*` it stored a template for
  `wazuh-alerts-4.x-4.x-*` that no index took, and said it was stored. When the indexer did not answer (a wrong
  password, a refused connection, its certificate), `template status` said the template was not there and then
  failed with a Python error, and `template install` said that the indexer refused the template (since 1.4.0).
  `install` takes `ALERTS` as given now (default `wazuh-alerts-*`), and `install` and `status` say that the indexer
  did not answer and exit with 2.
* Rule 100505 no longer names HIPS events as a parent, and wazuh/README.md no longer lists HIPS for it: a HIPS event
  rated Critical or Fatal was always 100783 (level 12). Nothing changes in what is alerted.
* On the manager: install the new `eset-syslogger-rules.xml` (rules 100505 to 100507, 100513, 100514, 100688,
  100689 and 100780) and `eset-syslogger-check.sh`; an upgrade of the appliance does not change the manager.
* Fixed: `scripts/release-gate.py` counted the weekly scheduled run of `agent-contract`, which tests the newest agent
  only, as the commit's result, so that a commit whose push run had failed for a tested agent could pass as green
  (since 1.2.1). Its scheduled runs no longer count.
* Fixed: `scripts/validate.sh` read only the first user ID of `release-key.pgp`, so that a test key after the release
  keys passed and the ISO build went on (since 1.0.0). It checks every user ID now.
  `scripts/validate.sh --release-key <file>` runs that check alone, and the `checks` workflow requires it to refuse
  the shipped keys with a throw-away test key behind them, and to pass the shipped file.
* Fixed: `scripts/rebuild-release.sh` let the build variables of the caller's shell (`SOURCE_DATE_EPOCH` as
  nix-shell sets it, `DEBIAN_SNAPSHOT`, an `ESETLOG_VERSION` or `UPDATE_MIN_FROM` left over) reach the build of the
  tag, which then came out different from the release (since 1.2.0). It builds with the tag's pins only.
* Fixed: `deploy/hyperv/Serial-Console.ps1` typed the administrator's password right after the `sudo` command line:
  when sudo asked nothing (its credentials still valid, a root shell left open on the console) the password went to
  the shell as a command line, on the console, in the script's output and in the shell's history, and it could be
  echoed before sudo turned the echo off (since 1.0.0). It sends the password only to sudo's own prompt now, and
  stops when the login asks for no password.
* Tests (`tests/vm`):
  * a first start that fails (`firstboot`, `agent-choice`): whether the machine restarted is read from the
    hypervisor's events (QMP); the check before counted a message that no console shows, so it could not fail. The
    banner the failed first start drew is read through the serial port from a login on the console: FIRST BOOT
    FAILED and `sudo esetlog firstboot-retry`. The checks name what they match.
  * `firstboot`: nftables from the medium and the fallback ruleset in force, and the login screen after a restart
    names nftables active. The failed appliance answers no ping and shows 22 and 6514/tcp filtered from both
    networks, also after a restart, and only the resolver listens, on loopback.
  * `agent-choice`: the download of the older agent refused at the first start (packages.wazuh.com alone, the Debian
    mirrors answer), then `esetlog firstboot-retry` once packages.wazuh.com answers again; with a test build, an
    upgrade of the appliance that must keep the older agent (the upgrade package of a test build names no agent; a
    release's names the medium's, which no step of an upgrade reads); then `esetlog agent-upgrade` to the manager's
    version end to end (the agent held again and named in the configuration, the repository closed again, the agent
    connected, `esetlog status`, `esetlog config-export`, doctor, a stream).
  * every upgrade of an appliance (`single`, `pair`, `from-release`, `pair-from-release`) reads the agent before and
    after it: its version, its hold and its installations in dpkg's log must stay as they were. After a first start
    of this version, `/var/cache/esetlog` (the packages from the medium) is gone.
  * the manager's log of a run is kept whole, with the parts it rotated; before, only the last 200 lines of the
    current file were kept, so a run across midnight (UTC) kept nothing the manager wrote before midnight.
  * `firstboot` installs again and cuts the power as the first start begins the agent's step: the next start must
    show FIRST BOOT FAILED and `sudo esetlog firstboot-retry` on the login screen, and that command typed on the
    console must finish the first start and restart the appliance by itself. It installs once more and cuts the
    power while cloud-init's package stage unpacks: at the next start the first start must finish dpkg's
    interrupted run and go on, and `dpkg --audit` must find nothing (no package left half-installed, unpacked or
    half-configured).
  * `firstboot`: after the update window's restart the login screen must name the result of the window's update
    ("updated: ..." or "no new packages"), not its restart.
  * `single` and `pair`: after the power cut the login screen must name the time of the last event, and no state of
    the agent while the agent does not run.
  * `single`: the receiver's log in the support bundle must hold no "Permission denied" and no "Could not create tcp
    listener", the bundle's package list must name the installed packages only, and an orderly restart must leave
    the receiver refusing connections for at most 10 seconds before the reset.
  * `pair`: the console of each node must keep its first start's notice after the HA step (no getty restart), and
    the manager must refuse no enrollment for a missing password.
  * an upgrade counts as kept only when the upgrade log says that the upgrade to its own version finished healthy;
    before, the second upgrade of `pair-from-release` passed on the line of the first one (since 1.2.0).
  * `firstboot`: after `esetlog firstboot-retry` nothing of the Debian image may be left to upgrade
    (`apt-get -s dist-upgrade` on the first start's package lists must name no package and end without an error), for
    the Debian updates of a first start whose package stage found no mirror.
  * `pair`: node B's installation summary must show its test sources as settings from node A after the pairing, not
    test sources of its own.
  * `restore`: the lost appliance has a network among its test sources: the export must hold it, and the appliance
    installed from the export must have it again (an installer that refuses networks there stops such a restore).
  * `from-release`: before the upgrade the appliance of the release gets what 1.5.1 leaves on some appliances, a
    `WAZUH_VERSION` that names another agent than the one installed and chrony's `leapsectz right/UTC`; after the
    upgrade `WAZUH_VERSION` must name the agent installed, and chrony's configuration the leap second list in place
    of that line.
  * `from-release` with `BROKEN=packages` removes cron too and looks for the installation of the missing packages
    where it happens: an update window of 1.5.0 or later installs them before it applies the upgrade (`update.log`,
    its line before the upgrade's), and before 1.5.0 the apply step of the new version does (`upgrade.log`, cron
    without the mail server it recommends: no exim4 or bsd-mailx in dpkg's log), the only run that tests that step.
    Before, it looked at the apply step only, so an upgrade from 1.5.0 or later failed that check although the
    packages were installed (since 1.5.0).
* Tests (`tests/cli`): new cases for the fixes above: the commands without an argument, the network and the broadcast
  address as the LAN-side gateway and in `ha enable`, a task name with a line break, chrony's configuration, a
  configuration that cannot be written (also by `edr-remove`: the error, exit 1, `EDR_EGRESS` kept) or does not parse
  (the self-check too, and `esetlog-seal`, which seals a closed hourly file all the same), `cert-renew` under another
  root CA, the status of logs with zero bytes at their end or empty, `trace-event` with more than 20 matches (the
  bound of its search shows in the calls of `setpriv`, a stand-in that runs the real one), `config-export` without
  `ECOS_REGION`, doctor on node B before the pairing, the self-check in the time zone ChST, the warnings of the
  retention for packed files, `DELIVERY_GUARD` with a comment after it, the self-check while the unit of the hourly
  seals has failed (one warning in two runs, gone once the unit is no longer failed) and the check after the restart
  of an upgrade with that unit failed (a TLS listener stands in for the receiver) or with an agent that has neither an
  enrollment password nor a key (healthy), the self-check of an agent without an enrollment password or key and then
  with the password, doctor with the agent not active and its state file saying connected, the support bundle of a
  configuration that does not parse, with its secrets in the forms the tools write and the administrator's account as
  its group and in its hint, and `esetlog agent-upgrade` ended by a TERM while apt installs the agent (exit 1, Wazuh's
  repository removed, the mirrors closed, the agent pinned again), refused while dpkg's journal holds an apt run that
  a cut ended (nothing called) and going on after a HUP, a dropped SSH session, while apt installs it (`WAZUH_VERSION`
  and the agent's configuration written, the agent pinned again). Cases 28 and 105 changed with the note of
  `set-wazuh` and the "none yet" of an empty audit log; cases 6, 61, 98, 99, 104 and 109 call `systemctl is-active`
  once more (the agent in doctor, the unit of the seals in the self-check), case 74 has the new line of the rates, and
  cases 1, 2, 62 and 71 name the three rules of the state report.
* Tests (`tests/ha`): new cases for the fixes of the pair and of the update window above, with stand-ins for a running
  update window, a switchover, an interrupted dpkg, packages a cut left half-installed or unconfigured, ESET's kernel
  modules and a date: a kernel left half-installed or unconfigured, `jq` and the Wazuh agent left half-installed (a
  single appliance), a kernel left half-installed or unconfigured and the Wazuh agent left half-installed (the active
  node of a pair), a kernel whose removal a cut ended (a single appliance: nothing installed again, no restart; the
  active node: nothing to install, no handover), the Wazuh agent left half-installed with the list of Wazuh's
  repository behind (a single appliance and the active node: the ERROR with the version the agent had, then the failed
  `apt-get update`), the check after an update restart while the agent's service is not active (its state file no
  longer counts: not healthy after 15 minutes), and `ha_settings` of the state report with the home directories out of
  its reach, as in its unit (`ProtectHome`). The calls of the existing cases now name the agent's service, dpkg's run
  and the query of the packages' states, the repair of a missing package installs with `--reinstall`, and the calls of
  a case are compared up to 200 lines, and a longer one says how many calls it leaves out (at 60, the ends of the
  refused handover and of the deferred restart were cut off).
* Tests (`tests/agent-start`, `tests/seal`, `tests/rates`): lines that are not one JSON object and the cut last line
  of an event file, the start hook with a configuration that does not parse (exit 0, the feed made) and the guard's
  repair of a running agent that has not opened its feed file for a minute, in the time zone ChST (the start of the
  agent's service asked for in UTC); a seal that cannot be made, and the sync of every seal; the retention's limit on
  the time the event store holds what waits.
* Tests (`tests/agent-contract`): steps for an event file cut in its last line and for a state report written while
  the agent is stopped. The report is required from agent 4.2 on; an agent before 4.2 keeps no read positions and
  begins at the end of `state.log` at every start, so for 4.0 and 4.1 the run only shows whether the report
  arrived. The count at the end reads the manager's archives of earlier days too, so a run across midnight (UTC) no
  longer fails.
* Tests (`tests/rules`): cases for the correlations of detections (ransomware, unhandled potentially unwanted
  applications and handled ones that a web shell, ransomware, memory or restart rule takes keep their rule; malware
  and handled ones still complete 100513, 100514, 100506 and 100507, and a detection another rule took still
  counts), for the state reports in which the receiver does not listen (one; after one in which it listens; two,
  three and four in a row; two that arrive together with one between in which it listens), for copies of an event (a
  third copy and resends that overlap are repeats; the copy of the newest detection that 100514 or 100506 counted is
  mailed again, the copy of an older one a repeat), for a HIPS event rated Critical, for the three new warnings of
  the self-check (the hourly seals not made, an agent without an enrollment password or key, a configuration that
  does not parse: 100597) and the pair's warning that the shared settings differ (100662), for `template install`
  with `ALERTS=wazuh-alerts-4.x-*` and for `template install` and `template status` while the indexer does not
  answer. The indexer's stand-in answers `/`, and gives a field the template's type only when the template's pattern
  matches its index. `eset-syslogger-check.sh logtest` has a sample of a state report in which the receiver did not
  listen (100688).
* Tests (`tests/fuzz`): the Wazuh nodes and the shared address a node takes from the other one follow `esetlog`'s
  rules (no node outside the LAN subnet without a gateway, neither the network nor the broadcast address), and the
  installer's checks of the ESET and test source lists take every list `esetlog` takes, as `config-export` writes
  them; the target `addr` finds the installer's check of a source list also in a step whose call is wrapped over
  lines (it joins the lines a backslash continues), and stops when it finds such a step without its check.
* Documentation:
  * RELEASING.md and docs/INTERNALS.md name the `agent-choice` scenario, which they left out, and the new checks of
    `firstboot`. RELEASING.md: the screenshots of a failed first start are looked at before signing, and the
    package snapshot moves together with the Debian image (the nftables packages on the medium must fit its
    libraries).
  * docs/INSTALLER.md: the administrator's password needs 14 characters and every character class, not 12; the custom
    ESET PROTECT sources and the test sources take networks; a first start that a restart or a power cut ended, and
    the packages such a cut left half-installed while dpkg unpacked them, which the first start installs again (and
    when the medium's nftables cannot stand in for the mirror; a Wazuh agent left so is removed, its key, the
    enrollment password and the manager's CA kept); the line `error: prohibited by secure boot policy.` that every
    start under Secure Boot shows, which is harmless.
  * docs/DEPLOYMENT.md: the first boot of an installation from the ISO reaches packages.wazuh.com too when another
    agent version was chosen; a first boot that a restart or a power cut ended; what the first boot installs before
    it loads the firewall (docs/SECURITY.md too); the resolvers and the time servers have their commands
    (`esetlog set-dns`, `set-ntp`), only the network addressing has none (docs/OPERATIONS.md too).
  * docs/SECURITY.md and docs/INSTALLER.md: the Wazuh agent package on the medium is checked against the checksum
    that the build takes from Wazuh's signed repository index and writes into the payload, not one pinned in the
    source tree (`wazuh.env` holds none there); a version chosen at the installation comes from packages.wazuh.com.
  * docs/DESIGN.md and docs/INTERNALS.md stated two checks of the guard wrongly: it finds lines passed over by
    counting lines, not bytes, and gives the next dose once the reader's position is at the end of the feed (not by
    its statistics, nor after 2 seconds). Both say that the feed carries only JSON objects. docs/INTERNALS.md also
    lists `/run/esetlog/said-enroll-old`, `/run/esetlog/client.keys`, the pair's send locks, its errors of the
    certificate and task type sends and its request in hand (`/var/lib/esetlog/ha/work.<id>`), names `esetlog-seal`
    among the users of the receiver's local socket, and describes the agent's unit, the markers of the first start,
    the steps of the update window, the check after the restart of an upgrade and the tests anew.
  * docs/OPERATIONS.md, docs/DESIGN.md, docs/SECURITY.md and docs/HA.md: an agent before Wazuh 4.2 (for a manager
    older than 4.2) keeps no read positions: at every start it begins at the end of the appliance's own logs, so what
    was written while it did not run, state reports and the warnings of node B before the pairing included, does not
    reach the manager.
  * docs/OPERATIONS.md: `cert-renew` under another root CA, the group of `set-wazuh`, `store_limit_s` with the
    retention, the update window and an interrupted dpkg, the packages it left half-installed (one whose removal the
    cut ended is left to apt) and a Wazuh agent that a cut of `esetlog agent-upgrade` left so (rule 100593, with the
    remedy for each), `esetlog agent-upgrade` while dpkg's journal holds an apt run that a cut ended, a configuration
    that does not parse (the hourly seals go on), a seal that cannot be made (the self-check's warning; the check
    after the restart of an upgrade leaves the unit out), the self-check's warning for an agent without an enrollment
    password or key, an upgrade cut short, a cut line in an event file, the state reports in which the receiver does
    not listen (rules 100688 and 100689), what `agent_status` in the state as JSON says after the agent stopped.
    docs/HA.md and docs/INSTALL-HA.md: what "the LAN of both nodes fails" means, and what node B does without the
    channel; node B's agent until node A sends the enrollment password, and the self-check's warning meanwhile; the
    settings taken from the other node; a restart deferred in the update window; a package left half-installed in the
    active node's window; "Replacing a node" is a section of its own. docs/AUDIT.md: the published package lists name
    the installed packages, those of 1.2.0 to 1.5.1 also systemd-timesyncd; the rebuild leaves the build variables of
    its shell out; the rules of the appliance's own logs and of the state report. RELEASING.md: the gate, the
    rebuild, the release keys and the new checks of `firstboot`.
  * `config.env.example`: `DELIVERY_GUARD` takes `auto` or `off`. The example also named a value `on`, which the
    appliance does not take (the other node of a pair refuses every shared setting that holds it), and said that
    `auto` depends on checks of the agent. `build.sh` refuses another value now (empty is `auto`).
  * wazuh/README.md: which copy of an event the repeat rules do not recognize and so mail again (the copy of the
    newest alert that a correlation of 3 or more events counted, when that alert was a mailed detection or ESET
    Inspect alert, and the copy of an event that completed a correlation; every other copy within 15 minutes is a
    repeat, a third one and two resends that overlap too), also in the rules file; 100513 and 100506 fire for the same
    threat 3 times within an hour on more than one endpoint, not only on 3 different endpoints; the calibration mails
    69 of the 1012 messages, not 71 (new computers, 100784, have not been mailed since 1.1.0); the table of mailed
    alerts names 100629 (an event file changed after it was sealed, or the chain of seals broken; since 1.4.0) and
    100686 (the receiver does not listen on 6514; since 1.5.0); which detections keep their rule when they complete a
    correlation; a receiver that does not listen in the state reports (100688, 100689), when 100689 comes again and
    what does not alert.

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
  its start, it ended the start; the same for log rotation; the Hyper-V daemons are started by their package's udev
  rules, not by enabled units that start before their devices exist), no error line of its tools (the outage guard
  and the agent's start hook can pin the receiver's file at the same moment, each through a temporary file of its
  own) and no dropped packet of the appliance's own (rule 100592).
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
