# Security

## Reporting a vulnerability

Please do not report a security problem in a public issue. Use "Report a vulnerability" on the Security tab of
this repository (GitHub private vulnerability reporting): only the maintainers see the report.

## Supported versions

The newest release is the supported one. A fix comes as a new release: a new ISO and a signed upgrade package, which
installed appliances take with `esetlog upgrade` ([OPERATIONS.md](OPERATIONS.md), "Upgrading the appliance"); older
releases are not changed. A package upgrades an appliance of version 1.0.0 or later directly, unless its release
notes name a version to pass through. Between releases the appliance installs Debian's updates itself, every day
("Updates" there); the Wazuh agent keeps its version until `esetlog agent-upgrade`.

## Release keys

The upgrade package and the checksums of each release are signed with one of two OpenPGP release keys, each made on
a smartcard of its own ([RELEASING.md](../RELEASING.md), "Release keys"). An appliance installs only a package signed
with a key it trusts, and a rollback never brings back a key that a later version took away. When a release key is
lost or compromised, an advisory on the Security tab of this repository says what to do (RELEASING.md, "A
compromised release key").

## Vulnerabilities in the appliance's components

* The packages of a running appliance: its Wazuh agent reports them to the manager every day and at its start (the
  system inventory, syscollector), and the manager's vulnerability detection, on by default since Wazuh 4.8, matches
  them against Wazuh's vulnerability feed; Wazuh names Debian 13 among the systems it covers. What it finds is a
  lead, not a verdict: Debian is the authority on its own packages, and its security tracker
  (security-tracker.debian.org) says which vulnerabilities Debian fixed, in which version, and which do not affect
  its packages.
* Debian's packages are updated by the appliance itself every day (the update window), so between releases they are
  as current as Debian's fixes. An ISO carries the packages of the day it was built; a new installation takes the
  current ones in its first update window, within a day.
* The Wazuh agent keeps its version: a release brings the newest agent it was tested with for new installations,
  an upgrade of the appliance keeps the agent it runs, and `esetlog agent-upgrade` changes it. An advisory of Wazuh
  about the agent is a reason for a release (and for `esetlog agent-upgrade` on the installed appliances).
* The lists of components of a release (CycloneDX, beside the ISO) name what the installer medium and an appliance
  installed from it held on the day of the release, for the administrator's own tools. They name Debian's binary
  packages, and Debian keeps its vulnerability data by source package, so the inventory that a running appliance
  reports is the better input for a scanner.
* No VEX documents are published: Debian's tracker holds the decisions about Debian's packages (fixed, not affected,
  minor issue), and the project's own code (shell scripts and Wazuh rules) bundles no libraries: what it uses comes
  as Debian's packages.

## Threat model

The appliance sits between the internet (ESET's data centers) and the SIEM network. It is the only system that
must accept connections from outside, so its exposure is kept to a single TCP port for a handful of published source
addresses, and everything it stores (security events, usernames, URLs, script contents from EDR alerts) is treated
as sensitive data. The appliance has no credentials for anything but the Wazuh enrollment; compromise of the
appliance must not give access to the Wazuh manager beyond the agent protocol or to other systems.

## Exposure

| Direction | Allowed | Everything else |
|---|---|---|
| WAN inbound | 6514/tcp from `ESET_SYSLOG_SOURCES` and `ECOS_SOURCES` (+ `TEST_SOURCES`); no rate limit (one bucket would be shared by all the public, spoofable ESET addresses), SYN cookies and the receiver's session limit (50) bound it | dropped and logged |
| WAN outbound | DNS to `DNS_SERVERS` (root and systemd-resolved only), NTP to `NTP_SERVERS` (chrony), 80/443 to the resolved Debian mirrors (and packages.wazuh.com) only while the update window, `esetlog agent-upgrade` or the first boot opens them (root and apt); the receiver has no egress at all | dropped and logged |
| LAN inbound | ICMP echo from the Wazuh server nodes, optionally 22/tcp from `SSH_ALLOWED_FROM` (10 new connections per minute) | dropped and logged |
| LAN outbound | 1514/1515 tcp to the addresses in `WAZUH_MANAGER` (the manager, or the listed nodes of one cluster) | dropped and logged |
| HA pair ([HA.md](HA.md)) | 6514/tcp only to the shared address; LAN: VRRP (IP protocol 112) and the channel (6515/tcp, pairing 6516/tcp) with the other node's LAN address only, both directions | dropped and logged |
| ESET's products on the appliance ([EDR.md](EDR.md)) | WAN outbound to the addresses the local resolver found for ESET's domains only (set `eset_out`), on ESET's ports | dropped and logged |
| IPv6 | disabled | |

Verified in practice: from arbitrary internet addresses the appliance is invisible (no ICMP, no TCP), while
connections from the allowed addresses are accepted and logged with their real source.

## Hardening measures

* Debian 13 cloud image, unmodified; only the packages the role needs; after the first boot cloud-init, netplan,
  python, socat, tcpdump, polkit, unattended-upgrades, apt-listchanges, iptables, gnupg, curl and wget are removed
  (python and the tools only when no protected package depends on them).
* Supply chain: the Wazuh agent package travels on the installer medium and is verified against the checksum the build
  takes from the signed repository index and writes into the payload (`wazuh.env`, empty in the source tree); the
  repository signing key ships with the appliance (one key, its fingerprint pinned in the source tree and checked by
  `scripts/validate.sh` at build time), so apt verifies packages.wazuh.com without downloading a key; the Debian image
  can be pinned by SHA-512 (`DEBIAN_IMAGE_SHA512`, recommended: Debian publishes no signature for the cloud image
  checksums). The Wazuh repository is not enabled between upgrades. The medium also carries nftables and the two
  libraries it needs that the Debian image lacks, from the pinned package snapshot (apt verifies them with Debian's
  archive key when the ISO is built; the installer and the first boot check them against the medium's checksums).
* First boot: cloud-init masks the image's SSH server first (`bootcmd`), so nothing listens while cloud-init installs
  the base packages and the Debian updates, which happens before the firewall is loaded; the first-boot script then
  loads the firewall before it contacts the network. The one exception comes first, under the same conditions as that
  stage (no inbound service listening yet): what the package stage could not install because no Debian mirror
  answered (base packages, with the Debian updates of that stage) and packages whose unpacking a power cut or a
  restart ended come from the Debian mirror, or through the firewall with the mirrors opened when an earlier run
  loaded it. It fails closed: an error leaves a FAILED marker on the banner and no reboot, and an error before the
  firewall was loaded loads a fallback ruleset (nothing inbound but loopback and replies), which a restart loads
  again until `esetlog firstboot-retry` has loaded the firewall. A first start that a restart, a power cut or a
  shutdown ended leaves no marker of its own: `bootcmd` marks it failed at the next start, with the same FAILED on
  the banner and no reboot. The fallback needs nftables: when cloud-init's package stage could not install it (no
  Debian mirror answered), the first-boot script installs it from the installer medium first, without a download.
  While another package is half-installed because a cut in that stage ended its unpacking, apt refuses the medium's
  files, and a start without a mirror then fails without the fallback ruleset, before any service listens (a removal
  that a cut ended, as of systemd-timesyncd for chrony, does not stop it: apt finishes the removal). The build-host
  workflow has no medium: there the fallback loads only when nftables is installed.
* Updates: every apt warning counts as a failure (rule 100593), so a blocked or stale mirror never passes as
  "no new packages"; the configured mirror is written into apt's mirror lists.
* Accounts: root is locked; one administrator account (name chosen at installation) logs in on the console and,
  if enabled, over SSH; root rights only through `sudo` with the administrator's password, never passwordless.
  The receiver (rsyslog) runs as the unprivileged system user `esetlog` with an empty capability set; the Wazuh
  agent keeps its own user model.
* SSH is off unless enabled (the server package stays installed, disabled and masked, so `esetlog ssh-enable`
  needs no download); then: LAN address only, the administrator account only, its key (or its password until a
  key is added with `ssh-copy-id`, then `esetlog ssh-keys-only`), no root login, no forwarding, limited retries,
  firewall-restricted sources. The key may be a hardware-backed one (`sk-ssh-ed25519@openssh.com`, a FIDO2 token).
  With a key of their own for each administrator in the account's `authorized_keys`, the login record names the key
  used (its fingerprint, in `/var/log/auth.log`, which reaches the manager).
* nftables default-deny in both directions, drops logged (10 per minute, bursts of 20) and copied from the kernel log
  into `firewall.log` by `esetlog-fwlog` (the receiver cannot read kernel messages), update window with dynamic
  allow-list instead of a permanent exception for the CDN ranges.
* Names are resolved through the configured DNS servers only: LLMNR and multicast DNS are off in the resolver, so
  the appliance neither answers name queries on its networks nor sends any there.
* rsyslog: TLS 1.2+ with ECDHE/AEAD ciphers only, unprivileged user without journal access, systemd sandbox
  (ProtectSystem=strict, NoNewPrivileges, no capabilities, no devices, no view of other processes, system-call
  filter, may bind 6514/tcp only, may talk to the ESET and test sources only, restricted address families, no
  namespaces, no realtime, no writable executable memory), bounded disk-assisted queue; it starts only with the
  firewall up (`Requires=` and `After=nftables.service`, the same for SSH). Values taken from received messages
  are written with control characters removed and under fixed tags.
* The appliance's own services. What reads from the network has no root rights and a full sandbox: the receiver
  (above) and `esetlog-fwlog`, which copies the firewall's drops from the journal (the receiver's user, no network,
  no capabilities). The helpers of the event store run as root, because they read the receiver's files and the
  agent's processes and restart services, but they need nothing of the system itself: for the delivery guard
  (`esetlog-watchdog`), the retention (`esetlog-cleanup`), the hourly files (`esetlog-precreate`), the self-check and
  the state report, `/usr`, `/boot` and `/etc` are read-only and the home directories out of reach, their temporary
  files are their own, and they cannot gain privileges, load kernel modules or read the kernel log. The helpers that
  administer the system keep root's full rights by their task: the update window (packages), the upgrade and its
  rollback (the appliance's code), the pair's daemon (the settings and the certificate the other node sends), the
  console banner (`/etc/issue`). `systemd-analyze security <unit>` shows each unit's settings.
* Root never writes through a path the receiver controls. The event store (`/var/log/eset`) belongs to root with
  the sticky bit: the receiver adds its files there but cannot rename or replace others, and the event files are
  created with the receiver's rights. The delivery guard's feed directory in it (`feed/`) is root's alone: the guard
  makes it itself and first removes whatever else it finds under that name. The guard reads only regular files named
  as the receiver names them (`eset-YYYYMMDD-HH.json`), never through a symbolic link and only as the file it
  listed; the retention touches no other name. The diagnostic log directory belongs to root. The receiver's state
  directory (learned client task types) is read with the receiver's rights and changed only by renaming a file root
  prepared elsewhere; the task types set by hand are root's file in `/etc/esetlog`. The hourly file maintenance never
  follows symbolic links.
* Optional ESET tenant filter: only the pinned tenant identifier is accepted (the HOSTNAME of the Syslog envelope
  or the `tenant_uuid` of a JSON event; with the BSD envelope, which names no tenant, also the tenant field of a
  CEF or LEEF message); other tenants behind the same ESET addresses, and messages that name no tenant, are
  rejected and reported.
* Self-check every 10 minutes (heartbeat, of each ESET service on its own; a service or an event type that came
  every day and fell silent; certificate, processes, the delivery guard and the feed, storage, configuration
  hygiene) with alerts on the manager (rules 100597-100599, 100625) and automatic restarts of a missing receiver or
  guard; the guard itself restarts an agent that does not read the feed.
* Wazuh agent: pinned version (the one the installer medium carried or chosen in the installer, changed only by
  `esetlog agent-upgrade`; the manager must run the same or a newer minor version), enrollment only with
  the manager's authd password (plus optional manager identity verification), no remote commands, no remote
  configuration, no remote upgrade (from Wazuh 4.1; 4.0 has no such setting), active response and the legacy
  rootcheck disabled; FIM on the appliance's configuration and code, in real time where the appliance keeps them
  (`/etc/esetlog`, `/usr/local/sbin`, `/usr/local/lib/esetlog` with the keys its upgrades and apt trust), SCA with
  the CIS Debian 13 policy, daily inventory.
* Storage: event files capped by age (7 to 14 days), by size (`EVENTS_MAX_MB`) and by disk usage; diagnostic
  logs rotated daily with size limits; journald bounded.
* Delivery at least once: the appliance feeds the events to the agent itself, records what the manager has
  confirmed and feeds again from there after anything that may have lost events on the way (a lost connection, a
  crash or restart of the agent, a dropped message, a crash of the appliance); during a manager outage nothing is fed
  and the events wait on disk. It relies on nothing of a particular agent version (DESIGN.md, "Agent versions").
* The appliance's own logs (system log, logins and sudo, kernel, firewall drops, package changes, updates, the
  agent's own log, the delivery guard's decisions) are read by the agent itself, from their beginning, as on any host
  with the agent (an agent from Wazuh 4.2 on; an older one begins at their end at every start).
* Kernel: `slab_nomerge init_on_alloc init_on_free page_alloc.shuffle randomize_kstack_offset vsyscall=none`,
  sysctl hardening (ptrace scope, kptr, bpf, redirects, source routing, protected links), AppArmor enabled by
  Debian, Secure Boot with the Microsoft UEFI CA template on Hyper-V / pre-enrolled keys on Proxmox.
* Console: administrator account only (default cloud user removed, root locked), status banner without secrets,
  `/tmp` on tmpfs with `nodev,nosuid,noexec`, journald size limits.
* PKI: private root CA whose key is stored encrypted (PKCS#8, AES-256, 600 000 PBKDF2 iterations, passphrase
  never on a command line) on the appliance when installed from the ISO, or kept on the build host with the
  build-host workflow; 3072-bit server key, SAN-only identity.

* The appliance's own objects (the type of a client task's run) enter the receiver through a local Unix socket in
  the runtime directory of the receiver's unit (owner `esetlog`, mode 0750): only the user `esetlog` and root reach
  it. `esetlog-tasks` runs as the receiver's user inside its sandbox, fed by its own queue (a stalled helper never
  holds up the event files).

## CIS Debian Linux 13

`esetlog-harden` applies the CIS Debian Linux 13 Benchmark (v1.0.0) where it fits an appliance. The first boot runs
it, and so does every upgrade; a second run changes nothing. It sets:

* `/tmp` and `/dev/shm` as tmpfs with `nodev,nosuid,noexec` (from fstab); unused file systems and network protocols
  that cannot be loaded (cramfs, freevxfs, hfs, hfsplus, jffs2, overlay, squashfs, udf, firewire, usb-storage, atm,
  can, dccp, rds, sctp, tipc); no core dumps.
* No system name or version before the login (`/etc/issue`, `/etc/issue.net`, an empty `/etc/motd`; the status
  after an SSH login comes from `/etc/update-motd.d/10-esetlog`); SSH with a banner, SHA-2 MACs only and
  `MaxStartups 10:30:60`.
* sudo with its own log (`/var/log/sudo.log`) and a 15 minute timeout; `su` for root only (pam_wheel with an
  empty group); cron installed and running, as the benchmark asks (the appliance's own jobs are systemd timers),
  without the mail server Debian recommends with it, crontab for root only; `grub.cfg` and the cron directories
  readable by root only (an apt hook keeps `grub.cfg` at 0600 after kernel updates); an idle shell ends after 15
  minutes.
* PAM: pam_faillock (5 failures, 15 minutes), the last 24 passwords remembered, pwquality (14 characters, every
  character class, no dictionary word, also for root), no empty passwords; at least one day between password
  changes and a warning 7 days before an expiry.
* auditd with the rules of the benchmark (changes of sudoers, accounts, PAM, time, network files and AppArmor,
  failed file access, permission changes, mounts, deletions, kernel modules, setuid programs, sudo; all for actions
  of people, auid 1000 and up), locked until the next start (`-e 2`); the audit log goes to the Wazuh manager.
  The rules for setuid and setgid programs are written again at every start, from the programs present then: a
  rule for a program a package update removed would stop the loading before the lock. Wazuh's own rules apply to
  the audit log: every restart of the appliance, an update window included, raises rule 80703 ("Auditd: Daemon
  End", level 10) when auditd stops.
* AppArmor and auditing named on the kernel command line; journald kept on the disk, compressed and capped.

Measured with the agent's own SCA scan (policy `cis_debian13` of the Wazuh agent 4.14; the manager shows it under
the agent's configuration assessment), each check counted in the Level 1 or Level 2 Server profile of the
benchmark; score = passed / (passed + failed), as Wazuh counts it, without the checks it marks not applicable. The
same on both nodes of an HA pair installed from the ISO, one with ESET's products and one without:

| Profile | Before | After `esetlog-harden` |
|---|---|---|
| Level 1 - Server | 57 % (87 of 152) | 76 % (116 of 153) |
| Level 2 - Server (all checks) | 50 % (95 of 188) | 72 % (140 of 194) |

Left out on purpose:

* Separate partitions for `/home`, `/var`, `/var/tmp`, `/var/log` and `/var/log/audit`, and their mount options
  (18 checks): the appliance is one file system from the Debian cloud image, and the retention of the event store
  works on it.
* A bootloader password: with root locked, it would leave a lost administrator password no way in but the
  installer medium. The console of the hypervisor is the boundary.
* Password expiry and the lock of inactive accounts: a forced password change stops scripted administration over
  SSH, and a locked administrator account leaves no way in.
* auditd stopping the machine, or keeping every audit log, when the disk fills: a log collector that stops
  collecting is the worse outcome. The audit log rotates (5 files of 8 MB) and reaches the manager.
* The AppArmor utilities (they bring python back), AIDE (the Wazuh agent's file integrity monitoring covers the
  appliance's files), ufw and iptables (the appliance uses nftables), a remote journal (the logs go to Wazuh), a
  default umask of 027 (files the administrator creates through sudo must stay readable for the receiver where
  the tools rely on it).
* Time: with NTP servers set, chrony runs as `_chrony`; without them the clock follows the hypervisor and the
  chrony checks fail (in the measurement above).

Checks of Wazuh's policy that no configuration passes on Debian 13: both systemd-timesyncd and chrony required
(2.3.2.2), nftables chains looked for as `priority 0` (nft prints `priority filter`, 4.3.5), the pwquality module
and its settings looked for with `(d+)` instead of a digit (5.3.2.3, 5.3.3.2.x), password history looked for as
`remember` without a value (5.3.3.3.2-3) while 5.3.3.4.2 fails on any `remember`, both SHA512 and YESCRYPT
required in `login.defs` (5.4.1.4), root both locked and with a password (5.4.2.4), journald forwarding required
off (6.1.2.2) and on (6.1.3.3), the audit backlog limit looked for in every line of `/etc/default/grub`
(6.2.1.4), audit rules matched against `auditctl -l` in a form it does not print (6.2.3.2, 6.2.3.14), audit rule
files matched with a pattern that finds none (6.2.3.5, 6.2.3.19) or a rule without its `r:` (6.2.3.15-18), and
account names matched with a bracket expression the agent's regex engine lacks (7.2.1).

## Residual risks and recommendations

* An outage of the appliance can lose events: ESET does not document what it does with events it cannot deliver.
  In the tests it kept those of breaks of 2 to 22 minutes and delivered them afterwards ([ESET.md](ESET.md)); for
  longer breaks count them as lost. What ESET's side had already handed to a connection that then ended is lost as
  well, as with any Syslog over TCP, and so is what the receiver had read and not yet written to its files when the
  power fails (nothing or a few events at the usual rates, up to some thousands while events arrive faster than the
  disk takes them; [DESIGN.md](DESIGN.md), "Why files, not a socket into the agent"). Run the update window at a
  quiet time and monitor heartbeats (rule 100598 and the audit log); an HA pair shortens the break to seconds
  ([HA.md](HA.md)).
* Delivery to the manager: Wazuh has no end-to-end acknowledgement per event; the appliance derives one from the
  manager's answers to the agent's keepalives and sends again whatever is not confirmed
  ([DESIGN.md](DESIGN.md), "Delivery to the manager"). What remains:
  * Events can arrive twice: after a lost connection, a switch to another node, a crash or restart of the agent or a
    crash of the appliance, the events of the last 10 to 25 seconds before it are fed again (after an orderly
    restart none or those of the last seconds). The repeated event is identical to the first copy.
  * Confirmed means received by the manager. What happens to an event inside the manager afterwards (its analysis
    queue, the indexer) is outside the appliance's reach; the manager reports events it drops in its own log.
  * An outage longer than the retention loses the oldest events: the event store is capped by age, size and disk
    usage, and the retention says so when it deletes a file the manager had not confirmed (rules 100594, 100595).
  * The appliance's own logs are read by the agent as on any host, without the appliance's account: what the agent
    holds in memory when a connection breaks or a process ends is lost, and during an outage longer than the agent's
    send buffer (20000 messages) holds, the later lines are dropped (rule 100623). They stay in the logs on the
    appliance. Three logs are rotated by their own programs: the package log (monthly), the agent's own log (at
    midnight) and the audit log (at 8 MB). The ESET events are not affected: they are fed by the appliance.
  * A confirmation counts the manager's answers as arriving within 5 seconds of a keepalive. A manager that answers
    later, all the time, could have a checkpoint confirmed a few seconds early.
  * The delivery guard is in the path of the events: while it does not run, nothing is fed (systemd restarts it, and
    a look that hangs for two minutes too; the self-check restarts it and alerts, rule 100625). The receiver keeps
    the events on disk meanwhile.
* ESET's source addresses are shared by every tenant of the region: without a pinned tenant (`esetlog set-tenant`)
  another tenant could deliver events to the appliance. Pin your tenant once the first events have arrived. The
  same holds for ESET Cloud Office Security (one address per data center, shared by all its customers there), and
  its messages name no ESET PROTECT tenant, so the tenant filter does not cover them: another ECOS customer of
  the same data center who points its export at your address and accepts your certificate could deliver messages.
  No field of the messages names the customer reliably (looked at on real messages for version 1.5.0): a scan
  result carries `From`, `To`, `Subject`, `Sender` and `MailboxOwner` (a display name, not an address), an audit
  record the administrator's account and address. A filter by your own mail domains would not help: the scan
  result of another customer's mail to you names your domain in `To`, and a filter by `From` would drop your
  incoming mail. What stands in the way is the certificate: that customer has to paste your chain into its console
  (the appliance presents it to ESET's addresses only) and know your public address.
* The Wazuh repository key shipped with the appliance is valid until 2027-05-15. After that date apt rejects the
  repository with it (`esetlog agent-upgrade`, and a first boot that installs the agent from the repository:
  another version chosen in the installer, the build-host workflow); a renewed key comes with a new version of
  this project.
* The installer's live firewall (drop everything but loopback) is a second line only: if it cannot be loaded, the
  installer logs a warning and continues; the live system has no addresses and no network services anyway.
* The Wazuh logcollector parses the event files as root (Wazuh design); the receiver that handled the bytes first
  runs unprivileged.
* The appliance stores personal data (usernames, URLs, command lines). Apply your retention and access policies to
  the appliance and to the Wazuh indexer. On the appliance the event files are readable by root and by the
  receiver's account only (the administrator reads them through sudo), for `RETENTION_DAYS` (7 to 14). The
  appliance's disk is not encrypted: the appliance starts unattended, so a key for its disk would lie next to the
  data. Where the virtual disk, its snapshots or its backups leave your control, encrypt them where they are kept
  (the hypervisor or the storage).
* The hourly seals of the event store ([OPERATIONS.md](OPERATIONS.md), "Seals of the event store") show that an
  event file has not changed since it was sealed. They do not stop root on the appliance, who can write a file and
  its seals anew: the copy of the seals at the Wazuh manager is what shows such a change.
* `TEST_SOURCES` is a convenience for commissioning; empty it in production builds.
* Keep the Wazuh manager's agent key for the appliance unique; re-deployments under the same name require removing
  the old agent on the manager.
* Secure Boot depends on Debian's shim signature chain; if the hypervisor firmware rejects it after a CA rollover,
  deploy with Secure Boot disabled until the image is updated.
* HA pair: the two nodes are one trust zone. Over the channel a node can send the other settings and the
  certificate and ask it for a switchover or an update (each request checked as the `esetlog` command would check
  it); both hold the same server key. VRRP has no strong authentication: a machine on the LAN that sends with the
  other node's address can move the shared address (an interruption of the reception).
* ESET's products on the appliance (optional, [EDR.md](EDR.md)) give the ESET PROTECT console control over the
  appliance as root (tasks, Live Terminal); the rules report every run of a "Run command" task and every terminal
  session. With Secure Boot their kernel modules are signed with a key kept on the appliance (root only), so that
  updates need nobody: root can sign a kernel module with it. Their outbound path reaches ESET's domains only; the
  event store must be excluded from their scanning. ESET's live installer writes its own log into the event store,
  under a name with a time stamp; a receiver taken over before the installation could try to place a link there.
* HA pair: while two nodes wait for each other to pair, the key derived from the pairing password is an argument of
  `openssl` (`ps` shows it to local accounts). It is of no use once the pairing is done.
