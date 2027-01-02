# Deployment (build-host workflow)

This document describes the workflow where the seed is generated on a build host. For the guided installer ISO
(console wizard, offline installation) see [INSTALLER.md](INSTALLER.md); sections 1, 5 and 7 below apply to both.

## 1. Plan the network

| Interface | Purpose | Traffic |
|---|---|---|
| `eth0` (WAN/DMZ) | reachable from ESET's data-center addresses on 6514/tcp, outbound DNS/NTP and Debian mirrors (update window) | inbound only from `ESET_SYSLOG_SOURCES` and `ECOS_SOURCES` (+ `TEST_SOURCES`), outbound only to `DNS_SERVERS`, `NTP_SERVERS`, resolved `APT_MIRRORS` (and packages.wazuh.com for `esetlog agent-upgrade`, and at the first boot: always in this workflow, with the installer ISO when another agent version was chosen in the wizard or the answers file) |
| `eth1` (LAN) | Wazuh manager or cluster nodes, optional administrative SSH | outbound 1514/1515 tcp to the addresses in `WAZUH_MANAGER`, inbound 22/tcp from `SSH_ALLOWED_FROM` (if enabled) |

* ESET needs a **fixed public IPv4**: either the appliance's `eth0` carries it, or an edge device forwards 6514/tcp to
  it. Restrict the sources on the edge as well (defense in depth); the appliance filters by source address anyway.
* If the edge device performs NAT, make sure it preserves the client source address (DNAT only). Otherwise the
  appliance would see the edge's address and `ESET_SYSLOG_SOURCES` must contain it instead.
* Decide what ESET gets as the destination: the FQDN (`FQDN`, DNS A record pointing to the public IP; or the bare
  public IPv4 in `FQDN` when there is no DNS name, which yields an IP-only certificate) or the bare IP
  (set `CERT_IP_SAN` so the certificate carries the IP too). ESET's backend rejects some dynamic-DNS style
  names; a regular domain name or the IP address works.
* The host clock: enable the hypervisor time synchronization, or set `NTP_SERVERS` (reachable via `eth0`).
* The first boot needs the Debian mirror (`APT_MIRRORS`) and the DNS servers through `eth0`: the base packages and
  the appliance's other packages come from there. When they do not answer, the first boot stops with FIRST BOOT
  FAILED and names the packages it could not install; allow the access and run `sudo esetlog firstboot-retry`
  (section 4). The daily update window needs the same access.

## 2. Build

```bash
cp config.env.example config.env     # edit: FQDN, WAN/LAN, WAZUH_*, ESET_SYSLOG_SOURCES and/or ECOS_SOURCES,
                                     # DNS/NTP, SSH (optional)
./build.sh --check                    # tools and configuration sanity
./build.sh                            # full build: out/
```

`config.env` is read by the shell (quote the values; comments after them are fine). `build.sh` downloads and
verifies the Debian cloud image (`SHA512SUMS`, and `DEBIAN_IMAGE_SHA512` when set; the pin is recommended because
Debian publishes no signature for the cloud image checksums), generates stable MAC addresses (saved back into
`config.env`), creates the private PKI (`pki/`), renders the cloud-init seed, converts the disk to the formats in
`OUTPUT_FORMATS` and writes `out/SHA256SUMS`. Everything it writes is private to the build user (umask 077), and
the seed's working files are deleted once `out/seed.iso` exists. Keep `config.env`, `pki/` and `out/seed.iso` out
of version control and out of reach: the seed contains the TLS private key, the enrollment password and the
administrator password hash. Move `pki/ca/ca.key` offline.

The appliance configuration is `config.env` without the build-only values and the administrator password;
`CERT_DAYS` and `CERT_IP_SAN` stay in it. The first boot installs the Wazuh agent from Wazuh's repository: the
version `WAZUH_AGENT_VERSION` names (in the environment of `build.sh`, for example 4.12.0 for a manager 4.12), or
the newest Wazuh 4 agent without it; a `WAZUH_VERSION` in `config.env` has no effect. `config.env.example`
ships without SSH (`SSH_ALLOWED_FROM` empty).

`./build.sh --seed-only` rebuilds only the server certificate (under the existing root CA in `pki/ca/`) and the
seed; the disk image does not depend on the configuration.

## 3. Create the VM

See [deploy/README.md](../deploy/README.md). Hyper-V:

```powershell
.\deploy\hyperv\Deploy-HyperV.ps1 -WanSwitch "DMZ" -LanSwitch "LAN" -Start
```

Proxmox: copy `out/` to the host and run `deploy/proxmox/deploy-proxmox.sh <vmid> <storage> <wan-bridge> <lan-bridge>`
(the disk is imported with `import-from`, which works on every storage type; a failed run removes the half-created
VM and its seed copy again).

## 4. First boot

1. cloud-init applies the network configuration (interfaces matched by MAC), stops and masks the image's SSH server,
   installs the base packages from the configured Debian mirror, `APT_MIRRORS` (before the firewall is loaded, with
   no inbound service listening), unpacks the appliance payload and runs `esetlog-firstboot`: firewall first (only
   what the package stage could not install and what a power cut or a restart left half-installed while dpkg unpacked
   it come before it, under the same conditions), then the Wazuh agent (from packages.wazuh.com, verified by apt with
   the repository key shipped in the appliance; the installer ISO carries the package instead), rsyslog, hardening,
   timers; then it reboots. It does not finish while a package the appliance needs is missing: base packages that the
   package stage could not install (no mirror answered) it installs itself, with the Debian updates of that stage,
   and a failure leaves a FIRST BOOT FAILED line on the banner and no reboot; so does a first boot that a restart, a
   power cut or a shutdown ended, from the next boot on. Once the cause is fixed, `sudo esetlog firstboot-retry` runs
   it again (as every run of the first boot, it first finishes what such a cut left unfinished in dpkg and installs
   again what it left half-installed while dpkg unpacked it) and restarts the appliance when it has finished.
2. On the second boot `esetlog-trim` removes cloud-init, netplan and python (unless a protected package depends on
   them) and the appliance settles. Total time: 2-6 minutes depending on the mirror speed (an appliance installed
   from the ISO shows a notice and its progress on the console meanwhile, see [INSTALLER.md](INSTALLER.md)).
3. The console login screen shows the status banner. Log in as the administrator (`ADMIN_USER`, the build
   password; root is locked) and run `esetlog status` and `esetlog doctor`.
4. Detach and delete the seed ISO.

Expected state: `rsyslog`, `wazuh-agent`, `nftables` active; listener on 6514; agent `connected`; current hour file
present, and the agent reads the feed (`esetlog doctor`: "the Wazuh agent reads the feed file"). Until the manager
(with several nodes: any of them) answers, nothing is fed and the events wait on disk.

## 5. Verify from both sides

* From an allowed address (`TEST_SOURCES`): `tests/send-test-event.sh <appliance> 6514 out/ca.pem <FQDN>` produces two
  `Threat_Event` alerts (rule 100516, the EICAR test file) on the manager, one HEARTBEAT line in
  `/var/log/esetlog/heartbeat.log`. With a CA file it verifies the chain and the name (the `<FQDN>` argument, an IPv4
  address included) the way ESET does, and it exits non-zero when the connection or the verification fails.
* From the internet: `tests/public-check.sh <public-ip>` must show no ping replies, no TCP connections on
  6514/22/80/443/1514/1515; it exits 1 when a node got a reply or a check did not complete. It sends the address to
  check-host.net and Shodan InternetDB.
* ESET: configure the Syslog Forwarder ([ESET.md](ESET.md)), click **Test Log**, watch `esetlog status`
  (last HEARTBEAT, last event) and the manager's alerts.

## 6. Reconfigure or renew

* New identity or certificate: change `FQDN`, `CERT_IP_SAN` or `CERT_DAYS` in `config.env` as needed, run
  `./build.sh --seed-only`, attach the new `out/seed.iso` to the VM, run `esetlog seed-apply` on the console, then
  detach the ISO. `seed-apply` takes over only `FQDN`, `CERT_IP_SAN`, `CERT_DAYS` and the TLS certificate, key and
  CA (the host name follows `FQDN`), restarts rsyslog and checks a local TLS handshake; every other setting of the
  appliance stays as it is.
* Certificate renewal: the same procedure (the CA stays, ESET keeps trusting it). Renew before `CERT_DAYS` expires;
  `esetlog status` and the banner show the expiry date.
* Everything else is changed on the appliance with the `esetlog` commands ([OPERATIONS.md](OPERATIONS.md)):
  `set-region`, `set-ecos-region`, `set-sources`, `set-test-sources`, `set-tenant`, `set-wazuh`, `set-agent-name`,
  `set-retention`, `set-dns`, `set-ntp`, `ssh-enable`, `ssh-keys-only`, `ssh-disable`. Network addressing has no
  command: redeploy, or edit the files in `/etc/systemd/network/` together with the same values in
  `/etc/esetlog/config`, then run `esetlog fw-reload` and reboot.
* Rebuilding a fresh appliance under the same Wazuh agent name: remove the old agent on the manager first
  (`manage_agents -r <id>`).

An HA pair ([HA.md](HA.md)) is set up with the installer ISO, or with `esetlog ha enable` on two appliances of
this workflow once they run.

## 7. Sizing

An event is 0.5-7 KB. With compression after one day, 7 days of 20 000 events/day use well under 1 GB. The default
15 GB disk leaves ample room for the OS, the Wazuh agent and the queues. Memory: 1 GB is sufficient; CPU: 1 vCPU.
That size carries a steady flow of up to about 400 events a second (35 million a day) and takes bursts far above it;
the delivery guard's dose sets that rate, not the machine: twice the processors and memory do not raise it (below).

Measured on version 1.3.0, with doses of 500 events (the default since 1.3.0) and of 1000 (the first and the
second value of a cell), in a virtual machine with 1 vCPU and 1 GB (KVM, a disk whose synced write takes about
4 ms, events of 500 bytes over TLS, a Wazuh 4.14 manager), every event counted at the manager. In no row was an
event lost or delivered twice:

| Events sent | Taken by the receiver | Processor in use | Waiting to be fed, at most | Last event confirmed |
|---|---|---|---|---|
| 250 a second for 30 minutes | as sent | 18 % / 19 % | 343 KB / 259 KB | 23 s / 23 s after it was sent |
| 500 a second for 5 minutes | as sent | 28 % / 31 % | 7.2 MB / 207 KB | 61 s / 23 s |
| 1000 a second for 5 minutes | as sent | 34 % / 41 % | 68 MB / 16 MB | 6.3 minutes / 62 s |
| a million at once, the manager away | 2495 / 2468 a second | 23 % / 24 % | 421 MB / 417 MB | 37 / 20 minutes after the manager was back |

Measured on version 1.2.0, with doses of 250 events (the default before 1.3.0), in virtual machines with 1 vCPU and
1 GB and with 2 vCPU and 2 GB (the first and the second value of a cell), the same way. In no row was an event lost
or delivered twice:

| Events sent | Taken by the receiver | Processor in use | Waiting to be fed, at most | Last event confirmed |
|---|---|---|---|---|
| 10 a second for 30 minutes | as sent | 11 % / 6 % | 18 KB / 4 KB | 29 s / 22 s after it was sent |
| 100 a second for 30 minutes | as sent | 19 % / 10 % | 82 KB / 84 KB | 12 s / 23 s |
| 250 a second for 30 minutes | as sent | 26 % / 14 % | 25 MB / 18 MB | 5 / 3.5 minutes |
| 500 a second for 5 minutes | as sent | 31 % / 17 % | 35 MB / 34 MB | 7 / 6 minutes |
| 1000 a second for 5 minutes | 970 / 1000 a second | 25 % / 19 % | 95 MB / 97 MB | 17 / 17 minutes |
| 100 a second of 7 KB each for 10 minutes | as sent | 23 % / 17 % | 24 MB / 2.5 MB | 65 s / 23 s |
| a million at once, the manager away | 1700 / 2150 a second | 18 % / 13 % | 417 MB / 417 MB | 74 / 72 minutes after the manager was back |

The last column is the time until the appliance had the manager's confirmation for the last event (`esetlog status`
shows nothing unconfirmed); the events themselves are at the manager earlier.

An outage of the manager of 30 minutes under 50 events a second (90 000 events waited), measured on version 1.3.0
with doses of 250, 500 and 1000: the backlog was fed 8.6, 4 and 2.1 minutes after the manager came back, and 802,
910 and 1447 events arrived twice (those fed again from the last confirmed position). Larger doses catch up faster
and deliver more events twice after a failure.

A day without the manager, measured on version 1.2.0 with doses of 250 and 1 vCPU and 1 GB: 5 events a second of about
300 bytes went on for 24 hours while the manager was away, and about 432 000 events waited on the disk (115 MB in 25
hourly files). The agent was connected again 10 s after the manager came back, the backlog was fed within 32 minutes
while the stream went on, and all 436 500 events sent reached the manager. 91 of them arrived twice: those fed in the
last 18 seconds before the manager went away, fed again from the last confirmed position
([OPERATIONS.md](OPERATIONS.md), "Delivery to the manager").

The receiver is not what limits the flow: it wrote 1700 to 2500 events a second to this disk with 1 vCPU (2150 with 2
vCPU), and at most 3531 events waited in its memory (from about 3500 on it slows the sender down). The limit is the
feed to the Wazuh agent: a dose of at most 500 events and 1 MiB (250 events before 1.3.0), the next once the agent has
read the last one, about 420 events a second in these measurements (about 220 with doses of 250, with either machine
size), well within the agent's send rate of 1000 a second, so the agent drops nothing. What arrives faster waits in
the event files, on the disk, and is delivered in order: a backlog drains at about 25 000 events a minute, so a day of
20 000 events is caught up within a minute and a million events in about 37 minutes. A flow that stays above 400
events a second does not catch up until it drops. Doses of 1000 feed about 845 events a second, but bring the agent
close to its send rate and deliver more events twice after a failure (above).

Memory: the least available in any row was 540 MB of the 1 GB (1540 MB of the 2 GB); larger doses did not change it
(579 MB with doses of 500 and of 1000). A backlog waits on the disk, not in memory.

Disk: an event takes about its own size in the event files (430 bytes for an event of 500 bytes). Files older than a
day are compressed once they are delivered, files older than `RETENTION_DAYS` are deleted, and two limits end the
keeping earlier: `EVENTS_MAX_MB` (4096 MB of event files) and `DISK_HIGHWATER` (80 % of the disk). Above either the
oldest files go first, with a warning in Wazuh when they held events the manager had not confirmed (rules 100594 and
100595). For an outage of the manager that means: its events must fit below those limits. 4096 MB hold about ten
million events of 500 bytes, more than a day at 100 events a second; for more, give the VM a larger disk and raise
`EVENTS_MAX_MB` ([OPERATIONS.md](OPERATIONS.md), "Retention" and "Certificate renewal and configuration changes").
