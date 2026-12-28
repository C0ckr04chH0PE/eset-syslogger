# eset-syslogger

eset-syslogger is a Debian 13 virtual appliance that receives the syslog export of ESET PROTECT and ESET Cloud
Office Security over TLS and passes it on to Wazuh. ESET connects to it from the internet on one network interface,
and a Wazuh agent on the appliance sends the events to your Wazuh manager on the other. The events are also kept on
disk for 7 to 14 days, so they wait there while the manager is down and are delivered when it is back.

## How it works

ESET sends to port 6514 (TLS, RFC 5425). The receiver is rsyslog, running as an unprivileged user, and it writes
every message as one JSON line into an hourly file under `/var/log/eset`. The appliance feeds those events to the
Wazuh agent in doses, and the agent sends them to one manager or to the nodes of a cluster (up to five). The
`wazuh/` directory has the rules for the manager.

The Wazuh agent gets no acknowledgement for single events. The appliance works out what the manager has received
from the manager's answers to the agent's keepalives, and after anything that may have lost events (a lost
connection, a crash or restart of the agent, a dropped message, a power loss) it feeds again from that point. It
relies on nothing of a particular agent version: any Wazuh 4 agent works, whichever way it was installed
([docs/DESIGN.md](docs/DESIGN.md#agent-versions)). Delivery is therefore at least once: an event
can arrive twice, and none is lost between the appliance and the manager as long as the assumptions in
[docs/DESIGN.md](docs/DESIGN.md#delivery-to-the-manager) hold (among them, the manager answers a keepalive within five
seconds). A confirmation means that the manager has received an event, not that the indexer has stored it. On the
manager side an optional ingest pipeline keeps one
document per event in the indexer, and the rules do not mail a copy that reaches the manager within 15 minutes of
the first.

### Compared with ESET's own Wazuh integration

ESET publishes an integration of its own ([ESET Connect: Wazuh](https://help.eset.com/eset_connect/en-US/wazuh.html)):
it pulls the events from ESET's public API with an ESET Connect API user, at an interval you set, and writes them
into a log file on the Wazuh side. eset-syslogger takes the other way ESET offers, the syslog export that ESET
PROTECT and ESET Cloud Office Security push over TLS as the events happen, and adds what the export lacks on its own:
the events wait on disk while the manager is away and are fed again after a failure until the manager has confirmed
them, two appliances can share one address, and the Wazuh rules here are written for ESET's JSON events (the stock
ESET rules of Wazuh expect another format, [wazuh/README.md](wazuh/README.md)). If polling the API is enough for
you, ESET's integration needs no appliance.

## Getting started

Step by step with screenshots: [one Wazuh manager, one appliance](docs/INSTALL-SINGLE.md), or
[a Wazuh cluster of two nodes, an HA pair of two appliances](docs/INSTALL-HA.md). In short:

1. Download the installer ISO with `SHA256SUMS` and `SHA256SUMS.asc` from the
   [releases page](https://github.com/C0ckr04chH0PE/eset-syslogger/releases/latest) and verify it
   ([Verifying a download](#verifying-a-download)), or build it with `./installer/build-iso.sh` (needs Docker or a
   Debian host with live-build).
2. Create a virtual machine: UEFI or BIOS, 1 vCPU, 1 GB RAM, a 15 GB disk and two network adapters, one for the
   internet side (WAN or DMZ) and one for the LAN where Wazuh is. With ESET's own products on the appliance give it
   2 vCPU, 4 GB RAM and 20 GB. Boot it from the ISO. Notes per hypervisor: [deploy/README.md](deploy/README.md).
3. Answer the wizard on the console: disk, addresses, Wazuh manager or cluster nodes, DNS and NTP, host name, the
   ESET PROTECT region and the ECOS data center, retention, the Wazuh agent name and enrollment password, the
   administrator account, SSH (off by default) and the passphrase of the appliance's CA. The installation runs
   offline; the first start takes a few minutes and restarts the machine once.
   [docs/INSTALLER.md](docs/INSTALLER.md) has the details and the answers file for unattended installs.
4. On the Wazuh manager (the agent's version or newer): turn on the enrollment password, create the agent group
   and install the rules from `wazuh/`. The appliance's agent enrolls by itself once the manager answers.
   [wazuh/README.md](wazuh/README.md) explains it, also for a cluster.
5. In the ESET consoles, point the syslog export at the appliance: port 6514, JSON, the root CA that
   `esetlog show-ca` prints (ESET Cloud Office Security: the chain that `esetlog show-chain` prints).
   [docs/ESET.md](docs/ESET.md) lists the settings for both products.
6. Log in on the console as the administrator and run `esetlog doctor` and `esetlog status`. When the first events
   have arrived, pin your ESET tenant with `esetlog set-tenant` (ESET's source addresses are shared by all tenants
   of a region) and keep a copy of the encrypted CA key (`esetlog cert-export-ca`).

<details>
<summary>What the installer looks like</summary>

![summary of the installer](docs/img/install/single/041-summary.png)
</details>

The build-host workflow is the alternative to the ISO: `./build.sh` renders a cloud-init seed from `config.env`
next to the Debian cloud image ([docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)).

## Verifying a download

`SHA256SUMS` lists the checksums of the files of a release, and `SHA256SUMS.asc` is its signature, made by
C0ckr04ch with one of the two keys that the appliances also trust for upgrade packages ([RELEASING.md](RELEASING.md)):

| Key | Fingerprint |
|---|---|
| A | `77CA FE86 C8E2 B425 E90E  30A0 6C35 2EDF D7DE 9065` |
| B | `4650 757F 4A19 E876 72DD  1AB6 A3EC 3081 311F DCAF` |

Both keys are in [release-key.pgp](rootfs/usr/local/lib/esetlog/release-key.pgp) of this repository. With that
file next to the downloaded ones:

```
gpg --import release-key.pgp
gpg --verify SHA256SUMS.asc SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
```

`gpg --verify` has to report a good signature by one of these fingerprints; its warning that the key is not
certified with a trusted signature is expected. On Windows, Gpg4win provides `gpg`, and
`Get-FileHash <file> -Algorithm SHA256` gives the checksum to compare with `SHA256SUMS`.

## What it does

* Forwards everything ESET sends: JSON, CEF and LEEF, the RFC 5424 and the BSD envelope, heartbeats, and events
  ESET cut at 8000 characters. Nothing is held back, except messages of another ESET PROTECT tenant once you pin
  yours.
* Keeps hourly files in UTC, compresses a file a day after the manager confirmed all of it, and deletes files after
  7 to 14 days or when a size or disk limit is reached.
* Bridges manager outages and the switch to another node of a cluster on disk, and forwards its own logs too
  (system log, logins and sudo, the audit log, firewall drops, package changes, the update window).
* Watches itself every 10 minutes and tells the manager when ESET goes quiet, the certificate is about to expire, a
  process is missing or the disk fills. It knows what each ESET service sends by event type, and warns when one of
  the two services or an event type that came every day falls silent while the rest still arrives.
* Seals every hourly event file (SHA-256, count, a chain) and sends the seals to the manager, so that a file changed
  later on the appliance shows (`esetlog verify-store`).
* Runs locked down: a firewall that denies by default in both directions, SSH off unless you turn it on (LAN only,
  one account), outbound traffic only to the Wazuh manager, DNS, NTP and, in a daily update window, the Debian
  mirrors, the receiver in a systemd sandbox, Secure Boot, and the CIS Debian Linux 13 settings that fit an
  appliance. In the Wazuh agent's own CIS scan 76 % of the Level 1 and 72 % of the Level 2 checks pass;
  [docs/SECURITY.md](docs/SECURITY.md) lists what is left out and why.
* Has its own certificate authority. The installer creates it and stores its key encrypted with your passphrase;
  `esetlog cert-renew` renews the server certificate.
* Can run as an HA pair: two appliances with one shared address on the WAN side, the standby node takes over within
  seconds, settings and certificate stay the same on both ([docs/HA.md](docs/HA.md)).
* Can carry ESET's own products, ESET Management Agent and ESET Server Security, installed from a download link of
  your ESET PROTECT console ([docs/EDR.md](docs/EDR.md)).

## Upgrading

Each release comes with a signed upgrade package. Copy it to the appliance (on a pair, to either node) and run
`sudo esetlog upgrade eset-syslogger-update-<version>.pgp`. The appliance checks the signature against the key built
into it, installs the new version in an update window and restarts. A pair upgrades the standby node first, then
hands the shared address over and upgrades the other one. A version that is not healthy ten minutes after its
restart is rolled back by itself; `esetlog upgrade rollback` goes back by hand. Details are in
[docs/OPERATIONS.md](docs/OPERATIONS.md), building and signing a package in [RELEASING.md](RELEASING.md).

## Requirements

* An ESET PROTECT tenant with the Syslog Forwarder integration, ESET Cloud Office Security with its syslog export,
  or both, and a fixed public IPv4 address that their data centers can reach on 6514/tcp (directly or through a
  port forward).
* A Wazuh manager 4.x that the appliance reaches on 1514 and 1515/tcp, of the appliance agent's minor version or a
  newer one: Wazuh refuses an agent of a newer minor version than the manager (a 4.14 manager takes every 4.14 agent,
  a 4.13 manager no 4.14 agent). The published ISO carries the newest agent this release was tested with (the
  release notes name it); for an older manager, choose its version in the installer (`WAZUH_AGENT_VERSION`: the
  first start downloads it, [docs/INSTALLER.md](docs/INSTALLER.md)) or later with `esetlog agent-upgrade`. Any
  Wazuh 4 agent from 4.0.4 on works; this release was tested with the agents 4.0.4 to 4.14.12 and the rules with the
  managers 4.9.2 to 4.14.12 ([docs/OPERATIONS.md](docs/OPERATIONS.md), "Delivery guard"). Wazuh 5 is not supported
  yet: this line of the appliance stays with Wazuh 4, and Wazuh 5 is planned for a separate line.
* A hypervisor for x86-64 machines. Tested on Hyper-V (generation 2 and 1) and on QEMU/KVM as used by Proxmox VE and
  libvirt; see [deploy/README.md](deploy/README.md).

## Documentation

| Document | Content |
|---|---|
| [docs/INSTALL-SINGLE.md](docs/INSTALL-SINGLE.md) | installation with screenshots: one Wazuh manager, one appliance |
| [docs/INSTALL-HA.md](docs/INSTALL-HA.md) | installation with screenshots: a Wazuh cluster, an HA pair |
| [docs/INSTALLER.md](docs/INSTALLER.md) | the installer ISO: build, wizard, answers file, CA handling |
| [docs/ESET.md](docs/ESET.md) | settings in ESET PROTECT and ESET Cloud Office Security, source addresses, what arrives |
| [wazuh/README.md](wazuh/README.md) | the manager side: rules, enrollment, clusters, event fields, one document per event |
| [docs/OPERATIONS.md](docs/OPERATIONS.md) | day to day: the `esetlog` tool, retention, updates and upgrades, troubleshooting |
| [docs/INTERNALS.md](docs/INTERNALS.md) | for changing the code: state files, services, the delivery guard, the tests |
| [docs/HA.md](docs/HA.md) | the HA pair |
| [docs/EDR.md](docs/EDR.md) | ESET's own products on the appliance |
| [docs/SECURITY.md](docs/SECURITY.md) | threat model, hardening, CIS, residual risks |
| [docs/AUDIT.md](docs/AUDIT.md) | for an audit: the controls, where each is described and how to check it, the evidence about a release |
| [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | the build-host workflow with a cloud-init seed |
| [docs/DESIGN.md](docs/DESIGN.md) | design decisions, delivery to the manager, agent versions |
| [docs/TAKEOVER.md](docs/TAKEOVER.md) | continuing the project in a fork: what it depends on, your own release keys, the dates that do not wait |

## Repository layout

| Path | Content |
|---|---|
| `installer/` | the installer wizard (`esetlog-install`), the ISO build (`build-iso.sh`), the upgrade package scripts |
| `rootfs/` | files installed on the appliance: rsyslog, the firewall and Wazuh agent templates, systemd units, the `esetlog` tools |
| `wazuh/` | manager rules, the optional indexer pipeline, the checks on the manager (`eset-syslogger-check.sh`) and their guide |
| `deploy/` | Hyper-V and Proxmox helpers, notes for other hypervisors |
| `build.sh`, `config.env.example`, `seed/`, `scripts/` | build-host workflow, offline checks (`scripts/validate.sh`), a published release built again from its tag (`scripts/rebuild-release.sh`), the lists of components (`scripts/sbom.py`), what moved on outside the repository (`scripts/check-stale.sh`), whether the workflows passed on a release commit (`scripts/release-gate.py`) |
| `tests/` | a test sender with sample events, an exposure check from outside, a smoke test on the appliance, the feed without an agent (`tests/agent-start/`), the delivery guard's decisions (`tests/decide/`), the rates and what follows from them (`tests/rates/`), what ESET sends by sender and event type (`tests/seen/`), the seals of the event store (`tests/seal/`), the tools against their golden transcripts (`tests/cli/`, `tests/ha/`), the input handling against generated and damaged input (`tests/fuzz/`), the delivery through real agents of every tested version (`tests/agent-contract/`), the appliance installed from its ISO on virtual machines and put through streams, breaks, scans and upgrades (`tests/vm/`), a sender of numbered test events and their counter (`tests/load/`) |
| `.github/workflows/` | the checks GitHub Actions runs on every push (`scripts/validate.sh` with the Wazuh rules, `tests/decide/`, `tests/rates/`, `tests/seen/`, `tests/seal/`, `tests/agent-start/`, `tests/receiver/`, `tests/cli/`, `tests/ha/`, `tests/fuzz/`), for every tested agent version (`tests/agent-contract/`), every week and before each release (`tests/vm/` on virtual machines, `scripts/check-stale.sh`) and by hand (`scripts/rebuild-release.sh`) |
| `docs/` | the documentation listed above |

## License

MIT, see [LICENSE](LICENSE).

## Third-party software

The installer ISO and the appliance it installs contain Debian packages under their own licenses (sources:
[sources.debian.org](https://sources.debian.org), [snapshot.debian.org](https://snapshot.debian.org)) and the
Wazuh agent package (GPLv2, source: [github.com/wazuh/wazuh](https://github.com/wazuh/wazuh)). ESET's products are
not part of this project: the appliance downloads them from your ESET PROTECT console when you install them.

## Trademarks

ESET, ESET PROTECT, ESET Inspect and ESET Cloud Office Security are trademarks of ESET, spol. s r.o. Wazuh is a
trademark of Wazuh, Inc. This project is independent and is not affiliated with, endorsed by or sponsored by ESET
or Wazuh.
