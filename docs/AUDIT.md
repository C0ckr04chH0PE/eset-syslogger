# For an audit

What an auditor or a security officer can check about the appliance: what is in place, where it is described, and
how to see it on a running appliance, on the Wazuh manager or in a release. Nothing here is new; the page collects
what the other documents say, by the question asked.

## Scope

One Debian 13 virtual machine with one task: it receives the syslog export of ESET PROTECT and ESET Cloud Office
Security over TLS and hands the events to a Wazuh manager through the Wazuh agent. It listens on one TCP port for
a list of source addresses, holds the events of the last 7 to 14 days, and has no credentials for any system but
its enrollment at the manager ([SECURITY.md](SECURITY.md), "Threat model").

## Evidence from a running appliance

The administrator runs these on the console or over SSH; none of them changes anything.

| Command | What it shows |
|---|---|
| `esetlog status`, `esetlog status --json` | services, agent, certificate, listener, event store, delivery, HA role; the second as one JSON object ([OPERATIONS.md](OPERATIONS.md), "The state as JSON") |
| `esetlog doctor` | the health check, a pass or fail line for every point |
| `esetlog show-config` | the configuration without secrets |
| `esetlog fw`, `esetlog fw-log` | the firewall as it is loaded, and the last packets it dropped |
| `esetlog show-cert`, `esetlog test-tls` | the certificate presented to ESET, and a handshake against the receiver |
| `esetlog version`, `esetlog upgrade status` | the installed version, the one before it, the last upgrades |
| `esetlog trace-event "<text>"` | where a given event is: written, fed to the agent, confirmed by the manager |
| `esetlog support-bundle` | all of the above and the logs in one archive, without events, keys and passwords ([OPERATIONS.md](OPERATIONS.md), "Support bundle") |

The Wazuh manager holds the same over time, without access to the appliance: the appliance's own logs (logins,
sudo, package changes, firewall drops, the delivery guard's decisions), its state every 15 minutes (rule 100627, or
100688 for a report in which the receiver did not listen and 100689 for the second of two in a row), the results of
its file integrity monitoring and of the CIS configuration assessment, and its package inventory
([wazuh/README.md](../wazuh/README.md)).

## Controls

| Area | In place | Described in | How to check |
|---|---|---|---|
| Network exposure | one inbound port (6514/tcp) for listed sources; default deny in both directions; drops logged; IPv6 off | [SECURITY.md](SECURITY.md), "Exposure" | `esetlog fw`; a port scan from an allowed and from a foreign address (the release tests do both, `tests/vm`); `tests/public-check.sh` from outside |
| Encryption in transit | TLS 1.2 or later with ECDHE and AEAD ciphers on the receiver; the agent's own encryption to the manager | [SECURITY.md](SECURITY.md), "Hardening measures" | `esetlog test-tls`, `esetlog show-cert` |
| Access | root locked; one administrator account; root rights through `sudo` with the password; SSH off unless enabled, then on the LAN side only, from listed sources, with the administrator's key (the password only until a key is added) | [SECURITY.md](SECURITY.md), "Hardening measures" | logins and every `sudo` at the manager (`/var/log/auth.log`, `/var/log/sudo.log`) |
| Least privilege | the receiver and the firewall log copier run without root in a systemd sandbox; the helpers of the event store cannot write to `/usr`, `/boot` and `/etc` | [SECURITY.md](SECURITY.md), "Hardening measures" | `systemd-analyze security rsyslog esetlog-fwlog esetlog-watchdog` |
| Baseline | CIS Debian Linux 13 Benchmark where it fits an appliance, with the checks left out named | [SECURITY.md](SECURITY.md), "CIS Debian Linux 13" | the agent's configuration assessment on the manager |
| Patching | Debian's updates every day in a window; a failed update is an alert; the Wazuh agent keeps its version until it is changed on purpose | [OPERATIONS.md](OPERATIONS.md), "Updates" | `/var/log/esetlog/update.log`, rule 100593, the package inventory on the manager |
| Software integrity | upgrades only from packages signed with the release keys; file integrity monitoring on the configuration and the code, in real time | [RELEASING.md](../RELEASING.md), "Release keys"; [SECURITY.md](SECURITY.md) | `esetlog upgrade status`; the integrity alerts on the manager |
| Logging and monitoring | the appliance's own logs and state at the manager; a self-check every 10 minutes with alerts | [wazuh/README.md](../wazuh/README.md), section 1 | rules 100590-100629 and 100650-100689 on the manager |
| Delivery | at least once: what the manager has not confirmed is sent again; during an outage the events wait on disk | [DESIGN.md](DESIGN.md), "Delivery to the manager"; [OPERATIONS.md](OPERATIONS.md), "Delivery to the manager" | `esetlog status`, `esetlog trace-event`; the state at the manager |
| Retention | event files for 7 to 14 days, capped by size and disk use; an early deletion is an alert | [OPERATIONS.md](OPERATIONS.md), "Retention" | `esetlog status`; rules 100594 and 100595 |
| Keys and secrets | the root CA's key encrypted with a passphrase; the enrollment password only in the agent's own file; the release keys on smartcards | [SECURITY.md](SECURITY.md), "Hardening measures"; [RELEASING.md](../RELEASING.md) | `esetlog show-config` shows no secret; the support bundle holds none |
| Availability | optionally two appliances as a pair with one shared address | [HA.md](HA.md) | `esetlog ha status` |
| Restore | what to keep outside the appliance and how to bring one back | [OPERATIONS.md](OPERATIONS.md), "Restoring an appliance" | |
| Vulnerabilities | private reporting; the newest release is the supported one | [SECURITY.md](SECURITY.md), "Reporting a vulnerability", "Supported versions" | |

## Evidence about a release

| Question | Evidence |
|---|---|
| Are these the published files? | `SHA256SUMS` and its signature `SHA256SUMS.asc`, made with one of the two release keys ([README.md](../README.md), "Verifying a download") |
| Do they come from the published source? | a build of the release's tag gives the same ISO, package list and upgrade package bit for bit: `scripts/rebuild-release.sh`, or the workflow `rebuild` in a fork ([RELEASING.md](../RELEASING.md), "Pinned build inputs"); the rebuild of each release: "Rebuilds of the releases" below |
| What went into the ISO? | `eset-syslogger-installer-<version>.build-info` (the Debian image with its checksum, the package snapshot, the build container, the Wazuh agent, the nftables packages on the medium with their versions) and `.packages` (the installer's live system) |
| What does an installed appliance consist of? | `eset-syslogger-appliance-<version>.packages`: the packages installed on an appliance installed from the ISO on the day of the release (an appliance takes Debian's updates every day, so a later one is newer; the manager's inventory shows the current state). The lists of 1.2.0 to 1.5.1, and the lists of components made from them (from 1.4.0 on), also name systemd-timesyncd, which every first start removes: dpkg keeps it in its records with its configuration files, and those lists took every package dpkg knew |
| How was it tested? | the release notes list the tests of the release; GitHub Actions runs the offline checks and the tools' transcripts on every push, the delivery through a real agent and manager for every tested agent version whenever the delivery code changes, and every week the appliance on virtual machines (`tests/vm`: installation, Secure Boot, streams with every event counted, restart, power cut, port scan, upgrade and rollback, HA pair, full event store, the upgrade from the latest release); from 1.2.1 on, a release is built only from a commit on which these workflows passed ([RELEASING.md](../RELEASING.md)) |
| What changed? | [CHANGELOG.md](../CHANGELOG.md) |

## Rebuilds of the releases

Each release is built again from its tag after it is published, and the result is compared with what its signed
`SHA256SUMS` names: the ISO, the package list of its live system and the content of the signed upgrade package, from
1.4.0 on also the lists of components and the files for the Wazuh manager.

| Release | Built again | Date | Result |
|---|---|---|---|
| 1.5.1 | workflow `rebuild`, [run 52509746729](https://github.com/C0ckr04chH0PE/eset-syslogger/actions/runs/52509746729) | 2026-12-29 | the same, bit for bit |
| 1.5.0 | workflow `rebuild`, [run 51007825099](https://github.com/C0ckr04chH0PE/eset-syslogger/actions/runs/51007825099) | 2026-12-22 | the same, bit for bit |
| 1.4.1 | workflow `rebuild`, [run 50747239076](https://github.com/C0ckr04chH0PE/eset-syslogger/actions/runs/50747239076) | 2026-12-21 | the same, bit for bit |
| 1.4.0 | workflow `rebuild`, [run 50587040791](https://github.com/C0ckr04chH0PE/eset-syslogger/actions/runs/50587040791) | 2026-12-20 | the same, bit for bit |
| 1.3.0 | workflow `rebuild`, [run 50335147038](https://github.com/C0ckr04chH0PE/eset-syslogger/actions/runs/50335147038) | 2026-12-18 | the same, bit for bit |
| 1.2.1 | workflow `rebuild`, [run 49713331582](https://github.com/C0ckr04chH0PE/eset-syslogger/actions/runs/49713331582) | 2026-12-16 | the same, bit for bit |
| 1.2.0 | workflow `rebuild`, [run 49267336525](https://github.com/C0ckr04chH0PE/eset-syslogger/actions/runs/49267336525); the first run, 49265516167, stopped in the validation (the runner's AppArmor profile of rsyslogd: RELEASING.md, "Pinned build inputs") | 2026-12-14 | the same, bit for bit |
| 1.1.1 | its tag built by hand on a Linux file system, as `scripts/rebuild-release.sh` does it | 2026-12-13 | the same ISO and upgrade package content |
| 1.0.0 to 1.1.0 | not built again | | |

These rebuilds run on GitHub or on the maintainer's machine. Anyone can do the same without them: the workflow
`rebuild` in a fork of this repository, or on any Linux machine with git, curl, gpg and Docker
`scripts/rebuild-release.sh https://github.com/C0ckr04chH0PE/eset-syslogger <tag>` (several gigabytes of space while
it runs; exit status 0 when everything is the same; the build variables the shell may export, `SOURCE_DATE_EPOCH`
from nix-shell among them, do not reach the build). It checks the signature of the release's checksums with the
keys in the tag's own tree and names the key that signed: compare it with the fingerprints in
[RELEASING.md](../RELEASING.md).

No provenance file in the format of SLSA is published. What such a file states is there in other forms: the source
(the tag and its commit), the inputs of the build (the `.build-info` file: the Debian image with its checksum, the
package snapshot, the build container, the Wazuh agent with its checksum, the nftables packages on the medium with
their versions), both covered by the release's signature, and the rebuilds above, which anyone can repeat, show that
the tag gives the published files. The difference: a release is built on the maintainer's machine and signed with a
key on a smartcard, not by a hosted build platform that signs what it built.

## Limits

[SECURITY.md](SECURITY.md), "Residual risks and recommendations", names what the appliance does not cover: events
ESET could not deliver during an outage of the appliance, events that can arrive twice, an outage longer than the
retention, and the shared source addresses of ESET's cloud until a tenant is pinned.
