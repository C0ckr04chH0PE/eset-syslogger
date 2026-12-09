# ESET's products on the appliance

The appliance can run ESET's own products: the ESET Management Agent (the appliance appears in ESET PROTECT), ESET
Server Security for Linux (malware protection) and the ESET Inspect Connector (EDR), when the installer created in
the console includes it. This is recommended, not required: the status banner says when they are missing, and the recommendation can
be switched off when it was decided against.

| Component | Debian 13 | Notes |
|---|---|---|
| ESET Management Agent | yes (12.5 and later) | unit `eraagent`; logs in `/var/log/eset/RemoteAdministrator/` |
| ESET Server Security for Linux | yes (12.1.403 and later) | unit `efs`; 2 cores and 2 GB of memory; kernel modules built on the machine, signed for Secure Boot |
| ESET Inspect Connector | yes (3.2.6189 installed and ran on Debian 13 in a test; not yet in ESET's list of systems) | unit `esets_eia`, `/opt/eset/eei` |

## Sizing

With ESET's products: 2 vCPU, 4 GB of memory, a disk of 20 GB. `esetlog edr-install` refuses ESET Server Security
below 2 GB of memory and below 3 GB of free disk space (an agent-only installer installs with less).

## Installation

ESET PROTECT in the cloud has no installation from parameters: the agent needs the certificate the console issues
for your company, and the console puts it into the installers it creates. The one parameter is the installer's
download link. It is given to the wizard of the installer ISO (part 4: ESET's products are then installed at the
first start, see [INSTALLER.md](INSTALLER.md)) or to the console of an installed appliance:

1. In ESET PROTECT: Installers, create a Linux installer (ESET Management Agent with ESET Server Security for Linux),
   then **Copy link**.
2. On the appliance: `esetlog edr-install`, then paste the link when asked (a link given on the command line ends
   up in the sudo and audit logs, which go to the manager; `esetlog edr-install -` reads it from standard input,
   and `--yes` answers the confirmation before ESET's installer runs).
   The link of a live installer (`https://redirector.eset.systems/li-handler/?uuid=...`) leads to a program
   (`epi_lin_live_installer.bin`), which runs unattended and accepts ESET's End User License Agreement for you
   (`--accept-license`; the command asks first). Without SSH to paste into, an installer file copied to the
   appliance works as well: `esetlog edr-install /home/<admin>/<file>` (the live installer or
   `PROTECTAgentInstaller.tar.gz`).
3. HA pair: the same link on both nodes, one node after the other and the standby node first: install on the standby
   node (and restart it there, see Secure Boot below), `esetlog ha switchover` on the active node, then the same on
   the other node. Each node becomes a device of its own in the console (its own host name, machine id and agent);
   the shared address and certificate of the pair play no part in ESET PROTECT.

What `esetlog edr-install` does:

* checks memory, processors, free disk space and Secure Boot;
* opens the outbound path to ESET: a local resolver (dnsmasq on 127.0.0.2, no cache) forwards to the configured
  resolvers and adds every address it receives for ESET's domains (eset.com, eset.systems, e5.sk) to the firewall
  set `eset_out`; only those addresses are reachable, on ESET's ports (80, 443, 444, 8093, 8883 and 53535). The
  rest of the default-deny egress stays as it was;
* installs the packages ESET's installer and kernel modules need (from the Debian mirrors, opened for that run);
* downloads the installer from an ESET domain over HTTPS only (a link elsewhere is refused), shows what it is and
  runs it after confirmation; the link is not stored;
* with Secure Boot: signs ESET's kernel modules with a key of the appliance and queues the key for enrollment. Restart
  the appliance and confirm at its console within 10 seconds of the blue screen: Enroll MOK, Continue, Yes, the
  password `esetlog edr-status` shows. The key stays on the disk (root only), so that ESET Server Security signs its
  modules again after a kernel update and the update window needs nobody: anyone with root on the appliance can sign
  a kernel module with it.

## The ESET policy of the appliance

Assign the appliance (both nodes of an HA pair) to a static group of its own in ESET PROTECT with a policy that:

* **excludes** `/var/log/eset/`, `/var/lib/esetlog/` and `/var/ossec/` from scanning. This is required, not a matter
  of speed: the event files hold command lines and script fragments from alerts, and an event file the scanner moves
  to quarantine never reaches Wazuh. `esetlog doctor` and the self-check report missing exclusions (rule 100672);
* does not restart the appliance after product updates (the update window restarts it; an HA pair restarts its
  nodes in turn);
* switches Live Terminal off unless you need it, and gives the right to run tasks on this group to a narrow role
  only. The console can run commands on the appliance as root; the rules report every run of a "Run command" task
  and every terminal session (level 12, mail), also on the appliance itself;
* may switch web access protection off: the appliance browses nothing.

## What the appliance shows

| Where | What |
|---|---|
| status banner | `ESET on this appliance: NOT INSTALLED (recommended: sudo esetlog edr-install)`, or the agent, the protection and EDR each with its state, or `not installed (by decision)` |
| `esetlog edr-status`, `esetlog status` | the components, Secure Boot and the signing key, the exclusions, the outbound path |
| `esetlog doctor` | a note while nothing is installed, a failure when an installed component does not work |
| self-check and Wazuh | not installed while recommended: rule 100670 (level 3, once a day); agent or protection not working: 100671 (10); exclusions missing: 100672 (10); waiting for the signing key: 100676 (5); installation, removal, outbound path: 100673-100675 |

`esetlog edr-recommend off` records the decision against ESET's products: the banner says so and the daily
reminder stops (`on` brings it back).

## Updates and removal

ESET's detection modules update themselves (through the outbound path above), the products by tasks from the
console. When the update window installs a new kernel, it has ESET's modules built and signed for it before the
restart (`esetlog-edr kernel`). `esetlog edr-remove` removes ESET's products, closes the outbound path and the
resolver, and removes the build tools it installed (delete the device in ESET PROTECT as well).
