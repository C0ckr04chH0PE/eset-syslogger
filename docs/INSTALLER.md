# Installer ISO

The installer ISO is the self-contained way to deploy the appliance on any hypervisor: boot it, answer the
wizard, reboot. Everything the installation needs is on the medium; the installer never uses the network.

## Requirements

Virtual machine:

| Item | Requirement |
|---|---|
| Firmware | UEFI (recommended; Secure Boot supported) or legacy BIOS |
| CPU / RAM | 1 vCPU, 1 GB RAM (installer and appliance) |
| Disk | one virtual disk, at least 10 GB (15 GB recommended); it is erased |
| Network | two virtual NICs: one on the WAN/DMZ segment (reachable from ESET's addresses on 6514/tcp, able to reach DNS, NTP and the chosen Debian mirror with security.debian.org on 80/443; the Wazuh agent package comes from the medium, so packages.wazuh.com is needed only for another agent version chosen in the installer, at the first start, or a later `esetlog agent-upgrade`), one on the LAN segment with the Wazuh manager |
| Media | the installer ISO attached as a CD/DVD, boot from it once |
| Console | access to the VM console (the wizard runs on tty1) |

Before you boot, have at hand: the WAN addressing (static address/prefix, gateway), the LAN address (static), the
address of the Wazuh manager, or of every node of the Wazuh cluster the appliance may report to, and the enrollment
password (`authd` must require one; the appliance does not enroll without it), the LAN-side gateway if a Wazuh node
lies outside the LAN subnet, DNS and NTP servers (defaults are offered), the public name or IP ESET will connect
to, the ESET PROTECT region of your tenant (`eu`, `de`, `us`, `ca` or `jp`) and the data center of your ESET Cloud
Office Security instance (`ca`, `de`, `eu`, `us`), whichever of the two you use (see [ESET.md](ESET.md)), the name
and password of the administrator account, optionally the SSH public key of that administrator, and a passphrase
for the root CA key.

Build host (to create the ISO): Docker, or a Debian/Ubuntu host with `live-build xorriso qemu-utils curl`.
About 1.5 GB of downloads (Debian live packages and the cloud image), 10-20 minutes.

## Build

```bash
./installer/build-iso.sh            # output: out/eset-syslogger-installer-<version>.iso (+ .sha256)
```

Without live-build on the host the script runs itself in a privileged `debian:trixie` container and runs
`scripts/validate.sh` there first; a finding stops the build. It verifies the Debian cloud image against
`SHA512SUMS` (and against `DEBIAN_IMAGE_SHA512` when set), takes the Wazuh agent package from Wazuh's repository
with apt, which verifies the repository with the key shipped in the appliance (the newest agent this release was
tested with, `installer/build.env`, or the version `WAZUH_AGENT_VERSION` names, such as
`WAZUH_AGENT_VERSION=4.12.0 ./installer/build-iso.sh` for a manager 4.12; the wizard can install another version too),
writes its version and checksum into the payload for the first boot, takes `nftables`, `libnftables1` and
`libjansson4` from the pinned Debian package snapshot with apt, which verifies them with Debian's archive key
(`appliance/nft/` on the medium, for a first start that no Debian mirror answers), packs `rootfs/` into the
appliance payload (and stops when the copy does not match a second listing of the directory: a folder shared into a
container can list a directory incompletely while its files change, so leave the source tree alone while a build
runs), writes `appliance/SHA256SUMS` and `appliance/BUILD-INFO` (version, source date, base image and its SHA-512,
package snapshot, build container, the agent version taken, the nftables packages with their versions; the pins are
in `installer/build.env`, RELEASING.md) on the medium (checked by the wizard before anything is written to disk) and
builds a BIOS+UEFI hybrid ISO with signed shim/GRUB/kernel for Secure Boot. Unknown arguments are rejected. Publish
the ISO together with its `.sha256` file.

## What the wizard asks

1. **Target disk** (erased). If it already holds an appliance, the wizard asks whether to erase it.
2. **Network**: the WAN/DMZ and the LAN interface are chosen from the list (MAC address and link state are
   shown); static address and gateway on WAN, static address on LAN (the two subnets must not overlap). Then the
   **Wazuh server**, one address per screen: the manager, or the nodes of one Wazuh cluster in the order the agent
   tries them (up to five; an empty answer ends the list; see [wazuh/README.md](../wazuh/README.md) section 3).
   The wizard works out by itself whether a node lies on the LAN subnet: only if one does not, it asks for the
   LAN-side gateway (a router on the LAN subnet) and one host route per such node is added. Then the primary and
   secondary DNS resolver (defaults 1.1.1.1 and 8.8.8.8) and NTP server (defaults are Cloudflare's; leave the
   primary empty to rely on the hypervisor clock), one address per screen. The appliance has no DHCP client: a
   fixed WAN address is what ESET's port forwarding points at. Last the **operating mode**: one appliance, or a node
   of an HA pair ([HA.md](HA.md)): node A or node B, the other node's LAN address, the shared address on the WAN
   side and the pairing password (the same on both nodes, 16+ characters). Node B skips the identity, the ESET
   services and the test sources, the update hour, the retention, the agent group, the enrollment password and the
   certificate: it takes them from node A when the two pair at their first start.
3. **Identity**: the fully qualified host name ESET connects to, optionally the public IPv4 to include in the
   certificate (needed when ESET is configured with the IP instead of the name), the time zone. Without any DNS
   name enter the bare public IPv4: the certificate then carries only that IP and the host is called
   `eset-syslogger`.
4. **ESET services**: the ESET PROTECT region (`eu`, `de`, `us`, `ca`, `jp`; the menu shows the console host of
   each), a custom list of its source addresses or networks (`a.b.c.d/nn`), or `none`; then the data center of ESET
   Cloud Office Security (`ca`, `de`, `eu`, `us`; the ECOS console names it under About) or `none`. At least one of
   the two is chosen; their source addresses are the ones allowed on 6514/tcp. Then an optional test source for
   commissioning, an address or a network (the sources of ESET PROTECT, of ECOS and of the tests are one list in the
   firewall: an entry that lies inside another one is refused, and the question repeats), the
   **Debian mirrors** (CDN or a country mirror; the first start and every update use this choice), the hour of the
   daily update window (an update of the kernel, the system libraries, the receiver or the firewall restarts the
   appliance in that window, so choose a quiet hour) and the retention in days (7 to 14). Last **ESET's products
   on this appliance** ([EDR.md](EDR.md)), recommended, not required: install them at the first start, later
   (`esetlog edr-install`; the banner reminds), or not at all (no reminder). For the first start the wizard asks
   for the download link of a Linux installer created in ESET PROTECT (Installers, Copy link) and, when the machine
   runs Secure Boot, for a password (8 to 16 letters and digits) that confirms the key of ESET's kernel modules at
   the first restart. Both are used once and deleted. Each node of an HA pair is asked on its own.
5. **Wazuh agent**: agent name (default: the short host name), agent group (a dedicated group that you create on
   the manager before the first boot, the manager's built-in `default` group, or another existing group; the
   summary and the final screen show the exact `agent_groups` command), the agent version (the one on the medium,
   or another Wazuh 4 version from 4.0.4 on for an older manager: the first start downloads it from
   packages.wazuh.com, HTTPS from the WAN side; each node of a pair is asked), the enrollment password (required, 8+
   characters; the manager's `authd` must be configured with `use_password` and the same value in
   `/var/ossec/etc/authd.pass`, in a cluster on every node given to the wizard).
6. **Administrator account**: name (default `admin`) and password (14+ characters, with a lower-case and an
   upper-case letter, a digit and another character). It is the only login; root is locked and `sudo` asks for
   this password.
7. **Administrative SSH** (optional, default No): allowed networks (the LAN subnet is offered; for a network
   outside it the wizard asks for the LAN-side gateway unless it is known already) and, optionally, the
   administrator's public key. Without a key the administrator logs in with the account password from the allowed
   networks until a key is added (`ssh-copy-id`, then `esetlog ssh-keys-only`); nothing has to be typed at the
   console. With No the SSH server stays installed but disabled; `esetlog ssh-enable` turns it on later without
   any download.
8. **Certificates**: validity of the root CA (5/10/15 years, 10 preselected) and of the server certificate
   (1/2/3 years, 2 preselected), and a passphrase (16+ characters) that encrypts the root CA key.
9. Summary, confirmation, installation (image write, configuration, seed, boot entry on UEFI), root CA
   certificate shown, reboot.

The appliance then performs its first start like the build-host workflow, with the Wazuh agent package taken
from the medium (a version chosen in the wizard comes from packages.wazuh.com); see [DEPLOYMENT.md](DEPLOYMENT.md)
section 4. What the console shows:

1. a notice "FIRST START IN PROGRESS" on the login screen for 1 to 6 minutes. Below the login prompt a status
   line shows the elapsed time and the last message of the package manager while the packages come from the
   Debian mirror (the longest part); then the steps of the first boot appear one per line (firewall, Wazuh agent,
   receiver, hardening). Nothing has to be done there and logging in is not needed; while somebody is logged in
   on that console, nothing is written to it;
2. with ESET's products chosen: their installation (several minutes; a failure leaves a warning and the banner's
   recommendation, not a failed first start). Under Secure Boot the restart that follows shows a blue screen (MOK
   manager): press a key within 10 seconds, then Enroll MOK, Continue, Yes and the password chosen in the wizard,
   then Reboot. Missed it: the appliance starts without ESET's real-time module and `esetlog edr-status` tells how
   to queue the key again;
3. one restart that the appliance performs by itself when the first start has finished;
4. the status banner on the login screen. Right after the restart it can show the receiver and the agent as
   `activating` (they are starting); the banner is replaced within a minute. The appliance is ready; the second
   boot removes the provisioning tools in the background.

Under Secure Boot every start of the appliance shows `error: prohibited by secure boot policy.` before the kernel
starts: Debian 13's boot menu asks for a GRUB module (`bli`) that its signed GRUB does not carry and may not load
from the disk, and the start goes on without it; nothing the appliance uses is missing.

A first start that fails keeps the machine up without the restart and shows FIRST BOOT FAILED on the banner
(`esetlog doctor`, `/var/log/esetlog/firstboot.log`). The first start needs the Debian mirror and the DNS servers
chosen in the wizard: it does not finish while a package the appliance needs is missing, and it installs itself what
cloud-init's package stage could not, with the Debian updates that stage brings. A first start that a restart, a
power cut or a shutdown of the host ended is marked failed at the next start: FIRST BOOT FAILED on the login screen,
and `firstboot.log` names the cause (`FAILED: a restart, a power cut or a shutdown ended the first start`). Once the
cause is fixed (for example the access to the mirror allowed on the edge), log in and run
`sudo esetlog firstboot-retry`: the first start runs again and the appliance restarts when it has finished. Every
run of the first start begins by finishing what such a cut left unfinished in dpkg (`dpkg --configure -a`); after a
cut in cloud-init's package stage the first start runs at the next start by itself.

A package whose unpacking such a cut ended stays half-installed: `dpkg --configure -a` does not finish it, and an
upgrade that needs it (a new kernel's metapackage) fails until it is installed again. The first start installs it
again from the Debian mirror, before the Debian updates (`firstboot.log`:
`packages an interrupted run left half-installed: ...`, then `installed again: ...`), and nftables again from the
installer medium when the cut came while the first start installed it from there. One whose removal such a cut ended
(systemd-timesyncd, which chrony replaces in cloud-init's package stage) is left to apt, which finishes the removal
at its next install, and is not installed again. A Wazuh agent left half-installed is removed, with the list of
Wazuh's repository that such a cut leaves behind, keeping its key, the enrollment password and the manager's CA, and
the agent's step installs it again; also when a power cut ended that removal (the key then only when dpkg had not
removed it yet: the agent enrolls again with the password). Without a mirror the first start stops as it does for
missing base packages (`ERROR: ... the packages left half-installed could not be installed again: ...`). While
another package whose unpacking such a cut ended is half-installed, apt refuses the medium's nftables too
(`WARNING: apt refuses the medium's files while packages are half-installed`): a start without a mirror after a cut
in cloud-init's package stage that came before nftables was installed then fails without the fallback ruleset, at a
point where no service listens yet, until `sudo esetlog firstboot-retry` runs once the mirror answers.

Console behaviour worth knowing:

* after the welcome screen the installer verifies the medium (SHA-256 of about 450 MB); a notice stays on the
  screen while this runs: a few seconds on a fast host, a few minutes on a slow or busy virtual DVD,
* every dialog discards keys pressed before it appeared, so hitting Enter while the installer is busy never
  answers the next question,
* the top line of the screen names the part of the wizard a question belongs to (1 to 8, as listed on the
  welcome screen) and the keys,
* Back or Esc goes back one question (earlier answers stay prefilled, the SSH choice included); at the first
  question the button is Exit and offers to power off. Answering No at the final summary opens a menu to jump
  back to a section (listed in the order of the parts, with their numbers; the questions after the chosen one
  follow again); passwords entered before are kept unless you choose to re-enter them,
* invalid input shows a message and repeats the question instead of aborting: addresses must be host addresses
  (not the network or broadcast address of their prefix), gateways must lie inside the prefix of their interface,
  the WAN and the LAN subnet must not overlap, a Wazuh node may be neither an address of the appliance nor inside
  the WAN subnet nor twice on the list, the host name must be fully qualified and not a documentation example
  (`example.com`),
* the two destructive questions ("erase the existing appliance?" and the final "Install now?") default to **No**,
  and so does the SSH question the first time it is asked (on a later pass Yes is preselected when SSH was
  enabled before); move to Yes with Tab or the arrow keys,
* the installer writes its progress lines (never secrets) to the serial console (COM1) as well, in both modes,
  which helps when the VM is driven remotely.

At the end the wizard shows the root CA certificate and asks "Reboot now?"; No powers the machine off. How the
machine finds the appliance after the reboot:

* **UEFI**: the wizard registers the installed disk in the firmware as the boot entry `eset-syslogger`, first in
  the boot order, and ejects the medium. The machine starts the appliance directly, whatever boot order the
  hypervisor gave its devices and whatever becomes of the medium. This matters on Hyper-V: a Generation 2
  VM that got its DVD drive after it was created tries the network adapters before the hard disk, each attempt
  takes about a minute, and Hyper-V resets a VM whose firmware has not started an operating system after two
  minutes. Without the boot entry such a machine restarts again and again before it ever reaches the disk.
  QEMU/KVM (Proxmox VE, libvirt) is the exception: its firmware takes the boot order from the hypervisor at every
  start and the medium is back in the drive after the reset. A virtual machine whose boot order names the DVD
  drive first therefore starts the medium again, and the boot menu of the medium starts the installed appliance
  by default after 5 seconds. Put the disk first in the boot order of the virtual machine (the default of
  Proxmox VE) or detach the medium to skip that menu.
* **UEFI firmware that takes no boot entry**: the wizard says so and leaves the medium attached; its boot menu
  finds the installed appliance and starts it by default after 5 seconds. To detach the medium later, move the
  hard disk to the top of the boot order of the virtual machine first.
* **BIOS**: the medium is ejected and the BIOS boot order decides. What the eject is worth depends on the
  hypervisor: Hyper-V empties the drive; QEMU/KVM (Proxmox VE, libvirt) opens the tray and puts the medium back
  when the machine is reset. A medium that is still there and comes before the hard disk in the boot order finds
  the installed appliance and starts it from its boot menu by default after 5 seconds, so the machine comes up
  either way. Detach the medium when convenient (`Remove-VMDvdDrive` on Hyper-V,
  `qm set <vmid> --ide2 none,media=cdrom` on Proxmox, "Connected" off on the CD/DVD drive in VMware).

To install again on the same machine, attach the medium, put the DVD drive first in the boot order (the boot
entry of the previous installation would start the disk otherwise) and choose "Install eset-syslogger" in the
boot menu of the medium within 5 seconds: the menu starts an appliance it finds on a disk by default ("Start the
installed eset-syslogger appliance"). If the installer is started on a machine that already holds an appliance,
it detects that: in interactive mode it asks whether to erase and reinstall, in unattended mode it prints a
notice and powers the machine off (no reinstall loops).

## Certificates and the CA key

The wizard generates a private root CA and the server certificate on the installer (in RAM). The root CA key is
written to the appliance **encrypted with your passphrase** (`/etc/esetlog/pki/ca.key.enc`); the plaintext key
never touches a disk. Recommendations:

* keep the passphrase in your password manager; it is needed for `esetlog cert-renew`,
* export the encrypted key and the CA certificate to offline storage (`esetlog cert-export-ca`) and, if your
  policy requires it, remove the key from the appliance (`esetlog cert-forget-ca`; `esetlog cert-import-ca` puts
  it back before a renewal and accepts only the key of this appliance's root CA),
* the CA certificate is public; paste it into the ESET PROTECT console (`esetlog show-ca` prints it with its
  SHA-256 fingerprint); ESET Cloud Office Security takes the server certificate with it (`esetlog show-chain`),
* renew the server certificate before it expires (`esetlog status` shows the date): `esetlog cert-renew`; then
  paste the new chain into ESET Cloud Office Security, if you use it.

## Unattended installation

Put an `answers.env` file on the medium (`./installer/build-iso.sh --answers my-answers.env`; the ISO is then
named `eset-syslogger-installer-<version>-unattended.iso`), or put it on a volume labelled `ESETANS` attached to
the VM. `sudo esetlog config-export` on an installed appliance writes such a file from its settings, with the
passwords left empty ([OPERATIONS.md](OPERATIONS.md), "Restoring an appliance"). It uses the variable names of the
wizard:

* required: `TARGET_DISK` (device name without `/dev/`: `sda` in most virtual machines, `vda` with a virtio block
  disk, `nvme0n1` with an NVMe disk), `WAN_IF` and `LAN_IF` (the MAC address of the interface as the hypervisor
  shows it, e.g. `00:15:5d:00:10:01`, or its name in the live system; the names depend on the hypervisor: `eth0` and
  `eth1` on Hyper-V, names like `ens3` or `enp1s0` on others, so the MAC address is the form that needs no look at
  the live system), `WAN_ADDR`, `WAN_GW`, `LAN_ADDR`, `WAZUH_MANAGER` (one address, or the nodes of one Wazuh
  cluster separated by spaces or commas in the order the agent tries them, at most five), `DNS_SERVERS` (one or two
  addresses), `FQDN`, `ESET_REGION` (`eu`, `de`, `us`, `ca`, `jp`, or `none` when only ESET Cloud Office Security
  sends) or `ESET_SYSLOG_SOURCES` (IPv4 addresses or networks `a.b.c.d/nn`, prefix 8 to 32, separated by spaces,
  as `esetlog set-sources` takes them), `WAZUH_ENROLL_PASSWORD` (8+ characters), `ADMIN_PASSWORD` (14+, with a
  lower-case and an upper-case letter, a digit and another character), `CA_PASSPHRASE` (16+);
* optional, ESET Cloud Office Security: `ECOS_REGION` (`ca`, `de`, `eu`, `us`; default `none`); one of
  `ESET_REGION` and `ECOS_REGION` at least names a region;
* optional, HA pair ([HA.md](HA.md)): `HA_MODE` (`single` by default, `a` or `b`), then required `HA_PEER` (the
  other node's LAN address), `HA_VIP` (the shared address with the prefix of the WAN subnet) and
  `HA_PAIR_PASSWORD` (16+, the same on both nodes); optional `HA_PORT` (6515), `HA_VRID` (65), `HA_PREFER` (`a` or
  `b`). For node B the identity, the ESET services, `WAZUH_ENROLL_PASSWORD` and `CA_PASSPHRASE` are not required
  (they come from node A);
* optional, ESET's products on this appliance ([EDR.md](EDR.md)): `EDR_INSTALL_LINK` (the download link of a Linux
  installer from ESET PROTECT: installed at the first start), `EDR_MOK_PASSWORD` (8 to 16 letters and digits: the
  password for the blue screen at the first restart under Secure Boot; without it the first start shows one on the
  console), `EDR_RECOMMEND` (`yes`; `no` when ESET's products are not wanted on this appliance: no reminder);
* required in one case: `LAN_GW`, an address on the LAN subnet, when a Wazuh node or an SSH source lies outside
  the LAN subnet (otherwise leave it out);
* optional, with their defaults: `NTP_SERVERS` (none: hypervisor clock), `CERT_IP_SAN` (none), `TIMEZONE` (`UTC`),
  `TEST_SOURCES` (none; addresses or networks as in `ESET_SYSLOG_SOURCES`, as `esetlog set-test-sources` takes
  them), `DEBIAN_MIRROR` (`cdn`; or `fr`, `de`, `pl`, `uk`, `us`), `UPDATE_HOUR` (4),
  `RETENTION_DAYS` (7), `WAZUH_AGENT_NAME` (the short host name), `WAZUH_AGENT_GROUP` (`eset-syslogger`),
  `WAZUH_AGENT_VERSION` (empty: the agent on the medium; another version from 4.0.4 on, such as 4.9.2, is
  downloaded from packages.wazuh.com at the first start),
  `ADMIN_USER` (`admin`), `SSH_ALLOWED_FROM` (none: SSH off), `SSH_ADMIN_PUBKEY` (the key belongs to the
  administrator account; `SSH_ALLOWED_FROM` without a key means password login until a key is added), `CA_YEARS`
  (5, 10 or 15; default 10), `CERT_YEARS` (1, 2 or 3; default 2);
* optional, not asked by the wizard (its summary shows what applies): `AUTO_REBOOT` (`yes`; with `no` the appliance
  never restarts by itself after an update: `esetlog doctor`, the banner and `/var/log/esetlog/update.log` show
  that a restart is due, restart at a time of your choice), `EVENTS_MAX_MB` (4096) and `DISK_HIGHWATER` (80, a
  percentage from 50 to 95): above either the oldest event files are deleted before their retention ends,
  `ESET_TENANT_ID` (none; the ESET PROTECT tenants the receiver accepts, up to eight separated by spaces, as
  `esetlog set-tenant` sets them later).

Every value is validated like the wizard's input (addresses, prefixes, gateways inside their prefix, password
lengths, names, no entry of the ESET PROTECT, ECOS and test sources inside another one); a missing or invalid value
stops the installation with a message on the console instead of opening a dialog. The installation starts after a
10-second countdown and the machine reboots when finished. An ISO built with an answers file contains its
passwords: do not publish it, treat it like the seed ISO of the build-host workflow and destroy it after use. The
same holds for an answers volume: when it sits in a virtual DVD drive of its own, the installer ejects it before the
reboot; remove the drive or the image afterwards.

## Hardening of the installer itself

* The live system runs no network service, takes no address on any interface (`nonetworking`, DHCP clients
  masked) and loads a firewall that drops everything but loopback; the installation is fully offline.
* Media integrity is verified (SHA-256 of the appliance image, payload, the Wazuh agent package, the nftables
  packages and build information) before the disk is touched; an existing appliance on the target disk is probed
  read-only, without a journal replay.
* The first boot of the installed appliance: cloud-init masks the image's SSH server first; its package stage (base
  packages from the chosen Debian mirror) runs before the appliance's firewall is loaded, with no inbound service
  listening; the first-boot script then loads the firewall before it contacts the network (base packages the package
  stage could not install, because no mirror answered, and packages whose unpacking a power cut or a restart ended it
  installs first: nftables, which the fallback ruleset needs, from the medium without a download, the others under
  the same conditions as that stage), installs the Wazuh agent from the medium (checked against the checksum the
  build wrote into the payload, no download; a version chosen in the wizard comes from packages.wazuh.com, verified
  with the shipped key), does not finish while a package the appliance needs is missing, and fails closed: an error
  leaves the appliance up with its firewall loaded (or, when the error came before that, a fallback ruleset that
  drops all inbound traffic except loopback and replies, which a restart loads again until `esetlog firstboot-retry`
  has loaded the firewall), no reboot and a FIRST BOOT FAILED line on the banner (`esetlog doctor`,
  `/var/log/esetlog/firstboot.log`). A first start that a restart, a power cut or a shutdown ended leaves no marker
  of its own: cloud-init's `bootcmd` marks it failed at the next start (FIRST BOOT FAILED on the banner, no restart).
* No login is possible on the live system except the wizard on tty1 (root account locked, no SSH).
* Secrets (passphrase, passwords) are never logged; the CA key exists in plaintext only in RAM.
* The live kernel boots with the same memory hardening parameters as the appliance and the boot chain is signed
  for Secure Boot.
