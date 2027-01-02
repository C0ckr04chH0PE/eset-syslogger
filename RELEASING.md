# Releasing

Every release ships both: a new installer ISO for new installations and a signed upgrade package for the installed
appliances. One build makes both from the same tree, with the same payload. Before publishing, both ways are tried
on virtual machines ([Tests before a release](#tests-before-a-release)): a fresh installation from the new ISO, and
an upgrade with the package of an appliance that runs the previous release. A release is built only from a commit on
`main` on which the workflows passed.

1. Set the version in `VERSION` and describe the changes in `CHANGELOG.md`.
2. Push the commit to `main` and start the workflow `vm` for it (Actions, "Run workflow", or
   `gh workflow run vm.yml --ref main`). `checks` runs on every push, `agent-contract` when the delivery code changed.
3. Wait for the gate: `scripts/release-gate.py` asks GitHub for the runs of the commit and says green only when
   `checks` and `vm` passed, and `agent-contract` when it ran (its weekly run, which tests the newest agent only,
   does not count; a run started by hand tests the newest agent too, and its result counts whole). Nothing is built
   from a commit that is not green: fix it, push, start `vm` again.
4. Build that commit on Linux, or anywhere with Docker: `./installer/build-iso.sh`. It writes
   `out/eset-syslogger-installer-<version>.iso` with the package list of its live system (`.packages`) and what
   the medium was built from (`.build-info`: the Debian image, the package snapshot, the build container, the
   Wazuh agent, the nftables packages), the list of the medium's components (`.cdx.json`, CycloneDX,
   `scripts/sbom.py`), and `out/eset-syslogger-update-<version>.tar.xz` (the upgrade package for installed
   appliances). The inputs of the build are pinned ([Pinned build inputs](#pinned-build-inputs)).
5. Sign the upgrade package: `./installer/sign-update.sh <key id>`. It writes
   `out/eset-syslogger-update-<version>.pgp` and checks it against the keys the appliances trust.
6. Try the signed files on virtual machines ([Tests before a release](#tests-before-a-release)). The run of `single`
   gives the package list of the installed appliance.
7. Sign the checksums of the release: `./installer/sign-release.sh <key id>`. When
   `out/eset-syslogger-appliance-<version>.packages` is there, it first makes the list of the appliance's
   components from it (`out/eset-syslogger-appliance-<version>.cdx.json`). It writes `out/SHA256SUMS` (the ISO,
   its `.packages`, `.build-info` and `.cdx.json` files, the package list of the installed appliance and its
   `.cdx.json`, the signed upgrade package, the files for the Wazuh manager) and its signature
   `out/SHA256SUMS.asc`, and checks the signature the same way.
8. Tag the commit `v<version>` and push the tag.
9. Publish the ISO with its `.packages`, `.build-info` and `.cdx.json` files, the package list of the installed
   appliance and its `.cdx.json` (step 7 makes it), the signed package, `wazuh/eset-syslogger-rules.xml`,
   `wazuh/eset-syslogger-dedup.sh` with `wazuh/eset-syslogger-dedup-pipeline.json`,
   `wazuh/eset-syslogger-check.sh`, `SHA256SUMS` and `SHA256SUMS.asc`.
10. Start the workflow `rebuild` for the new tag (Actions, "Run workflow"): it builds the tag again and compares
    the result with the published checksums ([Pinned build inputs](#pinned-build-inputs)). Add its run to the table
    in [docs/AUDIT.md](docs/AUDIT.md), "Rebuilds of the releases", with the next commit; the release notes link
    that table.

The signing scripts call `gpg`; `GPG` names another one, for example Gpg4win's from Git Bash on Windows:
`GPG="/c/Program Files/GnuPG/bin/gpg.exe" ./installer/sign-release.sh <key id>`.

## Release keys

Appliances trust the OpenPGP keys in `rootfs/usr/local/lib/esetlog/release-key.pgp`, built into the ISO. The
releases of this repository are signed by C0ckr04ch with one of two keys, each generated on its own smartcard
(Nitrokey 3), which it never leaves:

| Key | Fingerprint |
|---|---|
| A | `77CA FE86 C8E2 B425 E90E  30A0 6C35 2EDF D7DE 9065` |
| B | `4650 757F 4A19 E876 72DD  1AB6 A3EC 3081 311F DCAF` |

Either key signs, so a lost or broken smartcard does not stop upgrades: the next package, signed with the other
key, carries a `release-key.pgp` without the lost key and with a new second one. The keys do not expire: an
appliance knows only the copy built into its ISO, and a key that has expired there makes it refuse every later
package.

### A compromised release key

A release key counts as compromised when its smartcard is stolen, its PIN is known to someone else, or a package
or a `SHA256SUMS.asc` turns up that its holder did not sign. Whoever holds such a key can sign packages that every
appliance trusting it installs, so the key has to leave the appliances:

1. A security advisory on this repository (Security tab) and a notice at the top of the README name the key's
   fingerprint and the releases it signed that stay genuine, with their `SHA256SUMS`. Any other file signed with
   that key is not to be trusted, whatever date its signature carries.
2. The key's revocation certificate, made when the key was generated and kept offline, is published with the
   advisory: `gpg --import` of it makes `gpg --verify` report the key as revoked.
3. A release signed with the other key carries a `release-key.pgp` without the compromised key and with a new second
   key. An appliance that installs it no longer trusts the compromised key, also after a rollback: the trusted keys
   never go back with one (`esetlog-upgrade`; `tests/vm` checks both).
4. Administrators check which key signed the files they keep (`gpg --verify` names it), look in each appliance's
   upgrade log (`/var/log/esetlog/upgrade.log`) for a version that is not on the releases page, install the new
   release on every appliance, and install no file signed with the compromised key that the advisory does not name.

When both keys are compromised or lost, no signed package can move the appliances to new keys. Each appliance then
needs either a new installation from an ISO with the new keys ([OPERATIONS.md](docs/OPERATIONS.md), "Restoring an
appliance"), or root on it puts the public part of the new keys into `/usr/local/lib/esetlog/release-key.pgp`,
after checking their fingerprints against the advisory.

To use your own key, export its public part (one or more keys) before you build the ISO:

```
gpg --armor --export <key id> [<key id>] > rootfs/usr/local/lib/esetlog/release-key.pgp
```

`scripts/validate.sh`, which every build runs, fails when a key in the file is a test key (`TEST` in one of its user
IDs), unless the build is marked as a test build (`ESETLOG_TEST_BUILD=1`). `scripts/validate.sh --release-key <file>`
runs that check on one file; the `checks` workflow uses it to show that a test key put behind the release keys is
refused. Appliances installed from an ISO with one key cannot verify packages signed with another; to change the keys
of installed appliances, ship the new file in a package signed with a key they trust.

## Pinned build inputs

`installer/build.env` pins what a build takes from outside the repository, so that two builds of the same tree use
the same inputs and an input that changed stops the build instead of slipping in:

| Setting | What it pins |
|---|---|
| `DEBIAN_IMAGE_URL`, `DEBIAN_IMAGE_SHA512` | the Debian cloud image that becomes the appliance disk: a dated build and its checksum |
| `DEBIAN_SNAPSHOT` | the time on snapshot.debian.org whose packages the build tools, the live system and the nftables packages on the medium come from (`ESETLOG_MEDIUM_PACKAGES` in `rootfs/usr/local/lib/esetlog/packages.sh`: nftables and the two libraries it needs that the Debian image lacks, for a first start that no Debian mirror answers) |
| `BUILD_IMAGE` | the container the build runs in, by digest |
| `WAZUH_AGENT_VERSION` | the Wazuh agent on the medium: the newest version this release was tested with (the published ISOs; `scripts/validate.sh` checks that it is the last of `ESETLOG_AGENT_TESTED`), another version, or `latest` (the newest Wazuh 4 agent of the repository when the build runs); the build names the version it took in `BUILD-INFO` and its last line, and the release notes name it |

`SOURCE_DATE_EPOCH` (default: the snapshot time) dates every file the build writes into its archives and onto the
medium. With these pins, two builds of the same tree give the same ISO, package list and upgrade package, bit for
bit: a release can be built again from its tag, with `WAZUH_AGENT_VERSION` set to the agent version it names (in
its `.build-info` file; the releases before 1.2.0 in their notes), and compared with its `SHA256SUMS`. The host
does not matter: the build sets the modes and the owner of everything it packs, and the same tree came out the same
through a shared folder of Docker Desktop on Windows (every file executable, owned by root) and from a Linux file
system with plain modes and another owner. `scripts/rebuild-release.sh <repository> <tag>` does all of it: it
clones the tag, checks the signature of the release's checksums, builds with the tag's pins and the agent the
release names only (the build variables the shell may export are left out: `SOURCE_DATE_EPOCH` as nix-shell sets
it, the pins of `installer/build.env`, `ESETLOG_VERSION`, `UPDATE_ONLY`, `UPDATE_MIN_FROM`, `ESETLOG_TEST_BUILD`),
and compares the ISO, the package list and the content of the signed upgrade package (1.1.1 came out the same that
way); the workflow `rebuild` runs it on GitHub, in this repository or in a fork. The releases before 1.2.0 were
built through such a shared folder and their media kept some of its modes: for their tags the script makes every
file of its clone executable before it builds. On a host whose AppArmor confines `/usr/sbin/rsyslogd` (Ubuntu
with rsyslog), that profile also binds the program at this path in the privileged build container, and the
validation of the tags up to v1.2.0 then fails at `rsyslogd -N1`: unload the profile first
(`sudo apparmor_parser -R /etc/apparmor.d/usr.sbin.rsyslogd`), as the workflows do. The packages the appliance
installs at its first start come from the mirror chosen in the wizard, at that time: they are current security
updates, not part of the build. Only the nftables packages on the medium are from the snapshot: the first start
installs them when cloud-init's package stage could not install nftables, so that its fallback ruleset loads
([INSTALLER.md](docs/INSTALLER.md), "Hardening of the installer itself"); the Debian upgrade of the first start once
a mirror answers (or else the first update window) brings their current versions. A value set in the environment wins
over the file (not in `scripts/rebuild-release.sh`); `DEBIAN_SNAPSHOT=none` builds from the current packages of
deb.debian.org.

To move the pins on for a release: the newest dated directory under `https://cloud.debian.org/images/cloud/trixie/`
with the `SHA512SUMS` line of `debian-13-generic-amd64-<date>.qcow2`, a snapshot time that lies in the past,
and the digest `docker pull debian:trixie` prints. cloud.debian.org keeps dated images for some months, so an old
pin can stop working; the build then says so. The nftables packages of the snapshot must fit the libraries of the
image, so move the two together, with a snapshot time close to the image's date (the `firstboot` scenario of
`tests/vm` fails when they do not fit).

## Tests before a release

`tests/vm/` installs the appliance from the ISO on virtual machines (QEMU with KVM, in a container; a Wazuh manager
with the rules in another one) and counts every test event at the manager. The release keys sign releases only, so
the tests run on a test build of the same tree whose appliances trust a key made for the run:

```
tests/vm/build.sh <directory>                  # the ISO and upgrade packages, signed with a throwaway key
tests/vm/run.sh single <directory>             # installation, streams, restart, power cut, port scan, upgrade, rollback
VARIANT=pve-bios tests/vm/run.sh single <directory>
tests/vm/run.sh pair <directory>               # an HA pair: pairing, power cut of the active node, upgrade of the pair
tests/vm/run.sh store <directory>              # a full event store while the manager is away
VARIANT=pve-bios tests/vm/run.sh firstboot <directory>   # the first start without the mirrors, run again; power cuts
tests/vm/run.sh agent-choice <directory>       # other Wazuh agent versions at the installation, esetlog agent-upgrade
tests/vm/run.sh restore <directory>            # an appliance installed again from its exported settings
PREVIOUS=<ISO of the last release> tests/vm/run.sh from-release <directory>        # the upgrade from the last release
PREVIOUS=<ISO of the last release> tests/vm/run.sh pair-from-release <directory>   # the same for an HA pair
```

Each run ends with `passed` or the checks that failed, and leaves its logs in a directory it names. `firstboot` and
`agent-choice` check a first start that fails: no restart (the hypervisor's events), FIRST BOOT FAILED and the remedy
on the banner (read through the serial port from a login on the console), and in `firstboot` the fallback ruleset (no
answer to a ping, 22 and 6514/tcp filtered from both networks), also after a restart (whose login screen names
nftables active), and only the resolver listening, on loopback. `firstboot` then cuts the power of two more
installations: as the first start begins the agent's step
(the next start must show FIRST BOOT FAILED on the login screen, and `esetlog firstboot-retry` typed on the console
must finish it, with one restart), and while cloud-init's package stage unpacks (the first start at the next start
must finish dpkg's interrupted run, install again what the cut left half-installed and go on, and `dpkg --audit` must
find nothing then). The screen itself is not checked: before signing, look at their screenshots of the failed first
start in the logs (the banner and a login prompt, the first start's notice gone), `first-start-cut.png` of
`firstboot` among them. The run of `single` also writes the package list of the installed appliance
(`appliance-a.packages` in its logs, the installed packages only, from 1.5.2 on): copy it to
`out/eset-syslogger-appliance-<version>.packages` before signing. GitHub Actions runs the same scenarios every week,
on request and for the release commit (workflow `vm`), the two upgrades from the latest published release.

The signed files of the release are tried the same way before they are published. A directory with the release's ISO
as `installer.iso`, its signed package as `update-this.pgp` and a file `versions` (the version on each of its two
lines) holds no test key, so `single`, `pair` and `agent-choice` install the release itself and leave the upgrades of
the appliance out (`agent-choice` still runs `esetlog agent-upgrade`), and `from-release` and `pair-from-release`
upgrade appliances of the last release with the signed package, as their administrators will.

## Upgrade packages

`installer/update-apply.sh` is the install script inside every package. It runs on the appliance after the
signature check and after the installed version was copied aside, so it is the place for migrations between
versions (new settings, renamed or removed files). `UPDATE_MIN_FROM` (default `1.0.0`) is the oldest version a
package may upgrade. A rollback puts the copied version back, except the trusted keys: a package that changes
`release-key.pgp` changes it for good (from 1.0.1 on, as the installed version makes the copy).

`./installer/build-iso.sh --update-only` builds only the package. `ESETLOG_VERSION=<version>` builds a later version
without editing `VERSION`, for trying an upgrade on a test appliance.
