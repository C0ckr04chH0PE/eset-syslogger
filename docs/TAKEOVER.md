# Continuing the project

This project has one maintainer. Everything needed to build, test, sign and release it is in this repository and in
public sources; nothing runs on a server of the maintainer. This page is for whoever continues it in a fork.

## What the project depends on

| What | Where | Without the maintainer |
|---|---|---|
| the source | this repository | a fork has all of it, with its history |
| the build inputs | `installer/build.env`: the Debian cloud image, the package snapshot and the build container, pinned by checksum or digest | public (cloud.debian.org, snapshot.debian.org, Docker Hub); a pin that no longer downloads is moved on ([RELEASING.md](../RELEASING.md), "Pinned build inputs") |
| the Wazuh agent | packages.wazuh.com, verified with the repository key in `rootfs/usr/local/lib/esetlog/wazuh.gpg` | public; the key is valid until 2027-05-15, a renewed one goes into a release |
| the tests | `tests/` and the workflows in `.github/workflows`, on GitHub's runners (the machine tests need KVM, which GitHub's Linux runners have) | they run in a fork the same way; no secret is needed |
| the release keys | two OpenPGP keys, each on a smartcard of the maintainer; the appliances trust them (`release-key.pgp`) | they cannot be handed on: "Your own release keys" below |
| the distribution | the releases of this repository on GitHub | there is no update server and no package repository: appliances get upgrades as files their administrators install |

## Building a release in a fork

1. Fork the repository, or clone it and push it to a repository of your own.
2. Start from a known state: build the latest release again and compare it with its published checksums,
   `scripts/rebuild-release.sh https://github.com/<owner>/<repository> <tag>` (the workflow `rebuild` does the same
   on GitHub). The same ISO, bit for bit, shows that your build host and the pinned inputs give what was published
   ([AUDIT.md](AUDIT.md), "Rebuilds of the releases").
3. Follow [RELEASING.md](../RELEASING.md) from its first step. The scripts and workflows find the repository by
   themselves (`origin`, `GITHUB_REPOSITORY`). The scenarios `from-release` and `pair-from-release` of the workflow
   `vm` download the latest release of the repository they run in: before the first release of the fork, publish
   the files of the last release of this repository there (its signed checksums let anyone check them), or leave
   those two scenarios out of that one run.
4. Replace the links that point here: README.md, docs/INSTALL-SINGLE.md, docs/INSTALL-HA.md and the release notes.
   The namespace of the serial numbers of the component lists (`scripts/sbom.py`) may stay: it only makes them
   unique.

## Your own release keys

1. Generate two OpenPGP signing keys, best each on its own smartcard, with a revocation certificate for each, kept
   offline ([RELEASING.md](../RELEASING.md), "Release keys" and "A compromised release key").
2. Put their public parts into `rootfs/usr/local/lib/esetlog/release-key.pgp`:
   `gpg --armor --export <key A> <key B> > rootfs/usr/local/lib/esetlog/release-key.pgp`, and name their
   fingerprints in RELEASING.md and the README.
3. Appliances installed from an ISO of this repository trust its keys only and refuse a package signed with yours.
   They move to your keys in one of three ways:
   * a package signed with a key they trust carries your `release-key.pgp` (only a holder of such a key can make
     it);
   * each appliance is installed again from your ISO, its settings exported first (`esetlog config-export`;
     [OPERATIONS.md](OPERATIONS.md), "Restoring an appliance");
   * root on the appliance puts the public part of your keys into `/usr/local/lib/esetlog/release-key.pgp`, after
     checking their fingerprints against what you published, as when both keys of a release are lost
     ([RELEASING.md](../RELEASING.md), "A compromised release key").
4. Tell the administrators: a notice with your fingerprints, in the README and with the release, and which of the
   three ways you support.

## Dates that do not wait

* The Wazuh repository key in the appliances is valid until 2027-05-15. The weekly workflow `stale` turns red three
  months before; ship the renewed key from packages.wazuh.com in a release before that date
  ([RELEASING.md](../RELEASING.md), "Pinned build inputs").
* cloud.debian.org keeps dated images for some months: move the pins on with each release.
* The weekly workflow `agent-contract` tries the newest Wazuh 4 agent against the delivery guard.
