# Releasing

1. Set the version in `VERSION` and describe the changes in `CHANGELOG.md`.
2. Build on Linux, or anywhere with Docker: `./installer/build-iso.sh`. It writes
   `out/eset-syslogger-installer-<version>.iso` and `out/eset-syslogger-update-<version>.tar.xz` (the upgrade
   package for installed appliances), each with a `.sha256` file.
3. Sign the upgrade package: `./installer/sign-update.sh <key id>`. It writes
   `out/eset-syslogger-update-<version>.pgp` and checks it against the keys the appliances trust.
4. Sign the checksums of the release: `./installer/sign-release.sh <key id>`. It writes `out/SHA256SUMS` (the ISO,
   the signed upgrade package, the files for the Wazuh manager) and its signature `out/SHA256SUMS.asc`, and checks
   the signature the same way.
5. Publish the ISO, the signed package, `wazuh/eset-syslogger-rules.xml`, `wazuh/eset-syslogger-dedup.sh` with
   `wazuh/eset-syslogger-dedup-pipeline.json`, `SHA256SUMS` and `SHA256SUMS.asc`.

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

To use your own key, export its public part (one or more keys) before you build the ISO:

```
gpg --armor --export <key id> [<key id>] > rootfs/usr/local/lib/esetlog/release-key.pgp
```

`scripts/validate.sh`, which every build runs, fails when the file holds a test key, unless the build is marked as a
test build (`ESETLOG_TEST_BUILD=1`). Appliances installed from an ISO with one key cannot verify packages signed
with another; to change the keys of installed appliances, ship the new file in a package signed with a key they
trust.

## Upgrade packages

`installer/update-apply.sh` is the install script inside every package. It runs on the appliance after the
signature check and after the installed version was copied aside, so it is the place for migrations between
versions (new settings, renamed or removed files). `UPDATE_MIN_FROM` (default `1.0.0`) is the oldest version a
package may upgrade.

`./installer/build-iso.sh --update-only` builds only the package. `ESETLOG_VERSION=<version>` builds a later version
without editing `VERSION`, for trying an upgrade on a test appliance.
