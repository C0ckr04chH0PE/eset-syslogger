#!/usr/bin/env python3
"""sbom.py - the list of components of the installer medium or of an installed appliance, as CycloneDX 1.6 JSON

  python3 scripts/sbom.py installer <version> <installer .packages> <installer .build-info>   > <file>.cdx.json
  python3 scripts/sbom.py appliance <version> <appliance .packages> <installer .build-info>   > <file>.cdx.json

A package list has one "<name>[:<arch>]<TAB><version>" line per Debian package (the live system of the installer,
written by the build; the packages of an appliance installed from it, written by the release tests). The build-info
file of the installer gives the date of the build's sources, the Debian image the appliance is made of and the Wazuh
agent on the medium; the agent is listed once, as Wazuh's package with its hash, also when the package list of an
appliance holds it. The output depends on these files only: the same files give the same bytes (the serial number
is derived from them, the timestamp is the source date), so a rebuild of a release gives the same list.
"""
import hashlib
import json
import re
import sys
import uuid
from urllib.parse import quote

NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "https://github.com/C0ckr04chH0PE/eset-syslogger/sbom")   # never changes


def packages(path):
    out = []
    for line in open(path, encoding="utf-8"):
        line = line.rstrip("\n")
        if not line.strip():
            continue
        name, _, version = line.partition("\t")
        name, _, arch = name.partition(":")
        if not name or not version:
            raise SystemExit(f"{path}: not a line of a package list: {line!r}")
        out.append((name, arch, version))
    return sorted(set(out))


def build_info(path):
    info = {}
    for line in open(path, encoding="utf-8"):
        m = re.match(r"^([a-z0-9 ]+):\s+(.*)$", line.rstrip("\n"))
        if m:
            info[m.group(1).strip()] = m.group(2).strip()
    return info


def purl(name, arch, version):
    q = "distro=debian-13" if not arch else f"arch={quote(arch, safe='')}&distro=debian-13"
    return f"pkg:deb/debian/{quote(name, safe='')}@{quote(version, safe='')}?{q}"


def main():
    if len(sys.argv) != 5 or sys.argv[1] not in ("installer", "appliance"):
        raise SystemExit(__doc__)
    kind, version, plist, binfo = sys.argv[1:]
    info = build_info(binfo)
    agent = re.match(r"^([0-9][0-9.]*(?:-[0-9]+)?)(?: \(sha256 ([0-9a-f]{64})\))?", info.get("wazuh agent", ""))
    # the Wazuh agent is Wazuh's package, not Debian's: it is listed once, from the build-info with its hash, also when
    # the package list (an installed appliance's) holds it
    pkgs = [p for p in packages(plist) if not (agent and p[0] == "wazuh-agent")]
    components = [{"type": "library", "bom-ref": purl(n, a, v), "name": n, "version": v, "purl": purl(n, a, v)}
                  for n, a, v in pkgs]
    image = info.get("base image")
    if image:
        c = {"type": "operating-system", "bom-ref": "debian-image", "name": image, "version": "13",
             "description": "the Debian cloud image the appliance is made of"}
        if info.get("image sha512"):
            c["hashes"] = [{"alg": "SHA-512", "content": info["image sha512"]}]
        components.append(c)
    if agent:
        c = {"type": "application", "bom-ref": "wazuh-agent", "name": "wazuh-agent", "version": agent.group(1),
             "purl": f"pkg:deb/wazuh/wazuh-agent@{quote(agent.group(1), safe='')}?arch=amd64"}
        if agent.group(2):
            c["hashes"] = [{"alg": "SHA-256", "content": agent.group(2)}]
        components.append(c)
    what = "installer medium" if kind == "installer" else "appliance"
    seed = json.dumps([kind, version, pkgs, sorted(info.items())], separators=(",", ":"))
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:" + str(uuid.uuid5(NAMESPACE, hashlib.sha256(seed.encode()).hexdigest())),
        "version": 1,
        "metadata": {
            "component": {"type": "operating-system" if kind == "appliance" else "application",
                          "bom-ref": f"eset-syslogger-{kind}", "name": f"eset-syslogger {what}", "version": version,
                          "licenses": [{"license": {"id": "MIT"}}]},
            "tools": {"components": [{"type": "application", "name": "eset-syslogger scripts/sbom.py", "version": version}]},
        },
        "components": components,
    }
    m = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)$", info.get("source date", ""))
    if m:
        bom["metadata"]["timestamp"] = m.group(1)
    sys.stdout.buffer.write((json.dumps(bom, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("ascii"))


if __name__ == "__main__":
    main()
