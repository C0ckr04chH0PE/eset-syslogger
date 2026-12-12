#!/usr/bin/env python3
"""check-internals.py - every state file the code names is listed in docs/INTERNALS.md

Collects the paths under /run/esetlog*, /var/lib/esetlog* and /etc/esetlog/state that the appliance's scripts,
libraries, units and installer name, written out or built from a directory variable of the same file (VAR=...,
then "$VAR/name"; a part a script sources is read with the script's variables), and fails for each one
docs/INTERNALS.md does not list. A directory counts as listed when a listed path lies in it. Temporary names (.new,
.tmp, .XXXXXX, a leading dot) count as their file; prefixes of generated names (ending in - or .) are left out, and
so are the files in a listed directory.
  python3 scripts/check-internals.py [repository root]
"""
import os
import re
import sys

ROOT = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), '..'))
STATE_ROOTS = ('/run/esetlog', '/var/lib/esetlog', '/etc/esetlog/state')
LITERAL = re.compile(r'(/run/esetlog[A-Za-z0-9._-]*|/var/lib/esetlog[A-Za-z0-9._-]*|/etc/esetlog/state)((?:/[A-Za-z0-9._%-]+)*)')
ASSIGN = re.compile(r'(?:^|[;\s(])([A-Z_][A-Z0-9_]*)=("[^"]*"|\'[^\']*\'|[^\s;#)]+)')
USE = re.compile(r'\$\{?([A-Z_][A-Z0-9_]*)\}?/([A-Za-z0-9._%-]+)')
SOURCE = re.compile(r'(?:^|[;&|]\s*)\.\s+("[^"]+"|[^\s;&|]+)')


def sources():
    dirs = ['rootfs/usr/local/sbin', 'rootfs/usr/local/lib/esetlog', 'rootfs/etc/systemd/system', 'rootfs/etc/update-motd.d',
            'rootfs/etc/esetlog', 'installer']
    files = [os.path.join(ROOT, 'rootfs/etc/rsyslog.conf')]
    for d in dirs:
        for base, _, names in os.walk(os.path.join(ROOT, d)):
            for n in names:
                if n.endswith(('.pgp', '.gpg', '.png', '.jpg')):
                    continue
                files.append(os.path.join(base, n))
    return files


def value(raw, env):
    """The value of an assignment with ${X:-default} and $X resolved from env (None when not a plain path)."""
    v = raw.strip('"\'')
    m = re.fullmatch(r'\$\{[A-Z_][A-Z0-9_]*:-([^}]*)\}', v)
    if m:
        v = m.group(1)
    v = re.sub(r'\$\{?([A-Z_][A-Z0-9_]*)\}?', lambda m: env.get(m.group(1), '\0'), v)
    return v if v.startswith('/') and '\0' not in v and '$' not in v else None


def norm(p):
    p = re.sub(r'\.new/', '/', p)
    p = re.sub(r'(\.XXXXXX|\.new|\.tmp|\.\$\$|\.%[a-z])$', '', p.rstrip('/'))
    name = p.rsplit('/', 1)[-1]
    if name.startswith('.') or name.endswith(('-', '.')) or '%' in name:
        return None
    return p


def main():
    texts = {}
    for f in sources():
        try:
            texts[os.path.normpath(f)] = open(f, encoding='utf-8', errors='replace').read()
        except OSError:
            continue
    # variables of the libraries, which the scripts source
    lib_env = {}
    for f, t in texts.items():
        if '/usr/local/lib/esetlog/' in f.replace('\\', '/'):
            for line in t.splitlines():
                for name, raw in ASSIGN.findall(line):
                    v = value(raw, lib_env)
                    if v:
                        lib_env[name] = v
    found = {}

    def scan(f, env, chain):
        # a part a script sources (. <file>) is read with the variables the script has set by then: the parts of
        # esetlog, esetlog-ha and delivery.sh name their state files through their script's directory variables
        rel = os.path.relpath(f, ROOT).replace('\\', '/')
        for line in texts[f].splitlines():
            if line.lstrip().startswith('#') and not rel.endswith(('.service', '.timer', '.conf')):
                continue
            for name, raw in ASSIGN.findall(line):
                v = value(raw, env)
                if v:
                    env[name] = v
            for a, b in LITERAL.findall(line):
                p = norm(a + b)
                if p:
                    found.setdefault(p, set()).add(rel)
            for name, leaf in USE.findall(line):
                d = env.get(name)
                if d and d.startswith(STATE_ROOTS):
                    p = norm(d + '/' + leaf)
                    if p:
                        found.setdefault(p, set()).add(rel)
            for raw in SOURCE.findall(line):
                v = value(raw, env)
                part = os.path.normpath(os.path.join(ROOT, 'rootfs', v.lstrip('/'))) if v else None
                if part in texts and part not in chain:
                    scan(part, dict(env), chain | {part})

    for f in texts:
        scan(f, dict(lib_env), {f})
    doc = open(os.path.join(ROOT, 'docs/INTERNALS.md'), encoding='utf-8').read()
    # only paths below the roots list anything (the page names the roots themselves, and /run, in its text)
    listed = {x for x in re.findall(r'`(/[^`<]+?)(?:/<[a-z]+>)?`', doc) if x.startswith(STATE_ROOTS) and x not in STATE_ROOTS}
    missing = []
    for p in sorted(found):
        if p in STATE_ROOTS or p in listed:
            continue
        if any(x.startswith(p + '/') for x in listed):        # a directory with listed files
            continue
        if any(p.startswith(x + '/') for x in listed):        # a file in a listed directory
            continue
        missing.append(p)
    for p in missing:
        print('FAIL internals: %s (%s) is not listed in docs/INTERNALS.md' % (p, ', '.join(sorted(found[p]))))
    if not missing:
        print('OK   internals: the %d state paths the code names are listed in docs/INTERNALS.md' % len(found))
    return 1 if missing else 0


if __name__ == '__main__':
    sys.exit(main())
