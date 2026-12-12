#!/usr/bin/env python3
"""check-contracts.py - every function of the appliance's shared code says what it takes and what it does

The libraries and their parts (rootfs/usr/local/lib/esetlog and its folders) and the tools built from parts (esetlog,
esetlog-ha, esetlog-watchdog): each function carries a comment on its first line or on the line above it, or its
file's header (the comment block it begins with) lists it with its arguments, as pki.sh does. Each part (a file in
a folder of rootfs/usr/local/lib/esetlog) names in its header the script that sources it ("Sourced by ...") or the
library it belongs to ("Part of ..."). docs/INTERNALS.md, "Code layout", describes the conventions.
  python3 scripts/check-contracts.py [repository root]
"""
import os
import re
import sys

ROOT = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), '..'))
LIB = 'rootfs/usr/local/lib/esetlog'
TOOLS = ['rootfs/usr/local/sbin/esetlog', 'rootfs/usr/local/sbin/esetlog-ha', 'rootfs/usr/local/sbin/esetlog-watchdog']
FUNC = re.compile(r'^(\s*)([a-z_][a-z0-9_]*)\(\)\s*\{(.*)$')
COMMENT = re.compile(r'(^|\s)#(\s|$)')       # a comment, not the # of ${x#y} or ${#x}


def files():
    out = []
    for base, _, names in os.walk(os.path.join(ROOT, LIB)):
        for n in sorted(names):
            if n.endswith('.sh'):
                out.append(os.path.join(base, n))
    return sorted(out) + [os.path.join(ROOT, t) for t in TOOLS]


def header(lines):
    """The comment block a file begins with (after #! and the shellcheck lines)."""
    block = []
    for line in lines:
        if not line.startswith('#'):
            break
        block.append(line)
    return '\n'.join(block)


def main():
    fails = []
    count = 0
    for path in files():
        rel = os.path.relpath(path, ROOT).replace('\\', '/')
        with open(path, encoding='utf-8') as f:
            lines = f.read().split('\n')
        head = header(lines)
        part = rel.startswith(LIB + '/') and rel.count('/') > LIB.count('/') + 1
        if part and not re.search(r'\b(Sourced by|Part of) \S', head):
            fails.append('%s: the header does not name the script that sources it ("Sourced by" or "Part of")' % rel)
        for i, line in enumerate(lines):
            m = FUNC.match(line)
            if not m:
                continue
            count += 1
            name = m.group(2)
            if COMMENT.search(m.group(3)):
                continue
            above = lines[i - 1].strip() if i else ''
            # a comment above counts, not a shellcheck directive or the title of a section (# --- ...)
            if above.startswith('#') and not above.startswith(('# shellcheck', '#!', '# ---')):
                continue
            if re.search(r'^#\s+%s(\s|$)' % re.escape(name), head, re.M):
                continue
            fails.append('%s:%d: %s() says nothing of what it takes and does (a comment on its line or above it)'
                         % (rel, i + 1, name))
    for f in fails:
        print('FAIL contracts: ' + f)
    if not fails:
        print('OK   contracts: the %d functions of the shared code and its parts say what they take and do' % count)
    return 1 if fails else 0


if __name__ == '__main__':
    sys.exit(main())
