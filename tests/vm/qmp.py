#!/usr/bin/env python3
# qmp.py - a small client for QEMU's control socket (QMP), for tests/vm/inside.sh
#   qmp.py cmd <socket> '<json command>'     one command, prints its reply
#   qmp.py events <socket> <logfile>         logs every event QEMU reports, with its time (UTC), until QEMU ends
#   qmp.py type <socket>                     types the text of standard input on the machine's keyboard (US
#                                            layout; a line end is the Enter key): what an operator types at the
#                                            hypervisor's console, a password included, which so stays out of the
#                                            arguments of any process
# Python 3, standard library only.
import json, socket, sys, time

# the keys of the characters on a US keyboard, as QEMU names them; with shift, the characters above them
PLAIN = {' ': 'spc', '\n': 'ret', '-': 'minus', '=': 'equal', '.': 'dot', ',': 'comma', '/': 'slash', ';': 'semicolon',
         "'": 'apostrophe', '[': 'bracket_left', ']': 'bracket_right', '\\': 'backslash', '`': 'grave_accent'}
SHIFTED = {'_': 'minus', '+': 'equal', '>': 'dot', '<': 'comma', '?': 'slash', ':': 'semicolon', '"': 'apostrophe',
           '{': 'bracket_left', '}': 'bracket_right', '|': 'backslash', '~': 'grave_accent', '!': '1', '@': '2',
           '#': '3', '$': '4', '%': '5', '^': '6', '&': '7', '*': '8', '(': '9', ')': '0'}


def keys(ch):
    """The keys pressed together for one character."""
    if ch.isascii() and (ch.islower() or ch.isdigit()):
        return [ch]
    if ch.isascii() and ch.isupper():
        return ['shift', ch.lower()]
    if ch in PLAIN:
        return [PLAIN[ch]]
    if ch in SHIFTED:
        return ['shift', SHIFTED[ch]]
    raise SystemExit('qmp.py type: no key for %r' % ch)


def connect(path):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(path)
    f = s.makefile('rw', buffering=1)
    f.readline()                                  # the greeting
    f.write('{"execute":"qmp_capabilities"}\n'); f.flush()
    while True:
        line = f.readline()
        if not line:
            raise SystemExit('QMP closed')
        if 'return' in json.loads(line):
            return f


mode, path = sys.argv[1], sys.argv[2]
if mode == 'cmd':
    f = connect(path)
    f.write(sys.argv[3] + '\n'); f.flush()
    while True:
        line = f.readline()
        if not line:
            break
        r = json.loads(line)
        if 'return' in r or 'error' in r:
            print(json.dumps(r)); break
elif mode == 'type':
    text = sys.stdin.read()
    for ch in text:
        keys(ch)                                  # every character has a key before anything is typed
    f = connect(path)
    for ch in text:
        f.write(json.dumps({'execute': 'send-key', 'arguments': {'keys': [{'type': 'qcode', 'data': k} for k in keys(ch)]}}) + '\n')
        f.flush()
        while True:
            r = json.loads(f.readline() or '{"error": "QMP closed"}')
            if 'return' in r:
                break
            if 'error' in r:
                raise SystemExit('qmp.py type: %s' % r['error'])
        time.sleep(0.04)
elif mode == 'events':
    f = connect(path)
    with open(sys.argv[3], 'a', buffering=1) as out:
        while True:
            line = f.readline()
            if not line:
                break
            r = json.loads(line)
            if 'event' in r:
                out.write('%s %s %s\n' % (time.strftime('%H:%M:%S', time.gmtime()), r['event'], json.dumps(r.get('data', {}), sort_keys=True)))
else:
    raise SystemExit('usage: qmp.py cmd|events|type <socket> ...')
