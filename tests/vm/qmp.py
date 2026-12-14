#!/usr/bin/env python3
# qmp.py - a small client for QEMU's control socket (QMP), for tests/vm/inside.sh
#   qmp.py cmd <socket> '<json command>'     one command, prints its reply
#   qmp.py events <socket> <logfile>         logs every event QEMU reports, with its time (UTC), until QEMU ends
# Python 3, standard library only.
import json, socket, sys, time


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
    raise SystemExit('usage: qmp.py cmd|events <socket> ...')
