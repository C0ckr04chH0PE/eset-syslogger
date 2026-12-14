#!/usr/bin/env python3
# send.py - a steady stream of numbered test events over TLS, framed the way ESET PROTECT frames them (octet-counted
# frames, Syslog header with the application name ERAServer, a UTF-8 BOM before the JSON object)
#   send.py <host> <marker> --rate <events per second> (--seconds <n> | --count <n>) [options]
#     --port <n>        the receiver's port (default 6514)
#     --first <n>       the number of the first event (default 1)
#     --size <bytes>    pad every event to about this size (default: no padding, about 300 bytes; ESET cuts at 8000)
#     --tenant <id>     the tenant in the Syslog header and in the event (an appliance with ESET_TENANT_ID set takes
#                       only its tenants)
#     --ca <file>       verify the appliance's certificate with this root CA (ca.pem), as ESET does; without it the
#                       chain is not verified (transport test only)
#     --name <name>     the name the certificate must carry (default: <host>)
#     --progress <file> one line a second there: "<unix time> <events sent> <number of the last one> <send errors>"
#     --wait <seconds>  how long the end of the stream waits for the receiver to read everything (default 300)
# Every event is of the type "Test" (rule 100508, level 3, like the "Test log" of the ESET PROTECT console) and
# carries "<marker>-<number, 7 digits>" in its message: tests/load/count.sh counts them where they arrived.
# The appliance's firewall must allow the sender (esetlog set-test-sources). A connection that breaks is opened
# again, and what was on its way then may be gone: an event is counted as sent when the system took it for
# sending. A stream that ends without an error was read by the receiver to its last event.
# Python 3, standard library only.
import argparse, signal, socket, ssl, sys, time

p = argparse.ArgumentParser(description='numbered test events for an eset-syslogger appliance')
p.add_argument('host'); p.add_argument('marker')
p.add_argument('--port', type=int, default=6514)
p.add_argument('--rate', type=float, required=True)
p.add_argument('--seconds', type=float); p.add_argument('--count', type=int)
p.add_argument('--first', type=int, default=1)
p.add_argument('--size', type=int, default=0)
p.add_argument('--tenant', default='00000000-0000-4000-8000-000000000005')
p.add_argument('--ca'); p.add_argument('--name')
p.add_argument('--progress')
p.add_argument('--wait', type=int, default=300)
a = p.parse_args()
if (a.seconds is None) == (a.count is None):
    p.error('give --seconds or --count')
if not a.marker.isalnum():
    p.error('the marker: letters and digits only')

BOM = b'\xef\xbb\xbf'
stop = False


def on_signal(*_):
    global stop
    stop = True


signal.signal(signal.SIGTERM, on_signal)
signal.signal(signal.SIGINT, on_signal)


def connect():
    if a.ca:
        ctx = ssl.create_default_context(cafile=a.ca)
    else:
        ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    s = ctx.wrap_socket(socket.create_connection((a.host, a.port), timeout=10), server_hostname=a.name or a.host)
    s.settimeout(max(30, a.wait))                        # a receiver that reads slowly holds the sender back, no error
    return s


def frame(n, now):
    ms = int((now % 1) * 1000)
    ts = time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(now)) + '.%03dZ' % ms
    body = ('{"event_type":"Test","source":"eset-syslogger load test","occurred":"%s","severity":"Information",'
            '"message":"load test %s-%07d","tenant_uuid":"%s","sent":"%s"'
            % (time.strftime('%d-%b-%Y %H:%M:%S', time.gmtime(now)), a.marker, n, a.tenant, ts))
    head = '<14>1 %s %s ERAServer 74 - - ' % (ts, a.tenant)
    pad = a.size - len(head) - len(BOM) - len(body) - 10
    if pad > 0:
        body += ',"pad":"%s"' % ('x' * pad)
    msg = head.encode() + BOM + body.encode() + b'}'
    return b'%d ' % len(msg) + msg


sock = None; errors = 0; n = a.first; t0 = time.time(); last_note = 0.0
prog = open(a.progress, 'a', buffering=1) if a.progress else None
while not stop:
    now = time.time(); sent = n - a.first
    if a.count is not None and sent >= a.count:
        break
    if a.seconds is not None and now - t0 >= a.seconds:
        break
    if prog and now - last_note >= 1:
        prog.write('%d %d %d %d\n' % (now, sent, n - 1, errors)); last_note = now
    due = int((now - t0) * a.rate) + 1 - sent            # events that should be out by now
    if a.count is not None:
        due = min(due, a.count - sent)
    if due <= 0:
        time.sleep(min(0.2, 1 / a.rate)); continue
    due = min(due, 500)                                  # at most 500 frames in one write
    try:
        if sock is None:
            sock = connect()
        sock.sendall(b''.join(frame(n + k, now) for k in range(due)))
        n += due
    except (OSError, ssl.SSLError) as e:
        errors += 1
        print('%s send error at %s-%07d: %s' % (time.strftime('%H:%M:%S', time.gmtime()), a.marker, n, e), flush=True)
        try:
            if sock is not None:
                sock.close()
        except OSError:
            pass
        sock = None; time.sleep(1)
# The end of the stream: the TLS session is closed in order (a close_notify from each side), so the receiver has read
# every frame before the connection ends. A socket closed while the other side still has something to read, or with
# something unread itself (the server's session tickets), resets the connection, and what was on its way is gone.
if sock is not None:
    try:
        sock.settimeout(a.wait)
        sock.unwrap().close()
    except (ssl.SSLEOFError, ssl.SSLZeroReturnError):        # the receiver closed after the close_notify: read to the end
        sock.close()
    except (OSError, ssl.SSLError) as e:
        errors += 1
        print('%s the receiver did not close the stream in order within %d s (%s): its last events may not have arrived'
              % (time.strftime('%H:%M:%S', time.gmtime()), a.wait, e), flush=True)
        try:
            sock.close()
        except OSError:
            pass
took = time.time() - t0
if prog:
    prog.write('%d %d %d %d\n' % (time.time(), n - a.first, n - 1, errors)); prog.close()
print('sent %d events (%s-%07d to %s-%07d) in %.0f s (%.1f a second), send errors: %d'
      % (n - a.first, a.marker, a.first, a.marker, n - 1, took, (n - a.first) / took if took > 0 else 0, errors), flush=True)
