#!/usr/bin/env python3
"""tests/fuzz/fuzz.py - the fuzzer of tests/fuzz/run.sh, Python 3 with its standard library only.

Four targets, each with what must always hold:
  receiver  messages over TLS to real rsyslogd with the appliance's configuration: ESET's envelopes and samples, cut,
            padded to the receiver's limits, mutated (bytes that are not UTF-8, control characters, a BOM anywhere),
            in octet-counted and LF frames, and broken frames. The receiver stays up and writes a message sent after
            each case; every line of the event files is one JSON object of UTF-8 text, at most 70000 bytes, an event
            with its collector_id; well-formed frames give one line each.
  tasks     esetlog-tasks with generated and damaged input lines and state files (learned, taught, pending, unsent):
            it ends at the end of its input without a shell error, sends every run (a JSON object each when input and
            files are well-formed) and keeps its files in their format; no run waits for ever.
  pair      what node a takes from node b: its settings (esetlog ha-apply-settings), the state it publishes
            (peer_state_ok and peer_fields of ha/sync.sh) and its learned task types (merge_tasks). No shell error;
            a refused settings file changes nothing; an applied one changes shared settings only, to values esetlog
            itself takes on node a (a Wazuh node outside its LAN subnet only with its own LAN-side gateway), and task
            types in the format esetlog-tasks reads; nothing in the state runs as a command.
  addr      lists of IPv4 addresses and networks through the installer's checks, esetlog's and a reference: the same
            verdicts (the installer never takes what esetlog refuses, and its checks of the ESET and test source lists
            take every list esetlog takes there, as esetlog config-export copies them), and nft takes every list
            esetlog takes.
Every case under tests/fuzz/cases/<target>/ runs first and must pass. A generated case that fails is shrunk and
written to --out as a case file. Exit status: 0 nothing failed, 1 a case failed, 2 could not run.
"""
import argparse
import base64
import ctypes
import glob
import ipaddress
import json
import os
import random
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

LIB = "/usr/local/lib/esetlog"
SHELL_ERR = re.compile(r"(: line [0-9]+: |^[\w./-]+: [0-9]+: |integer expression expected|unbound variable|Illegal number|"
                       r"arithmetic expression|[Ss]yntax error|bad substitution|division by 0|value too great for base|"
                       r"command not found)", re.M)
OCT = r"(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"
IPV4 = re.compile(OCT + r"(\." + OCT + r"){3}")
SPECIAL = [b"\x00", b"\xef\xbb\xbf", b"\xc3", b"\xc3\x28", b"\xe2\x82", b"\xf0\x9f\x98", b"\xff", b"\xfe", b"\x7f",
           b"\x1b[31m", b"\r", b"\n", b"\t", b'"', b"\\", b"'", b"{", b"}", b"[", b"]", b",", b":", b"\\u0000",
           b"\\ud800", b"\\uDFFF", b"1e999", b"-0", b"%s", b"$(id)", b"`id`", b";", b"|", b"<", b">", b"#012", b" "]


# --- references -----------------------------------------------------------------------------------------------
def strict_json(text):
    """JSON as RFC 8259 has it: Python's parser without NaN and Infinity"""
    def refuse(c):
        raise ValueError("%s is not JSON" % c)
    return json.loads(text, parse_constant=refuse)


_FJ = []


def fastjson_one_object(data):
    """whether libfastjson, which rsyslog's parse_json is, takes the text as one object and nothing after it, checked
    as the receiver checks it, inside brackets (it takes more than JSON: literals in any case, NaN, trailing commas,
    single quotes, comments, leading zeros)"""
    if not _FJ:
        lib = (glob.glob("/usr/lib/*/libfastjson.so.*") + ["libfastjson.so.4"])[0]
        fj = ctypes.CDLL(lib)
        fj.fjson_tokener_parse.restype = ctypes.c_void_p
        fj.fjson_tokener_parse.argtypes = [ctypes.c_char_p]
        fj.fjson_object_get_type.restype = ctypes.c_int
        fj.fjson_object_get_type.argtypes = [ctypes.c_void_p]
        fj.fjson_object_put.argtypes = [ctypes.c_void_p]
        fj.fjson_object_array_length.restype = ctypes.c_int
        fj.fjson_object_array_length.argtypes = [ctypes.c_void_p]
        fj.fjson_object_array_get_idx.restype = ctypes.c_void_p
        fj.fjson_object_array_get_idx.argtypes = [ctypes.c_void_p, ctypes.c_int]
        _FJ.append(fj)
    fj = _FJ[0]
    o = fj.fjson_tokener_parse(b"[" + data + b"]")
    if not o:
        return False
    one = fj.fjson_object_get_type(o) == 5 and fj.fjson_object_array_length(o) == 1 and \
        fj.fjson_object_get_type(fj.fjson_object_array_get_idx(o, 0)) == 4        # an array holding one object
    fj.fjson_object_put(o)
    return one


def ip_ok(s):
    return IPV4.fullmatch(s) is not None and s != "0.0.0.0"


def net_ok(s):
    """an address, or address/prefix with a prefix of 8 to 32 (esetlog's valid_net)"""
    if "/" not in s:
        return ip_ok(s)
    a, p = s.split("/", 1)
    return ip_ok(a) and re.fullmatch(r"[89]|[12][0-9]|3[0-2]", p) is not None


def entries(s):
    return [x for x in s.split(" ") if x]


def list_ok(s):
    """addresses or networks (net_ok), separated by spaces (esetlog's valid_list)"""
    return re.fullmatch(r" *[0-9./]+( +[0-9./]+)* *", s) is not None and all(net_ok(x) for x in entries(s))


def conflict(s):
    """an entry lies inside another, wider one (addr.sh, addr_conflict)"""
    nets = []
    for x in entries(s):
        a, p = (x.split("/") + ["32"])[:2]
        nets.append(ipaddress.ip_network(a + "/" + p, strict=False))
    return any(n.prefixlen > m.prefixlen and n.subnet_of(m) for n in nets for m in nets)


def b64(s):
    return base64.b64encode(s.encode("utf-8", "surrogateescape")).decode()


def nl_lines(text):
    """the lines of a text as the shell tools see them: split at \\n only (str.splitlines also splits at \\x0b, \\x1c...)"""
    ls = text.split("\n")
    return ls[:-1] if ls and ls[-1] == "" else ls


def nl_chunks(text):
    """the same, each line with its \\n"""
    return re.findall(r"[^\n]*\n|[^\n]+$", text)


def shell_errors(text):
    return [ln for ln in nl_lines(text) if SHELL_ERR.search(ln)]


def mutate(rng, data, n=None):
    b = bytearray(data)
    for _ in range(n or rng.randint(1, 6)):
        op = rng.randrange(9)
        pos = rng.randint(0, len(b))
        if op == 0 and b:
            b[rng.randrange(len(b))] ^= 1 << rng.randrange(8)
        elif op in (1, 2):
            b[pos:pos] = rng.choice(SPECIAL)
        elif op == 3 and b:
            del b[pos:pos + rng.randint(1, 16)]
        elif op == 4 and b:
            s = rng.randrange(len(b))
            b[pos:pos] = b[s:s + rng.randint(1, 64)] * rng.randint(1, 3)
        elif op == 5 and b:
            b[rng.randrange(len(b))] = rng.randrange(256)
        elif op == 6:
            b[pos:pos] = bytes(rng.randrange(32, 127) for _ in range(rng.randint(1, 20)))
        elif op == 7 and b:
            del b[rng.randint(0, len(b)):]
        elif op == 8 and rng.random() < 0.2:
            unit = rng.choice([b"x", b"x", "\u0105".encode(), "\u20ac".encode(), "\U0001f600".encode()])
            b[pos:pos] = unit * (rng.choice([100, 1000, 8000, 32000, 32400, 64500]) // len(unit) + rng.randrange(3))
    return bytes(b)


def mutate_text(rng, s, n=None):
    return mutate(rng, s.encode("utf-8", "surrogateescape"), n).replace(b"\x00", b"").decode("utf-8", "surrogateescape")


# --- addresses ------------------------------------------------------------------------------------------------
ODD_OCTETS = ["256", "300", "999", "01", "001", "00", "000", "-1", "+1", "0x1", "1e2", " 1", "1 ", "", "\u0661",
              "\U0001d7cf", "1.", "a", "12345678901234567890"]


def gen_ip(rng):
    r = rng.random()
    if r < 0.04:
        return "0.0.0.0"
    if r < 0.06:
        return "255.255.255.255"
    def octet():
        return str(rng.choice([0, 1, 9, 10, 99, 100, 127, 172, 192, 198, 200, 203, 224, 249, 250, 254, 255, rng.randrange(256)]))
    if r < 0.65:
        parts = [octet() for _ in range(4)]
    else:
        parts = [octet() if rng.random() < 0.7 else rng.choice(ODD_OCTETS) for _ in range(rng.choice([1, 2, 3, 4, 4, 4, 5]))]
    return ("." if rng.random() < 0.97 else rng.choice(["..", ",", " . "])).join(parts)


def gen_entry(rng):
    a = gen_ip(rng)
    if rng.random() < 0.5:
        return a + "/" + rng.choice(["0", "1", "7", "8", "9", "12", "16", "20", "24", "28", "30", "31", "32", "33", "64",
                                     "08", "-1", "", "1.5", " 24", str(rng.randrange(40))])
    return a


def gen_list(rng):
    items = [gen_entry(rng) for _ in range(rng.choice([1, 1, 2, 2, 3, 4, 6, 10]))]
    if len(items) >= 2 and rng.random() < 0.3:               # an address or network inside another one
        base = ipaddress.ip_network("%d.%d.0.0/%d" % (rng.randrange(1, 224), rng.randrange(256), rng.choice([8, 12, 16])), strict=False)
        inner = base.network_address + rng.randrange(1, base.num_addresses - 1)
        items = [str(base), str(inner) + rng.choice(["", "/24", "/30", "/32"])] + items[2:]
        rng.shuffle(items)
    s = rng.choice([" "] * 10 + ["  ", "\t", "\n", ",", ", ", ";", "\r", "\u00a0"]).join(items)
    if rng.random() < 0.1:
        s = " " + s
    if rng.random() < 0.1:
        s = s + " "
    if rng.random() < 0.05:
        s += rng.choice(["$(id)", "`id`", "'", '"', "\\", "*", "?", "#", "}", "{"])
    return s


# --- the targets ------------------------------------------------------------------------------------------------
class Target:
    name = ""
    batch = 1

    def __init__(self, args):
        self.args = args
        self.src = args.src

    def setup(self):
        pass

    def teardown(self):
        pass

    def run_cases(self, cases):
        return [self.check(c) for c in cases]

    def smaller(self, case):
        return iter(())


class Addr(Target):
    name = "addr"
    batch = 100
    FUNCS = ("valid_ip", "valid_cidr_any", "valid_ip_list", "valid_net_list")
    # the source lists esetlog set-sources and set-test-sources keep and esetlog config-export copies into an answers
    # file: the installer's checks of these fields must take every list esetlog takes, or the restore stops
    SOURCES = ("ESET_SYSLOG_SOURCES", "TEST_SOURCES")

    def setup(self):
        text = open(os.path.join(self.src, "installer", "esetlog-install"), encoding="utf-8").read()
        # a call wrapped with a backslash at the line end is one line for the shell, and here
        text = re.sub(r"\s*\\\n\s*", " ", text)
        # the validators the installer calls with the value of each of those fields: in its steps (step_ask's
        # validator, or a call) and in the final checks of an answers file
        self.checks = []
        for fld in self.SOURCES:
            used = set(re.findall(r'\b(valid_[a-z0-9_]+) "\$' + fld + r'"', text))
            step = set(re.findall(r'\bstep_ask ' + fld + r' "[^"]*" "\$' + fld + r'" (valid_[a-z0-9_]+)', text))
            # a step that asks for the field with a validator not found here would go unchecked
            if re.search(r'\bstep_ask ' + fld + r'\b', text) and not step:
                raise SystemExit("addr: the validator of step_ask %s not found in installer/esetlog-install" % fld)
            used |= step
            if not used:
                raise SystemExit("addr: no check of %s found in installer/esetlog-install" % fld)
            self.checks += [(fld, f) for f in sorted(used)]
        defs = []
        for f in sorted(set(self.FUNCS) | {f for _, f in self.checks}):
            m = re.search(r"^" + f + r"\(\)\{.*$", text, re.M)
            if not m:
                raise SystemExit("addr: %s() not found in installer/esetlog-install" % f)
            defs.append(m.group(0))
        fields = "".join('  if %s "$v"; then r+=1; else r+=0; fi\n' % f for _, f in self.checks)
        self.inst = "\n".join(defs) + r'''
for v in "$@"; do r=""
  if valid_ip "$v"; then r+=1; else r+=0; fi
  if valid_ip "$v" || valid_cidr_any "$v"; then r+=1; else r+=0; fi
  if valid_net_list "$v"; then r+=1; else r+=0; fi
  if valid_ip_list "$v"; then r+=1; else r+=0; fi
''' + fields + r'''  printf '%s\n' "$r"; done'''
        self.mine = r'''. /usr/local/lib/esetlog/cli/common.sh; . /usr/local/lib/esetlog/addr.sh
for v in "$@"; do r=""
  if valid_ip "$v"; then r="${r}1"; else r="${r}0"; fi
  if valid_net "$v"; then r="${r}1"; else r="${r}0"; fi
  if valid_list "$v"; then r="${r}1"; if addr_conflict "$v" >/dev/null; then r="${r}1"; else r="${r}0"; fi; else r="${r}00"; fi
  printf '%s\n' "$r"; done'''

    def generate(self, rng):
        return {"value": gen_list(rng) if rng.random() < 0.6 else gen_entry(rng)}

    def verdicts(self, shell, script, values):
        p = subprocess.run([shell, "-c", script, "fuzz"] + values, capture_output=True, timeout=120, cwd=tempfile.gettempdir())
        out = p.stdout.decode().split("\n")[:-1]
        if len(out) != len(values):
            raise RuntimeError("%s: %d answers for %d values: %s" % (shell, len(out), len(values), p.stderr.decode()[-300:]))
        return out

    def run_cases(self, cases):
        values = [c["value"] for c in cases]
        mine = self.verdicts("dash", self.mine, values)
        inst = self.verdicts("bash", self.inst, values)
        res = []
        for v, m, i in zip(values, mine, inst):
            bad = []
            r_ip, r_net, r_list = ip_ok(v), net_ok(v), list_ok(v)
            e_ip, e_net, e_list, e_conf = (x == "1" for x in m)
            i_ip, i_net, i_netlist, i_iplist = (x == "1" for x in i[:4])
            for (fld, f), x in zip(self.checks, i[4:]):
                if e_list and x != "1":
                    bad.append("installer-sources: esetlog takes %r as %s, the installer's check %s refuses it: an "
                               "answers file of esetlog config-export would stop the installation" % (v, fld, f))
            if e_ip != r_ip:
                bad.append("esetlog-ip: valid_ip says %s for %r, the reference %s" % (e_ip, v, r_ip))
            if i_ip != r_ip:
                bad.append("installer-ip: valid_ip of the installer says %s for %r, esetlog and the reference %s" % (i_ip, v, r_ip))
            if e_net != r_net:
                bad.append("esetlog-net: valid_net says %s for %r, the reference %s" % (e_net, v, r_net))
            if i_net != r_net:
                bad.append("installer-net: the installer's address or network check says %s for %r, esetlog %s" % (i_net, v, r_net))
            if e_list != r_list:
                bad.append("esetlog-list: valid_list says %s for %r, the reference %s" % (e_list, v, r_list))
            if i_netlist and not r_list:
                bad.append("installer-netlist: the installer takes %r as a list of networks, esetlog refuses it" % v)
            if i_iplist and not r_list and v.strip(" ") != "":
                bad.append("installer-iplist: the installer takes %r as a list of addresses, esetlog refuses it" % v)
            if e_list:
                if e_conf != conflict(v):
                    bad.append("esetlog-conflict: addr_conflict says %s for %r, the reference %s" % (e_conf, v, conflict(v)))
                elif not e_conf:
                    rules = "table inet fuzz {\n set s { type ipv4_addr; flags interval; elements = { %s } }\n}\n" % ", ".join(entries(v))
                    p = subprocess.run(["nft", "-c", "-f", "-"], input=rules.encode(), capture_output=True, timeout=30)
                    if p.returncode != 0:
                        bad.append("nft: nft refuses the list %r, which esetlog takes: %s" % (v, p.stderr.decode(errors="replace").strip()[:200]))
            res.append(bad)
        return res

    def smaller(self, case):
        v = case["value"]
        parts = re.split(r"(\s+|,|;)", v)
        for k in range(0, len(parts), 2):
            if len(parts) > 1:
                yield {"value": "".join(parts[:k] + parts[k + 2:]).strip()}
        if len(v) > 1:
            yield {"value": v[: len(v) // 2]}


TASK_TYPES = ["Run command", "On-demand scan", "Software install", "Isolate from network", "Update modules",
              "Stop Managing (Uninstall ESET Management Agent)", "Diagnostics", "Display message"]
TASK_NAMES = ["Nightly scan", "Weekly scan", "Scan/Full", "Mail \"quoted\"", "Zadanie \u0105\u0119", "C:\\Windows\\temp",
              "tab\there", "ctl\x01x", "Isolate PC-1", "A" * 300, "x"]


def jesc(s, slash):
    """what rsyslog's JSON escape makes of a string (slashes as \\/ when it escapes them)"""
    out = json.dumps(s, ensure_ascii=False)[1:-1]
    return out.replace("/", "\\/") if slash else out


class Tasks(Target):
    name = "tasks"
    ALLOWED_LOG = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z esetlog-tasks: ")

    def setup(self):
        self.et = os.path.join(self.src, "rootfs", "usr", "local", "sbin", "esetlog-tasks")
        self.tmp = tempfile.mkdtemp(prefix="fuzz-tasks-")

    def teardown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def generate(self, rng):
        raw = [rng.choice(TASK_NAMES) if rng.random() < 0.7 else mutate_text(rng, rng.choice(TASK_NAMES), 2).replace("\n", " ")
               for _ in range(rng.randint(1, 5))]
        # as rsyslog hands them over: valid UTF-8 (mmutf8fix), never empty (an entry without a name has no run)
        raw = [n.encode("utf-8", "replace").decode("utf-8").replace("\x00", "")[:400] or "x" for n in raw]
        slash = rng.random() < 0.5
        keys = [jesc(n, slash).replace('"', "'") for n in raw]
        names = [jesc(n, True) for n in raw]
        types = [jesc(rng.choice(TASK_TYPES), slash).replace('"', "'") for _ in raw]
        now = int(time.time())
        def obj(i, n):
            return ('{"collector_event":"task_run","occured":"22-Dec-2026 10:00:00","user":"admin","tenant_uuid":'
                    '"00000000-0000-4000-8000-000000000001","task_name":"%s","target":"PC-%d","trigger":"ASAP"' % (names[i], n))
        lines, ok = [], True
        for n in range(rng.randint(1, 12)):
            i, k = rng.randrange(len(raw)), rng.random()
            if k < 0.35:
                lines.append('create"%s"%s"' % (keys[i], types[i]))
            elif k < 0.9:
                lines.append('assign"%s""%s' % (keys[i], obj(i, n)))
            else:
                lines.append(mutate_text(rng, 'assign"%s""%s' % (keys[i], obj(i, n))).replace("\n", " ").replace("\r", " "))
                ok = False
        def table(nk):
            return "".join('%s"%s"2026-12-0%d\n' % (keys[j], types[j], j % 9 + 1) for j in nk)
        case = {"lines": lines, "lines_ok": ok, "files_ok": True,
                "taught": table(rng.sample(range(len(raw)), rng.randint(0, len(raw)))),
                "learned": table(rng.sample(range(len(raw)), rng.randint(0, len(raw)))),
                "pending": "".join('%s"%d"%s\n' % (keys[j], now - rng.randint(0, 900), obj(j, 90 + j))
                                   for j in range(len(raw)) if rng.random() < 0.3),
                "unsent": "".join(obj(j, 80 + j) + ',"task_type":"Run command","task_type_source":"taught"}\n'
                                  for j in range(len(raw)) if rng.random() < 0.2)}
        if rng.random() < 0.25:
            case["files_ok"] = False
            f = rng.choice(["taught", "learned", "pending", "unsent"])
            case[f] = mutate_text(rng, case[f] or 'x"y"z\n')
            if f == "pending" and rng.random() < 0.5:
                case[f] += '%s"%s"%s\n' % (keys[0], rng.choice(["", "abc", "12x", "-", "1e3", " 5"]), obj(0, 99))
        return case

    def check(self, case):
        d = tempfile.mkdtemp(dir=self.tmp)
        state, sockp = os.path.join(d, "state"), os.path.join(d, "inject.sock")
        os.makedirs(state)
        for f, path in (("learned", os.path.join(state, "learned")), ("pending", os.path.join(state, "pending")),
                        ("unsent", os.path.join(state, "unsent")), ("taught", os.path.join(d, "taught"))):
            if case[f]:
                with open(path, "w", encoding="utf-8", errors="surrogateescape", newline="\n") as fh:
                    fh.write(case[f])
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        srv.bind(sockp)
        srv.settimeout(0.1)
        got, stop = [], threading.Event()
        def drain():                                    # the receiver's socket, read while the helper sends
            while not stop.is_set():
                try:
                    got.append(srv.recv(70000))
                except socket.timeout:
                    continue
                except OSError:
                    return
        reader = threading.Thread(target=drain, daemon=True)
        reader.start()
        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8", "ESETLOG_TASKS_STATE": state,
               "ESETLOG_INJECT_SOCKET": sockp, "ESETLOG_TASK_HOLD": "0", "ESETLOG_TASKS_TAUGHT": os.path.join(d, "taught")}
        data = ("\n".join(case["lines"]) + "\n").encode("utf-8", "surrogateescape")
        bad = []
        try:
            p = subprocess.run(["bash", self.et], input=data, capture_output=True, env=env, timeout=60)
        except subprocess.TimeoutExpired:
            stop.set()
            reader.join()
            srv.close()
            return ["hang: esetlog-tasks did not end within 60 s of the end of its input"]
        time.sleep(0.2)
        stop.set()
        reader.join()
        srv.close()
        err = p.stderr.decode("utf-8", "replace")
        if p.returncode != 0:
            bad.append("exit: esetlog-tasks ended with %d" % p.returncode)
        for ln in nl_lines(err):
            if SHELL_ERR.search(ln) or not self.ALLOWED_LOG.match(ln):
                bad.append("stderr: %s" % ln[:200])
                break
        pend = os.path.join(state, "pending")
        if os.path.exists(pend) and os.path.getsize(pend) > 0:
            bad.append("pending: runs still wait after the end of the input, with no wait asked for: %r" % open(pend, "rb").read()[:200])
        if case["lines_ok"] and case["files_ok"]:
            want = sum(1 for ln in case["lines"] if ln.startswith("assign")) + case["pending"].count("\n") + case["unsent"].count("\n")
            if len(got) != want:
                bad.append("count: %d objects sent, %d runs expected" % (len(got), want))
            for g in got:
                msg = g.split(b"esetlog-tasks: ", 1)[-1]
                try:
                    o = json.loads(msg.decode("utf-8"))
                    if o.get("task_type_source") not in ("taught", "learned", "unknown"):
                        raise ValueError("task_type_source %r" % o.get("task_type_source"))
                except (ValueError, UnicodeDecodeError, AttributeError) as e:
                    bad.append("json: an object sent is not a task_run object (%s): %r" % (e, msg[:200]))
                    break
            lp = os.path.join(state, "learned")
            if os.path.exists(lp):
                for ln in nl_lines(open(lp, encoding="utf-8", errors="surrogateescape", newline="").read()):
                    if not re.fullmatch(r'[^"]+"[^"]+"[0-9]{4}-[0-9]{2}-[0-9]{2}', ln):
                        bad.append("learned: a line out of format: %r" % ln[:200])
                        break
        shutil.rmtree(d, ignore_errors=True)
        return bad

    def smaller(self, case):
        for k in range(len(case["lines"])):
            if len(case["lines"]) > 1:
                yield dict(case, lines=case["lines"][:k] + case["lines"][k + 1:])
        for f in ("taught", "learned", "pending", "unsent"):
            if case[f]:
                yield dict(case, **{f: ""})
                ls = nl_chunks(case[f])
                if len(ls) > 1:
                    yield dict(case, **{f: "".join(ls[: len(ls) // 2])})
                    yield dict(case, **{f: "".join(ls[len(ls) // 2:])})


def extract(text, func):
    m = re.search(r"^" + func + r"\(\)\{.*?^\}", text, re.M | re.S)
    if not m:
        raise SystemExit("pair: %s() not found" % func)
    return m.group(0)


def parse_cfg(text):
    out = {}
    for ln in nl_lines(text):
        m = re.match(r"^([A-Z_][A-Z0-9_]*)=(.*)$", ln)
        if m:
            out[m.group(1)] = m.group(2)
    return out


def unq(v):
    """a value as the appliance's configuration writes it (KEY='value', KEY="value"), without its quoting"""
    out, i = [], 0
    while i < len(v):
        c = v[i]
        if c == "'":
            j = v.find("'", i + 1)
            if j < 0:
                return v
            out.append(v[i + 1:j])
            i = j + 1
        elif c == '"':
            j, buf = i + 1, []
            while j < len(v) and v[j] != '"':
                if v[j] == "\\" and j + 1 < len(v) and v[j + 1] in '"\\$`':
                    buf.append(v[j + 1])
                    j += 2
                else:
                    buf.append(v[j])
                    j += 1
            out.append("".join(buf))
            i = j + 1
        elif c == "\\" and i + 1 < len(v):
            out.append(v[i + 1])
            i += 2
        else:
            out.append(c)
            i += 1
    return "".join(out)


NAME = r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*"
STRICT = {
    "WAZUH_MANAGER": lambda v: re.fullmatch(r"[0-9.]+( [0-9.]+){0,4}", v) is not None and all(ip_ok(x) for x in v.split(" ")) and len(set(v.split(" "))) == len(v.split(" ")),
    "ESET_SYSLOG_SOURCES": lambda v: v == "" or list_ok(v), "ECOS_SOURCES": lambda v: v == "" or list_ok(v),
    "TEST_SOURCES": lambda v: v == "" or list_ok(v), "SSH_ALLOWED_FROM": lambda v: v == "" or list_ok(v),
    # split as the shell splits them, as esetlog set-dns and set-ntp take them (valid_ip_list), no line end
    "DNS_SERVERS": lambda v: "\n" not in v and 1 <= len(v.split()) <= 2 and all(ip_ok(x) for x in v.split()),
    "NTP_SERVERS": lambda v: "\n" not in v and len(v.split()) <= 2 and all(ip_ok(x) for x in v.split()),
    "HA_VIP": lambda v: re.fullmatch(IPV4.pattern + r"/([89]|[12][0-9]|30)", v) is not None and ip_ok(v.split("/")[0]),
    "UPDATE_HOUR": lambda v: re.fullmatch(r"[0-9]|1[0-9]|2[0-3]", v) is not None,
    "RETENTION_DAYS": lambda v: re.fullmatch(r"[7-9]|1[0-4]", v) is not None,
    "DISK_HIGHWATER": lambda v: re.fullmatch(r"[5-8][0-9]|9[0-5]", v) is not None,
    "AUTO_REBOOT": lambda v: v in ("yes", "no"),
    "EVENTS_MAX_MB": lambda v: re.fullmatch(r"[1-9][0-9]{0,5}", v) is not None,
    "CERT_DAYS": lambda v: re.fullmatch(r"[1-9][0-9]{0,5}", v) is not None,
    "WAZUH_AGENT_GROUP": lambda v: re.fullmatch(r"[A-Za-z0-9._-]{1,64}", v) is not None,
    "CERT_IP_SAN": lambda v: v == "" or ip_ok(v),
    "FQDN": lambda v: v == "" or ip_ok(v) or (len(v) <= 253 and re.fullmatch(NAME, v) is not None and re.search(r"[^0-9]", v.rsplit(".", 1)[-1]) is not None),
    "HA_PREFER": lambda v: v in ("", "a", "b"),
}
TAUGHT_LINE = re.compile(r'[^"]+"[^"]+"[0-9-]*')


def vip_ok(v, wan, gw):
    """the shared address as esetlog ha enable takes it: another free host address of the WAN subnet (neither its
    network nor its broadcast address), with its prefix"""
    if re.fullmatch(r"[0-9.]+/([89]|[12][0-9]|30)", v) is None or "/" not in wan:
        return False
    a, p = v.split("/")
    if not ip_ok(a) or p != wan.split("/")[1]:
        return False
    net, ip = ipaddress.ip_network(wan, strict=False), ipaddress.ip_address(a)
    return ip in net and ip not in (net.network_address, net.broadcast_address) and a != wan.split("/")[0] and a != gw


def off_lan(v, lan):
    """the addresses of a node list (valid ones) outside the LAN subnet: reached through a LAN-side gateway only"""
    net = ipaddress.ip_network(lan, strict=False)
    return [x for x in v.split(" ") if ip_ok(x) and ipaddress.ip_address(x) not in net]
SSH_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFUZZFUZZFUZZFUZZFUZZFUZZFUZZFUZZFUZZFUZZFUZZ fuzz@example"


class Pair(Target):
    name = "pair"
    SNAP = ("/etc/esetlog", "/var/ossec/etc", "/home/sysadmin/.ssh", "/var/lib/esetlog", "/var/lib/esetlog-tasks",
            "/etc/systemd/network", "/etc/chrony")
    WATCH = ("/etc/esetlog/config", "/etc/esetlog/tasks-taught", "/var/ossec/etc/authd.pass", "/home/sysadmin/.ssh/authorized_keys")

    def setup(self):
        if not (os.path.exists("/.dockerenv") or os.environ.get("CI") == "true"):
            raise SystemExit("pair: refused outside a throwaway container (it changes the appliance's files in /)")
        self.base = tempfile.mkdtemp(prefix="fuzz-pair-")
        for d in self.SNAP:
            dst = self.base + os.path.dirname(d)
            os.makedirs(dst, exist_ok=True)
            subprocess.run(["cp", "-a", d, dst + "/"], check=True)
        ha = open(os.path.join(LIB, "ha.sh"), encoding="utf-8").read()
        self.shared = re.search(r'^ESETLOG_HA_SHARED="([^"]*)"', ha, re.M).group(1).split()
        self.shared += re.search(r'^ESETLOG_HA_SHARED_LATER="([^"]*)"', ha, re.M).group(1).split()
        self.cfg0 = {k: unq(v) for k, v in parse_cfg(open("/etc/esetlog/config", encoding="utf-8").read()).items()}
        sync = open(os.path.join(LIB, "ha", "sync.sh"), encoding="utf-8").read()
        self.state_sh = 'RUN=$1\n' + extract(sync, "peer_state_ok") + "\n" + extract(sync, "peer_fields") + r'''
json=$(cat "$RUN/candidate.json")
if peer_state_ok "$json"; then printf '%s' "$json" > "$RUN/peer.json"; peer_fields; printf 'OK %s %s\n' "$P_SVER" "$P_IDVER"; else echo REFUSED; fi
'''
        self.merge_sh = 'ha_receiver_cat(){ cat -- "$@" 2>/dev/null; }\n' + extract(sync, "merge_tasks") + '\nmerge_tasks "$1"\n'
        self.env = dict(os.environ, PATH=self.args.stubs + ":" + os.environ.get("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"), HA_FROM_PEER="1")
        self.tmp = tempfile.mkdtemp(prefix="fuzz-pair-work-")

    def restore(self):
        for d in self.SNAP:
            if not d.startswith(("/etc/esetlog", "/var/ossec/etc", "/home/sysadmin/.ssh", "/var/lib/esetlog", "/etc/systemd/network", "/etc/chrony")):
                raise SystemExit("pair: refusing to replace %s" % d)
            subprocess.run(["rm", "-rf", "--", d], check=True)
            subprocess.run(["cp", "-a", self.base + d, os.path.dirname(d) + "/"], check=True)

    def teardown(self):
        self.restore()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def value_for(self, rng, k):
        if k in ("WAZUH_MANAGER", "ESET_SYSLOG_SOURCES", "ECOS_SOURCES", "TEST_SOURCES", "SSH_ALLOWED_FROM", "DNS_SERVERS", "NTP_SERVERS"):
            v = gen_list(rng)
            return v if rng.random() < 0.8 else rng.choice(["192.0.2.30", "192.0.2.10", "198.51.100.5", "192.0.2.255",
                                                            "192.0.2.0", "", "10.20.30.40"])
        if k == "HA_VIP":
            return rng.choice([gen_entry(rng), "198.51.100.21/24", "999.0.0.1/24", "198.51.100.300/24",
                               "198.51.100.10/24", "1.2.3.4/24", "198.51.100.0/24", "198.51.100.255/24",
                               "198.51.100.1/24"])
        if k in ("UPDATE_HOUR", "RETENTION_DAYS", "DISK_HIGHWATER", "EVENTS_MAX_MB", "CERT_DAYS"):
            return rng.choice([str(rng.randrange(-5, 200)), "", "08", "1e3", " 5", "5 ", "x", "9" * 20])
        v = self.cfg0.get(k, "")
        return mutate_text(rng, v or "x", rng.randint(1, 3)).replace("\n", " ") if rng.random() < 0.7 else rng.choice(["", "yes", "no", "$(id)", "a" * 300])

    def generate(self, rng):
        kind = rng.choices(["settings", "state", "merge"], [0.6, 0.25, 0.15])[0]
        if kind == "settings":
            keys = [k for k in self.shared if k in self.cfg0]
            lines = ["%s\t%s" % (k, b64(self.cfg0[k])) for k in keys]
            lines += ["__VERSION\t%d" % rng.randint(0, 99), "__FROM\tb"]
            for _ in range(rng.randint(1, 3)):
                op = rng.random()
                if op < 0.5:
                    k = rng.choice(keys)
                    lines = [ln for ln in lines if not ln.startswith(k + "\t")] + ["%s\t%s" % (k, b64(self.value_for(rng, k)))]
                elif op < 0.58:
                    k = rng.choice(keys)
                    lines = [ln for ln in lines if not ln.startswith(k + "\t")] + ["%s\t%s" % (k, rng.choice(["not base64!", "%%%", "YQ", "\u0105"]))]
                elif op < 0.64:
                    lines.append("%s\t%s" % (rng.choice(["HA_MODE", "LAN_ADDR", "ADMIN_USER", "WAZUH_AGENT_NAME", "X", "lower"]), b64("192.0.2.99")))
                elif op < 0.76:
                    good = 'Nightly scan"Run command"2026-12-01\nMail \'x\'"On-demand scan"2026-12-02\n'
                    lines.append("__TAUGHT\t" + b64(good if rng.random() < 0.4 else mutate_text(rng, good)))
                elif op < 0.82:
                    lines.append("__AUTHD\t" + b64(mutate_text(rng, "enroll-password-2")))
                elif op < 0.88:
                    lines.append("__SSHKEYS\t" + b64(SSH_KEY + "\n" if rng.random() < 0.5 else mutate_text(rng, SSH_KEY + "\n")))
                elif op < 0.94:
                    i = rng.randrange(len(lines))
                    lines[i] = lines[i].replace("\t", rng.choice(["", "\t\t", " ", "\t \t"]), 1)
                else:
                    del lines[rng.randrange(len(lines))]
            rng.shuffle(lines)
            return {"kind": "settings", "text": "\n".join(lines) + "\n"}
        if kind == "state":
            keys = ["node", "role", "sdig", "sver", "idfp", "idver", "idph", "tasks", "upd", "check", "vip", "fresh", "t", "since"]
            o = {}
            for k in rng.sample(keys, rng.randint(1, len(keys))):
                o[k] = rng.choice(["a", "b", "MASTER", "BACKUP", 0, 7, -1, 1.5, 10 ** 30, True, None, "",
                                   "$(touch CANARY)", "`touch CANARY`", "'; touch CANARY; '", '"; touch CANARY; "', "\n\nx",
                                   "a\\nb", {"x": 1}, [1, 2], "\u0105" * 50])
            text = json.dumps(o)
            if rng.random() < 0.15:
                text = mutate_text(rng, text)
            if rng.random() < 0.05:
                text = rng.choice(["[]", "1", '"x"', "null", "{", ""])
            return {"kind": "state", "json": text}
        good = 'Nightly scan"Run command"2026-12-01\nScan/Full"On-demand scan"2026-12-02\n'
        return {"kind": "merge", "learned": good if rng.random() < 0.3 else mutate_text(rng, good, rng.randint(1, 8))}

    def files(self):
        out = {}
        for f in self.WATCH:
            try:
                out[f] = open(f, "rb").read()
            except OSError:
                out[f] = None
        return out

    def check(self, case):
        self.restore()
        before = self.files()
        bad = []
        work = tempfile.mkdtemp(dir=self.tmp)
        try:
            if case["kind"] == "settings":
                path = os.path.join(work, "settings")
                with open(path, "w", encoding="utf-8", errors="surrogateescape", newline="\n") as fh:
                    fh.write(case["text"])
                try:
                    p = subprocess.run(["/usr/local/sbin/esetlog", "ha-apply-settings", path], capture_output=True, env=self.env, timeout=120)
                except subprocess.TimeoutExpired:
                    return ["hang: esetlog ha-apply-settings did not end within 120 s"]
                out = p.stdout.decode("utf-8", "replace")
                err = p.stderr.decode("utf-8", "replace")
                for ln in shell_errors(out + "\n" + err):
                    bad.append("shell-error: %s" % ln[:200])
                    break
                last = ([ln for ln in nl_lines(out) if ln.strip()] or [""])[-1]
                after = self.files()
                if p.returncode == 0 and last.startswith("OK settings applied"):
                    c0 = {k: unq(v) for k, v in parse_cfg((before["/etc/esetlog/config"] or b"").decode("utf-8", "surrogateescape")).items()}
                    c1 = {k: unq(v) for k, v in parse_cfg((after["/etc/esetlog/config"] or b"").decode("utf-8", "surrogateescape")).items()}
                    for k in sorted(set(c0) | set(c1)):
                        if c0.get(k) == c1.get(k):
                            continue
                        if k not in self.shared and k not in ("SSH_ADMIN_PUBKEY", "SSH_ADMIN_USER"):
                            bad.append("not-shared: the settings of the other node changed %s" % k)
                        elif k == "HA_VIP" and not vip_ok(c1.get(k, ""), self.cfg0.get("WAN_ADDR", ""), self.cfg0.get("WAN_GW", "")):
                            bad.append("taken: the settings of the other node set HA_VIP=%r, which esetlog ha enable refuses" % c1.get(k))
                        elif k in STRICT and not STRICT[k](c1.get(k, "")):
                            bad.append("taken: the settings of the other node set %s=%r, which esetlog refuses" % (k, c1.get(k)))
                        # a Wazuh node outside the LAN subnet needs this node's own LAN-side gateway (as esetlog
                        # set-wazuh); an SSH source outside it does not (as esetlog ssh-enable): it waits for a route
                        elif k == "WAZUH_MANAGER" and not self.cfg0.get("LAN_GW") and \
                                off_lan(c1.get(k, ""), self.cfg0["LAN_ADDR"]):
                            bad.append("taken: the settings of the other node set WAZUH_MANAGER=%r, a node outside the "
                                       "LAN subnet of this node, which has no LAN-side gateway (esetlog set-wazuh "
                                       "refuses it)" % c1.get(k))
                    t = after["/etc/esetlog/tasks-taught"]
                    if t is not None and t != before["/etc/esetlog/tasks-taught"]:
                        for ln in nl_lines(t.decode("utf-8", "surrogateescape")):
                            if not TAUGHT_LINE.fullmatch(ln):
                                bad.append("taught: a task type of the other node out of the format esetlog-tasks reads: %r" % ln[:120])
                                break
                elif p.returncode in (0, 1) and (last.startswith(("ERROR", "OK not applied")) or p.returncode == 1):
                    for f in self.WATCH:
                        if before[f] != after[f]:
                            bad.append("refused-changed: settings refused (%s) but %s changed" % (last[:80], f))
                else:
                    bad.append("answer: exit %d, %r" % (p.returncode, last[:160]))
            elif case["kind"] == "state":
                canary = os.path.join(work, "canary")
                text = case["json"].replace("CANARY", canary)
                with open(os.path.join(work, "candidate.json"), "w", encoding="utf-8", errors="surrogateescape", newline="\n") as fh:
                    fh.write(text)
                p = subprocess.run(["dash", "-c", self.state_sh, "fuzz", work], capture_output=True, timeout=30)
                out = (p.stdout + p.stderr).decode("utf-8", "replace")
                for ln in shell_errors(out):
                    bad.append("shell-error: %s" % ln[:200])
                    break
                if os.path.exists(canary):
                    bad.append("command: a value of the other node's state ran as a command")
                first = (nl_lines(out) or [""])[0]
                if first.startswith("OK"):
                    if not re.fullmatch(r"OK [0-9]+ [0-9]+", first):
                        bad.append("numbers: sver and idver are not numbers after peer_fields: %r" % first[:80])
                    try:
                        o = json.loads(text, parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))
                        scalar = isinstance(o, dict) and isinstance(o.get("node"), str) and \
                            all(isinstance(x, (str, int, float, bool)) or x is None for x in o.values())
                    except ValueError:
                        scalar = False
                    if not scalar:
                        bad.append("state: peer_state_ok takes %r" % text[:120])
                elif first != "REFUSED":
                    bad.append("answer: %r" % out[:160])
            else:
                path = os.path.join(work, "learned")
                with open(path, "w", encoding="utf-8", errors="surrogateescape", newline="\n") as fh:
                    fh.write(case["learned"])
                p = subprocess.run(["dash", "-c", self.merge_sh, "fuzz", path], capture_output=True, timeout=30)
                out = (p.stdout + p.stderr).decode("utf-8", "replace")
                for ln in shell_errors(out):
                    bad.append("shell-error: %s" % ln[:200])
                    break
                if not out.startswith("OK"):
                    bad.append("answer: %r" % out[:160])
                for ln in nl_lines(open("/var/lib/esetlog-tasks/learned", encoding="utf-8", errors="surrogateescape", newline="").read()):
                    if not re.match(r'[^"]+"[^"]+"', ln):
                        bad.append("learned: a merged line out of format: %r" % ln[:120])
                        break
        finally:
            shutil.rmtree(work, ignore_errors=True)
        return bad

    def smaller(self, case):
        if case["kind"] == "settings":
            ls = nl_lines(case["text"])
            for k in range(len(ls)):
                yield dict(case, text="\n".join(ls[:k] + ls[k + 1:]) + "\n")
        elif case["kind"] == "merge":
            ls = nl_chunks(case["learned"])
            for k in range(len(ls)):
                if len(ls) > 1:
                    yield dict(case, learned="".join(ls[:k] + ls[k + 1:]))


SAMPLES = ("test.json", "threat.json", "audit.json", "firewall.json", "hips.json", "web.json", "blocked.json",
           "incident.json", "inspect.json", "task-create.json", "task-assign.json", "ecos-audit.json", "ecos-test.json",
           "threat.cef", "threat.leef")
TEN = "00000000-0000-4000-8000-000000000005"


class Receiver(Target):
    name = "receiver"
    ROTATE = 1500

    def setup(self):
        self.dir, self.port = self.args.receiver, self.args.port
        self.ctx = ssl.create_default_context(cafile=os.path.join(self.dir, "tls", "ca.pem"))
        self.ctx.check_hostname = False
        sdir = os.path.join(self.src, "tests", "samples")
        self.samples = [open(os.path.join(sdir, f), "rb").read().replace(b"\r", b"").replace(b"\n", b"") for f in SAMPLES]
        self.test_json = self.samples[0]
        self.pos = {}
        self.n = 0
        self.start()

    def teardown(self):
        self.stop()

    def pid(self):
        try:
            return int(open(os.path.join(self.dir, "rsyslogd.pid")).read().strip())
        except (OSError, ValueError):
            return 0

    def alive(self):
        pid = self.pid()
        if not pid:
            return False
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False

    def start(self):
        p = subprocess.run(["rsyslogd", "-f", os.path.join(self.dir, "rsyslog.conf"), "-i", os.path.join(self.dir, "rsyslogd.pid")],
                           capture_output=True, timeout=60)
        for _ in range(100):
            try:
                self.send(b"")
                return
            except OSError:
                time.sleep(0.2)
        raise SystemExit("receiver: rsyslogd did not start: %s" % (p.stdout + p.stderr).decode(errors="replace")[-400:])

    def stop(self):
        pid = self.pid()
        if pid:
            try:
                os.kill(pid, 15)
            except OSError:
                pass
            for _ in range(50):
                if not self.alive():
                    break
                time.sleep(0.1)
        try:
            os.unlink(os.path.join(self.dir, "rsyslogd.pid"))
        except OSError:
            pass

    def rotate(self):
        self.stop()
        for sub in ("eset", "esetlog"):
            d = os.path.join(self.dir, sub)
            for f in os.listdir(d):
                os.unlink(os.path.join(d, f))
        self.pos = {}
        self.start()

    def send(self, data):
        with socket.create_connection(("127.0.0.1", self.port), timeout=10) as s:
            with self.ctx.wrap_socket(s) as t:
                if data:
                    t.sendall(data)
                # closed as a sender closes it, close_notify both ways: closed with the receiver's session tickets
                # unread, the socket would end in a reset, and the receiver would lose what it had not read yet
                t.settimeout(5)
                try:
                    t.unwrap()
                except (OSError, ssl.SSLError):
                    pass

    def new_lines(self):
        out = []
        d = os.path.join(self.dir, "eset")
        for f in sorted(os.listdir(d)):
            if not re.fullmatch(r"eset-[0-9]{8}-[0-9]{2}\.json", f):
                continue
            path = os.path.join(d, f)
            with open(path, "rb") as fh:
                fh.seek(self.pos.get(f, 0))
                data = fh.read()
            cut = data.rfind(b"\n") + 1
            self.pos[f] = self.pos.get(f, 0) + cut
            out += data[:cut].split(b"\n")[:-1]
        return out

    def message(self, rng):
        ts = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime())
        body = rng.choice(self.samples)
        if rng.random() < 0.3:
            body = b"\xef\xbb\xbf" + body
        if rng.random() < 0.15:
            body = body.rstrip(b"}") + b',"x_padding":"' + b"x" * rng.choice([7900, 8000, 32300, 32400, 64400, 64600, 70000]) + b'"}'
        if rng.random() < 0.55:
            body = mutate(rng, body)
        env = rng.choice([b"<15>1 %s %s ERAServer 74 - - " % (ts.encode(), TEN.encode()), b"<14>Jan  1 12:00:00 eset-host ERAServer[74]: ",
                          b"<14>1 %s eu1.ecos.eset.com ECOS - - - " % ts.encode(), b"", b"<190>1 %s - ERAServer 74 - - " % ts.encode()])
        if rng.random() < 0.04:
            return env + b"\xef\xbb\xbfHEARTBEAT"
        return env + body

    def generate(self, rng):
        conserve = rng.random() < 0.7
        frames = []
        for _ in range(rng.randint(1, 8)):
            m = self.message(rng) or b"x"
            if conserve:
                if rng.random() < 0.8:
                    frames.append({"f": "oc", "d": base64.b64encode(m).decode()})
                else:
                    m = m.replace(b"\n", b" ")
                    if not m.startswith(b"<"):
                        m = b"<14>" + m
                    frames.append({"f": "lf", "d": base64.b64encode(m).decode()})
            else:
                k = rng.choice(["oc", "lf", "raw", "len"])
                frames.append({"f": k, "d": base64.b64encode(m).decode(),
                               "n": rng.choice([0, 1, len(m) + rng.randint(1, 50), max(0, len(m) - rng.randint(1, 50)), 99999999])})
        return {"frames": frames, "conserve": conserve}

    @staticmethod
    def encode(fr):
        d = base64.b64decode(fr["d"])
        if fr["f"] == "oc":
            return b"%d " % len(d) + d
        if fr["f"] == "lf":
            return d + b"\n"
        if fr["f"] == "len":
            return b"%d " % fr["n"] + d
        return d

    def canary(self):
        self.n += 1
        mark = b"fuzzcanary%08d" % self.n
        body = self.test_json.replace(b"00000000-0000-4000-8000-000000000009", mark)
        m = b"<15>1 %s %s ERAServer 74 - - " % (time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime()).encode(), TEN.encode()) + body
        return mark, b"%d " % len(m) + m

    def check(self, case):
        if self.n and self.n % self.ROTATE == 0:
            self.rotate()
        bad = []
        if not self.alive():
            self.start()
        self.new_lines()
        data = b"".join(self.encode(f) for f in case["frames"])
        mark, can = self.canary()
        try:
            if case["conserve"]:
                self.send(data + can)
            else:
                try:
                    self.send(data)
                except OSError:
                    pass
                self.send(can)
        except OSError as e:
            bad.append("connection: the receiver refused the connection (%s)" % e)
        lines, seen, t0 = [], False, time.time()
        while time.time() - t0 < 20:
            lines += self.new_lines()
            if any(mark in ln for ln in lines):
                seen = True
                break
            time.sleep(0.05)
        if not seen:
            up = self.alive()
            bad.append("stopped: nothing written after this case (rsyslogd %s)" % ("running" if up else "ended"))
            if not up:
                self.start()
            return bad
        time.sleep(0.05 if case["conserve"] else 0.3)
        lines += self.new_lines()
        own = [ln for ln in lines if mark not in ln]
        for ln in own:
            if len(ln) > 65200:   # the agent forwards at most 65280 bytes of a line, less its label and file name
                bad.append("size: a line of %d bytes, more than the agent forwards" % len(ln))
                break
            try:
                text = ln.decode("utf-8")
            except UnicodeDecodeError as e:
                bad.append("utf8: a line that is not UTF-8 text (%s): %r" % (e, ln[:200]))
                break
            try:
                o = strict_json(text)
            except ValueError as e:
                # an event is written as received when libfastjson takes it (DESIGN.md, "BOM and framing"); what
                # the receiver writes itself is JSON
                if b'"collector_event"' not in ln and not re.search(rb"[\x00-\x1f]", ln) and fastjson_one_object(ln) \
                        and re.search(rb',"collector_id":"-?[0-9]+"[}]$', ln):
                    continue
                bad.append("json: a line that is not one JSON object (%s): %r" % (e, ln[:200]))
                break
            if not isinstance(o, dict):
                bad.append("json: a line that is not an object: %r" % ln[:200])
                break
            if "collector_event" not in o and not re.fullmatch(r"-?[0-9]+", str(o.get("collector_id", ""))):
                bad.append("id: an event without its collector_id: %r" % ln[:200])
                break
        want = sum(1 for f in case["frames"] if base64.b64decode(f["d"]))
        if case["conserve"] and len(own) != want:
            bad.append("count: %d lines written for %d frames" % (len(own), want))
        # a case that names what it must give: an event (a line without collector_event)
        if case.get("expect") == "event" and not any(b'"collector_event"' not in ln for ln in own):
            bad.append("event: the message was not written as an event")
        return bad

    def smaller(self, case):
        fr = case["frames"]
        for k in range(len(fr)):
            if len(fr) > 1:
                yield dict(case, frames=fr[:k] + fr[k + 1:])
        for k, f in enumerate(fr):
            d = base64.b64decode(f["d"])
            if len(d) > 16:
                yield dict(case, frames=fr[:k] + [dict(f, d=base64.b64encode(d[: len(d) // 2]).decode())] + fr[k + 1:])


TARGETS = {"receiver": Receiver, "tasks": Tasks, "pair": Pair, "addr": Addr}
SHARE = {"receiver": 0.4, "tasks": 0.2, "pair": 0.2, "addr": 0.2}


def shrink(t, case, bad, budget=60):
    kind = bad[0].split(":", 1)[0]
    end, tries, better = time.time() + budget, 0, True
    while better and time.time() < end and tries < 400:
        better = False
        for c in t.smaller(case):
            tries += 1
            if time.time() > end or tries >= 400:
                break
            b = t.run_cases([c])[0]
            if b and b[0].split(":", 1)[0] == kind:
                case, bad, better = c, b, True
                break
    return case, bad


def main():
    ap = argparse.ArgumentParser(description="fuzzing of the appliance's input handling (tests/fuzz/run.sh)")
    ap.add_argument("--src", required=True)
    ap.add_argument("--seconds", type=int, default=600)
    ap.add_argument("--seed", default="")
    ap.add_argument("--out", default="/tmp/fuzz-out")
    ap.add_argument("--stubs", default="/tmp/fuzz-stubs")
    ap.add_argument("--receiver", default="/tmp/fuzz-receiver")
    ap.add_argument("--port", type=int, default=16614)
    ap.add_argument("targets", nargs="*", default=list(TARGETS))
    args = ap.parse_args()
    seed = args.seed or str(random.SystemRandom().randrange(1 << 48))
    targets = [t for t in args.targets if t in TARGETS]
    if not targets or len(targets) != len(args.targets):
        print("fuzz: targets are %s" % " ".join(TARGETS))
        return 2
    os.makedirs(args.out, exist_ok=True)
    print("fuzz: seed %s, %d s, targets %s" % (seed, args.seconds, " ".join(targets)), flush=True)
    total = sum(SHARE[t] for t in targets)
    failed = 0
    for name in targets:
        t = TARGETS[name](args)
        t.setup()
        try:
            cdir = os.path.join(args.src, "tests", "fuzz", "cases", name)
            known = sorted(f for f in os.listdir(cdir) if f.endswith(".json")) if os.path.isdir(cdir) else []
            for f in known:
                c = json.load(open(os.path.join(cdir, f), encoding="utf-8"))
                bad = t.run_cases([c["case"]])[0]
                if bad:
                    failed += 1
                    print("  FAIL %s/%s: %s" % (name, f, bad[0]), flush=True)
            rng = random.Random("%s:%s" % (seed, name))
            end, n, found, report = time.time() + args.seconds * SHARE[name] / total, 0, 0, time.time() + 60
            while time.time() < end and found < 3:
                cases = [t.generate(rng) for _ in range(t.batch)]
                for c, bad in zip(cases, t.run_cases(cases)):
                    n += 1
                    if not bad:
                        continue
                    found += 1
                    failed += 1
                    c, bad = shrink(t, c, bad)
                    path = os.path.join(args.out, "%s-%s-%d.json" % (name, seed, found))
                    with open(path, "w", encoding="utf-8", newline="\n") as fh:
                        json.dump({"target": name, "seed": seed, "found": bad[0], "case": c}, fh, ensure_ascii=True, indent=1)
                        fh.write("\n")
                    print("  FAIL %s (case written to %s): %s" % (name, path, bad[0]), flush=True)
                    for more in bad[1:4]:
                        print("       also: %s" % more, flush=True)
                    if found >= 3:
                        break
                if time.time() > report:
                    print("  %s: %d cases so far" % (name, n), flush=True)
                    report = time.time() + 60
            print("%s: %d known cases, %d generated, %d failed" % (name, len(known), n, found), flush=True)
        finally:
            t.teardown()
    print("fuzz: %s" % ("every case passed" if not failed else "%d case(s) failed" % failed), flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
