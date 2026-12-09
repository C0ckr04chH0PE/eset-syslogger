#!/usr/bin/env python3
# check-rules.py - offline checks of the Wazuh manager rules and the indexer pipeline in wazuh/ (no Wazuh needed)
#   python3 scripts/check-rules.py [rules file]
# The rules file parses the way Wazuh reads it (several top-level <group> elements, no "--" inside a comment); rule
# ids are unique and within the range of this project; levels are 0 to 16; every rule has a description; a
# correlation (frequency, if_matched_*) has its timeframe; every rule a rule builds on (if_sid, if_matched_sid) and
# every group it names (if_group, if_matched_group) is defined in the file, or is one of the stock Wazuh rules below.
# The pipeline is JSON with processors.
import json
import os
import re
import sys
import xml.etree.ElementTree as ET

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
RULES = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, 'wazuh', 'eset-syslogger-rules.xml')
PIPELINE = os.path.join(ROOT, 'wazuh', 'eset-syslogger-dedup-pipeline.json')
ID_RANGE = (100500, 100999)
STOCK = {700: 'Wazuh 0015-ossec_rules.xml (the agent log)', 4100: 'Wazuh 0900-firewall_rules.xml (firewall drops)'}

failed = 0


def ok(msg):
    print('OK   ' + msg)


def fail(msg):
    global failed
    failed += 1
    print('FAIL ' + msg)


def ids_of(text):
    return [int(x) for x in re.split(r'[,\s]+', (text or '').strip()) if x]


def names_of(text):
    return [x for x in re.split(r'[,|\s]+', (text or '').strip()) if x]


text = open(RULES, encoding='utf-8').read()
body = text.split('?>', 1)[-1] if text.lstrip().startswith('<?xml') else text
dashes = [c[:50] for c in re.findall(r'<!--(.*?)-->', body, re.S) if '--' in c]
if dashes:
    fail('rules: comments with "--" (Wazuh refuses the file): %s' % dashes[:3])
try:
    root = ET.fromstring('<rules>' + body + '</rules>')
except ET.ParseError as e:
    fail('rules: the file does not parse: %s' % e)
    sys.exit(1)
rules = root.findall('.//rule')
ok('rules: the file parses (%d rules)' % len(rules))

ids = [int(r.get('id')) for r in rules]
dup = sorted({i for i in ids if ids.count(i) > 1})
if dup:
    fail('rules: ids used twice: %s' % dup)
else:
    ok('rules: every id once')
out = [i for i in ids if not ID_RANGE[0] <= i <= ID_RANGE[1]]
if out:
    fail('rules: ids outside %d-%d: %s' % (ID_RANGE + (out,)))
else:
    ok('rules: ids within %d-%d' % ID_RANGE)

levels = [(r.get('id'), r.get('level')) for r in rules if not (r.get('level') or '').isdigit() or not 0 <= int(r.get('level')) <= 16]
if levels:
    fail('rules: levels outside 0-16: %s' % levels[:5])
else:
    ok('rules: levels 0 to 16')
nodesc = [r.get('id') for r in rules if not (r.findtext('description') or '').strip()]
if nodesc:
    fail('rules: without a description: %s' % nodesc[:5])
else:
    ok('rules: every rule has a description')

notime = [r.get('id') for r in rules
          if (r.get('frequency') or r.find('if_matched_sid') is not None or r.find('if_matched_group') is not None)
          and not r.get('timeframe')]
if notime:
    fail('rules: correlations without a timeframe: %s' % notime[:5])
else:
    ok('rules: every correlation has its timeframe')

groups = set()
for g in root.iter('group'):
    groups.update(names_of(g.get('name', '').replace(',', ' ')))
for r in rules:
    for g in r.findall('group'):
        groups.update(names_of(g.text))
local = set(ids)
missing, stock_used = [], set()
for r in rules:
    for tag in ('if_sid', 'if_matched_sid'):
        for e in r.findall(tag):
            for i in ids_of(e.text):
                if i in local:
                    continue
                if i in STOCK:
                    stock_used.add(i)
                else:
                    missing.append('%s %s -> %d' % (r.get('id'), tag, i))
    for tag in ('if_group', 'if_matched_group'):
        for e in r.findall(tag):
            for n in names_of(e.text):
                if n not in groups:
                    missing.append('%s %s -> %s' % (r.get('id'), tag, n))
if missing:
    fail('rules: references to rules or groups defined nowhere: %s' % missing[:5])
else:
    ok('rules: every if_sid, if_matched_sid, if_group and if_matched_group resolves (stock Wazuh rules used: %s)'
       % ', '.join('%d %s' % (i, STOCK[i]) for i in sorted(stock_used)))

try:
    p = json.load(open(PIPELINE, encoding='utf-8'))
    if isinstance(p.get('processors'), list) and p['processors']:
        ok('pipeline: JSON with %d processors' % len(p['processors']))
    else:
        fail('pipeline: no processors')
except (OSError, ValueError) as e:
    fail('pipeline: %s' % e)

sys.exit(1 if failed else 0)
