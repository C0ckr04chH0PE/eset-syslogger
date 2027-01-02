# HA pair

Two appliances can run as a pair: one shared address on the WAN side, held only by the active node. ESET keeps one
destination (the public name or address your edge forwards to the shared address), so nothing changes in the ESET
consoles. When the active node fails, the standby node takes the shared address within seconds; a node that comes
back stays standby and does not take the address back.

```
 ESET PROTECT, ESET Cloud Office Security: one destination (name or public IPv4, port 6514)
                                  |
          edge firewall or router: TCP 6514 forwarded to the shared address
                                  |
 WAN/DMZ ===+=====================+=======================+====
            |           shared address (VRRP)              |
   eth0: node A + shared address                    eth0: node B
   +---------------------------+              +---------------------------+
   | node A: ACTIVE            |  VRRP (LAN)  | node B: STANDBY           |
   | receives and forwards     |  channel     | ready to take over        |
   +---------------------------+  (LAN)       +---------------------------+
   eth1: LAN                                        eth1: LAN
 LAN     ===+============================================+====
            |                                            |
   Wazuh manager or cluster: two agents (e.g. eset-syslogger-a and eset-syslogger-b)
```

## Requirements

* Two appliances installed from the same ISO, each with its own WAN and LAN address.
* The WAN interfaces of both nodes on one network segment (the shared address moves between them with gratuitous
  ARP), the LAN interfaces in one subnet (VRRP and the channel between the nodes run there).
* A free address of the WAN subnet as the shared address; the edge forwards TCP 6514 to it (or it is the public
  address itself).
* The hypervisor lets the shared address move: keepalived uses the nodes' own MAC addresses (no MAC spoofing on
  Hyper-V); with an IP filter on the virtual switch (for example the Proxmox firewall's IP filter) the shared address
  has to be allowed. Public clouds that do not pass gratuitous ARP (Azure, AWS) need another way to move the address.

## Installation

1. Install **node A**: in the wizard's network part choose "HA pair, node A", enter node B's LAN address, the shared
   address with its prefix and a pairing password (16 characters or more). Everything else is asked as for one
   appliance; node A creates the certificate of the pair.
2. Install **node B**: choose "HA pair, node B", enter node A's LAN address, the same shared address and the same
   pairing password. Node B does not ask for the identity, the ESET services and test sources, retention, update
   hour, agent group, enrollment password or certificate: it takes them from node A.
3. At its first start each node waits for the other one. They pair with the password (TLS with a key derived from
   it: the password is never sent; it is deleted from the configuration once the nodes have exchanged their channel
   keys). Node A then sends its certificate and settings to node B. Node B's Wazuh agent starts once node A's
   settings have brought it the enrollment password: until then the banner, `esetlog status` and `esetlog doctor`
   show `wazuh-agent` as not active (doctor says why), the self-check warns at most every hour that the agent has no
   enrollment password or key yet (rule 100597; an agent from Wazuh 4.2 on brings these warnings to the manager once
   it runs), and the manager sees no enrollment without a password.
4. ESET: configure the consoles as for one appliance, with the name or public address that leads to the shared
   address. Wazuh: two agents, one per node, in the same group.

Unattended installation: `HA_MODE` (`single`, `a` or `b`), `HA_PEER` (the other node's LAN address), `HA_VIP`
(shared address with prefix), `HA_PAIR_PASSWORD`; optional `HA_PORT` (channel, default 6515; the pairing uses
the next port), `HA_VRID` (VRRP router id, default 65, unique on the LAN segment), `HA_PREFER` (`a` or `b`, see
"Updates").

An appliance that runs alone becomes a node with `esetlog ha enable a|b <LAN address of the other node>
<shared address/prefix>` (host addresses, as the installer takes them: neither the network nor the broadcast address
of the LAN or the WAN subnet): as node A it keeps its certificate (nothing to change in the ESET consoles once the
edge forwards to the shared address), as node B it takes node A's.

ESET's products on the nodes ([EDR.md](EDR.md)): the wizard of each node offers them (the link of an installer
from ESET PROTECT, installed at the first start), or `esetlog edr-install` later on each node, the standby node
first. Each node is a device of its own in ESET PROTECT.

### Replacing a node

Install the failed node again from the ISO with the same mode, addresses and a pairing password (the answers file
`esetlog config-export` wrote on that node holds them, but the passwords; the export of the other node holds the
shared settings too: change `HA_MODE` and the addresses), then run `esetlog ha pair` with the same password on the
node that kept running. A node installed from scratch is fresh: until it holds the same certificate and settings as
the other node, the node that kept running wins, so the reinstalled node takes the certificate of the pair (the one
the ESET consoles trust) and the shared settings from it; two fresh nodes take node A's. Node A also holds the key of
the root CA: export it after the first installation (`esetlog cert-export-ca`) and import it on a reinstalled node A
(`esetlog cert-import-ca`), or renewals of the server certificate need a new root CA in the ESET consoles.

## Roles

keepalived decides the role (VRRP between the LAN addresses, unicast, an advertisement every second):

| Role | Meaning |
|---|---|
| active (MASTER) | holds the shared address; ESET connects to it; the firewall accepts TCP 6514 only to the shared address |
| standby (BACKUP) | receives nothing (ESET cannot reach it); takes the address when the active node stops advertising for about 3.5 seconds |
| not eligible (FAULT) | its health check fails, or it is held as standby for maintenance |

A node is eligible while the receiver listens on 6514 and completes a TLS handshake, the firewall is loaded, it
presents the certificate of the pair and it is not held (the health check runs every 5 seconds). The active node
gives the address up when its WAN link goes down, when its health check fails three times in a row (for example
the receiver does not listen for about 15 seconds), when its LAN link goes down (VRRP runs there: keepalived
reports a fault, the other node takes the address after about 3.5 seconds; a node without LAN could not reach the
manager anyway), or when its Wazuh agent has had no manager for 5 minutes while the other node's agent has one (the
events received until then stay on its disk and are delivered when its LAN is back). A manager that is down for
both nodes moves nothing: both agents wait, the active node keeps receiving and the events wait on its disk.
When the LAN link of both nodes goes down at once (a switch the nodes are plugged into), neither node is eligible and
nobody holds the shared address until the LAN is back. ESET keeps its events meanwhile and sends them afterwards
(nothing was lost in the tests), and the manager, on the LAN side, could not be reached during that time anyway.
When the LAN between the nodes is cut but both links stay up (a switch behind the hypervisors' virtual switches,
which keep the links of their machines up), VRRP and the channel are both silent: node B takes the address as from a
failed node A, finds it answering from node A as well and gives way (below), and from then on it is not eligible
while the shared address answers from another machine ("the shared address answers from another machine and node A
does not answer on the channel"), so node A keeps the address. A node A that fails stops answering, and node B takes
over. A node B that starts during such a cut, before it ever heard from node A, still takes the address and gives
way again every five minutes.
Both nodes start as standby; when they start together, the node whose health check passes first takes the address
(in the tests about 20 seconds after the power came back); a node that comes back does not take the address back.
When both nodes hold the address (VRRP blocked between them while the channel works, or the shared address
answering from two machines), node B gives way for five minutes and node A, while the channel works, announces the
address again at once.

Events: each event reaches one node only, so the pair adds no duplicates. When the shared address moves, ESET's
connection breaks and ESET connects again to the same address, now on the other node. What the failed node had
received but the manager had not confirmed stays on its disk and is delivered when it comes back (delivery at least
once, as on one appliance). The nodes do not copy events to each other: a node that never comes back takes along
what it had not delivered (seconds of events while the manager answers; everything it received since the manager
stopped answering otherwise), so keep its disk when you replace a failed node. A backup of the node's virtual
machine or the hypervisor's replication of its disk keeps those events too, and a disk that survived starts in a new
machine with the node's MAC addresses ([OPERATIONS.md](OPERATIONS.md), "Restoring an appliance"). What a sender
writes into its connection while the address moves reaches neither node.
In the drills, at five test events a second: up to three events in a planned switchover, a WAN link failure or a
stopped receiver, and the events of the 3.5 seconds until the standby node notices that the active node went down
(19 events). In the release tests of 1.1.1, at twenty a second: 23 events (1.2 seconds) in the switchover of a pair
upgrade, and 95 (4.8 seconds) when the active node lost its power; in the tests of 1.2.0 on virtual machines
(`tests/vm`), at the same rate: 17 events (0.9 seconds) and 68 (3.4 seconds). Whether ESET sends such an event
again is not documented by ESET. Copies of events, sent again by the appliance or by ESET, can be stored only once
in the Wazuh indexer ([wazuh/README.md](../wazuh/README.md), section 6), and a copy of an alert that mails is not
mailed again within 15 minutes, except in the cases that section 1 there names (repeat rules).

ESET PROTECT does not connect again at once. Tests with ESET PROTECT in the cloud showed that it notices the broken
connection only when it writes into it (the next heartbeat or event, which the other node refuses), and it opens a
new connection only when it has an event to deliver (a detection, an audit entry, an ESET Inspect event): heartbeats
alone do not bring it back, and while it has no connection none arrive. So the switchover takes seconds on the pair,
but ESET's events flow again with its next event: in a tenant with many devices soon, in a quiet one after many
minutes (2 to 22 minutes in the tests). ESET kept the events of that time and delivered them after it had connected
again (test detections created during the switchover all arrived; one of them twice). The same happens on one
appliance whenever its receiver restarts. The self-check counts the time without a heartbeat from the moment a node
became active and warns after 30 minutes (`HEARTBEAT_MAX_MIN`); the silence of a service or an event type that came
every day likewise ([OPERATIONS.md](OPERATIONS.md), "What ESET sends": each node keeps its own summary).

## The channel and what the nodes keep in step

The nodes talk over a dedicated sshd on the LAN address (port `HA_PORT`, 6515): the other node's address only
(firewall), its key only, one forced command (`esetlog-peer`), nothing forwarded, no shell. The pairing uses the
next port while the nodes are not paired. Over the channel each node publishes its state every two seconds; changes
go as requests into the other node's inbox, where its daemon (`esetlog-ha`, root) checks and applies them.

| Kept in step | How |
|---|---|
| shared settings: ESET services and sources, tenants, test sources, Wazuh nodes and group, enrollment password, retention, event cap, disk high-water mark, mirrors, update hour, automatic restart, shared address, the delivery guard's setting (`DELIVERY_GUARD`), client task types set by hand | an `esetlog set-...` on either node goes to the other node, and so does a change by hand in `/etc/esetlog/config`; the node that changed last wins (a change counts as later than the settings the node took from the other one, whatever the two clocks say), and a node that was unreachable gets the change when it answers again; when both nodes changed before either heard of the other, the later change wins and `esetlog` on the other node says that its change will be undone (exit 1) |
| the server certificate (with its key and the root CA) | node A's at the pairing; afterwards the certificate that changed last on a node (`esetlog cert-renew` on the node that holds the CA key, a restored backup) goes to the other node: the time of its file decides, and a certificate taken over keeps the sender's time |
| client task types learned from the console | the active node (only it gets the audit log) sends them every ten minutes |
| DNS resolvers, time servers, time zone | `esetlog set-dns`, `set-ntp`, `set-timezone` on either node (both nodes reach them through the same WAN segment) |
| administrative SSH: allowed sources, password login, the administrator's public keys | `esetlog ssh-enable`, `ssh-keys-only`, `ssh-disable` on either node; keys added with `ssh-copy-id` go along as well (each node puts them into its own administrator account, and its login mode stays as it is: a password login stays on until `esetlog ssh-keys-only`) |

A node applies what the other node sends as the same `esetlog set-...` does where it was typed: the firewall
follows the sources, resolvers, time servers, Wazuh nodes, mirrors, SSH sources and the shared address, and the
receiver restarts only for what it accepts (the ESET, ECOS and test sources and the tenants), so a change of the
others does not break ESET's connection to the active node.

Per node: addresses, host name, administrator account (name and password), LAN gateway, Wazuh agent name. Node B
answers the wizard's network, time and SSH questions for its own first start; after the pairing node A's values
apply on it. As the LAN gateway is a node's own, a node refuses Wazuh nodes outside its LAN subnet from the other
node while it has none (set it there first, `esetlog set-lan-gw`), as `esetlog set-wazuh` does; SSH sources outside
the subnet it takes, and reaches them once it has a gateway.
The root CA key stays on the node where it was created (node A) or imported.

## Updates

The daily update window runs in step on both nodes, so that one of them always holds the shared address:

1. The standby node updates first (asked by the active node, or started by its own timer) and restarts if the
   update needs it; it reports whether it came back healthy (a report written after midnight counts for a window
   that began before it).
2. The active node then installs what has to be installed. Packages that restart the receiver or need a restart of
   the machine (also one that a power cut or a restart left half-installed while dpkg unpacked it: a kernel, for
   one), and a restart that is still due (deferred by an earlier window, or asked for by a package), go in only after
   the active node handed the shared address to the already updated node; the role does not come back. What every
   window does first, on either node and so before the handover, is the exception: it finishes what such a cut left
   unconfigured (`dpkg --configure -a`) and installs again a package the appliance needs that such a cut left
   half-installed (rsyslog, for one), or that is missing; the restart of the machine they need follows the handover.
   When apt cannot plan the upgrade (a Wazuh agent left half-installed: [OPERATIONS.md](OPERATIONS.md),
   "Troubleshooting"), the active node's window fails (`ERROR: apt-get dist-upgrade cannot be planned`, rule 100593;
   while the list of Wazuh's repository that the cut left is there, already at `apt-get update`) and updates nothing.
3. If the standby node does not come back healthy within 15 minutes, the active node does not update that day
   (rule 100653 or 100659, mail).

A node that took the shared address during its own window (the other node failed meanwhile) hands it over before
its restart; when the other node does not take it, the node keeps the address and defers the restart to the next
window (`reboot deferred` in `/var/log/esetlog/update.log`; an upgrade of the appliance with `AUTO_REBOOT=no` then
waits for a restart by hand, and its check with it).

An upgrade of the appliance itself (`esetlog upgrade <package>` on either node, [OPERATIONS.md](OPERATIONS.md),
"Upgrading the appliance") goes the same way at once: the other node receives the package over the channel and
checks its signature, the standby node upgrades and restarts, and the active node hands the shared address over and
upgrades only when the standby node runs the new version and is healthy. When the standby node runs a window of its
own at that moment (started by its timer), the active node waits until it has ended, at most an hour, and asks
then; `esetlog upgrade` while a window runs keeps the package and says that the next window installs it.

An upgrade of the pair can stop half-way: the standby node runs the new version, the active node the old one. The
upgraded node reports only after half a minute of passing checks, and from 1.2.0 on the active node asks it for
five minutes to take the shared address before it gives up (a node of version 1.0 or 1.1 asks once, so an upgrade
from these versions stops when the other node is not ready at that moment). The pair works on two versions, and
nothing is lost. `esetlog ha status` shows the version of both nodes; the update log of the node that stopped
says `UPDATE STOPPED` and why (rule 100659), and the self-check of the upgraded node warns once the two versions
have lasted a quarter of an hour. To finish, run the upgrade again on the node that still runs the older version
(`esetlog upgrade <package>`): the other node answers that it runs the version already, and the upgrade goes on
from there. If the node with the older version is the standby one, hand the shared address to it first
(`esetlog ha switchover` on the active node).

`esetlog ha prefer a` (or `b`; `HA_PREFER` in an answers file) makes one node the preferred active node: after both
nodes are updated, the role goes back to it. A node whose other node does not answer installs updates but does not
restart while it holds the shared address.

## Operation

| Command | What it does |
|---|---|
| `esetlog ha role [--short]` | the role of this node: MASTER (active, holds the shared address), BACKUP (standby), FAULT (not eligible, with the reason), STOPPED; `--short` prints the word only (SINGLE on an appliance without a pair, UNPAIRED before the pairing), for scripts |
| `esetlog ha status` | both nodes, the role, the health check, the channel, settings and certificate in step, updates |
| `esetlog ha switchover [--force]` | the active node hands the shared address to the other node (planned) |
| `esetlog ha hold on` / `off` | keep this node standby for maintenance (an active node hands over first) / eligible again |
| `esetlog ha sync` | send this node's shared settings and certificate to the other node |
| `esetlog ha pair` | pair again (after a node was reinstalled), with a new pairing password on both nodes |
| `esetlog ha prefer a\|b\|none` | the preferred active node, which takes the role back after the daily update of both nodes (none: the role stays where it is) |
| `esetlog ha log [n]` | the events of the pair on this node |

The role of the node is the first line under the title of the status banner on the console and of the message
shown at an SSH login, with keepalived's names (`HA ROLE: MASTER (active), node B: holds the shared address ...` or
`HA ROLE: BACKUP (standby), node A: takes over ... if node B fails`); both are rewritten within seconds when the
role changes. The banner also shows the role of the other node; `esetlog doctor` checks the pair (paired, exactly
one active node, the same certificate and settings); the self-check reports what lasts. Rules 100650-100662 in
[wazuh/README.md](../wazuh/README.md): a takeover without a plan, both or neither node active and a stopped update
are mailed (level 12).

## Security

* The pair is one trust zone: over the channel a node reads the other's state, sends it settings and the
  certificate, and asks it for a switchover or an update. A compromised node can do that much to the other one
  (and holds the same server key anyway). Every request is checked by the receiving node as the `esetlog` command
  for it would check it.
* VRRP has no strong authentication: the firewall accepts it only from the other node's LAN address. A machine that
  can send with that address on the LAN can move the shared address (an interruption of the reception, not access
  to the events).
* The pairing password exists only until the pairing; a new pairing needs it on both nodes again.
