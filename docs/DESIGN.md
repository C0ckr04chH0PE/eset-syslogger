# Design notes

## Why Debian 13 and not a smaller base

The Wazuh agent is the deciding component: official packages exist for Debian (and other mainstream distributions),
while Alpine support ended with Wazuh 4.9 and immutable systems (MicroOS, Fedora CoreOS, Flatcar, NixOS) have no
supported agent path. Debian's cloud image is small (the "generic" variant with the full kernel is about 440 MB and runs on every hypervisor;
the "genericcloud" variant with the reduced cloud kernel is available for Hyper-V/KVM-only setups), ships cloud-init, AppArmor and a hardened rsyslog unit, and is supported until 2028 (LTS 2030). After the first
boot the provisioning stack (cloud-init, netplan, python) is removed, which brings the installed footprint close to a
hand-built minimal system without giving up reproducibility.

## Why the unmodified cloud image plus a seed

The disk image never changes; everything specific to an installation (network, addresses, certificates, agent
enrollment, SSH key) is in a cloud-init seed: the seed ISO that `build.sh` generates from `config.env`, or the
NoCloud seed directory that the installer wizard writes onto the target disk next to the image. This keeps the
image generic and the installer simple (it writes the verified image, unpacks the payload and the configuration onto
it and adds the seed; the appliance configures itself on its first boot either way), and makes rebuilds cheap
(`--seed-only`). A later seed can replace the identity and the certificate of a running appliance
(`esetlog seed-apply`).

## Why files, not a socket into the agent

ESET requires a TLS syslog receiver; the Wazuh agent cannot terminate TLS syslog. rsyslog does, and the handover to
the agent can be done through files (tailed by the logcollector) or by injecting into the agent's queue socket.
The socket path was tested and discarded: rsyslog's `omuxsock` does not retry when the agent is down, so events
would be lost during agent restarts. Files are durable, inspectable, give the operator a local copy for
`RETENTION_DAYS`, and the agent reads them live. The receiver syncs every batch of events to the disk before it
takes the next one: a machine that loses its power (a node of an HA pair that fails hard, too) keeps what it had
received, and its agent delivers it when the machine is back. Without the sync the last half minute of events
could be only in the page cache, and the file would end in zeros after the restart.

## The Wazuh 4.x logcollector caveat

The logcollector opens a file it discovers at runtime at its end (like `tail -f`), regardless of
`only-future-events`. With hourly files that would lose the first lines of every hour. The appliance therefore
pre-creates the next hour's file empty 15 minutes early (`esetlog-precreate`), so the agent finds it at position 0;
a start of rsyslog waits until a running reader has registered the current file (`esetlog-wait-agent`); while no
reader follows the hourly files (agent stopped, starting or paused) the receiver keeps writing the file of that
moment, also across hour boundaries; and every start of the agent writes the read position of every file before
the reader runs (`esetlog-agent-prestart`, next section). Wazuh 5.0 changes this behaviour for files found at
runtime; the workaround is harmless there.

## Delivery to the manager

The Wazuh agent has no acknowledgement per event. A line the reader has taken from a file exists only in memory
(the reader's queue, a local socket, the agent's send buffer) until the manager has received it, while the read
position saved for the file has already moved past it. Whatever was in memory or on its way when a connection
broke, a process of the agent ended or a queue overflowed is gone without a trace, and the agent keeps reading
for a minute after the manager went silent. Narrowing these windows (pausing the reader early, never restarting
it under load) is not enough: against a node that died silently, everything read until the pause was lost.

The appliance therefore keeps its own account of what the manager has received and reads again from there
whenever something may have been lost. The account rests on the one answer the protocol gives: the manager
answers every keepalive of the agent, on the same connection and in order, so an answer to a keepalive that was
sent after an event proves that the event has arrived. Every two seconds the outage guard (`esetlog-watchdog`)
moves a checkpoint on by one step:

1. candidate: the read positions as the reader saved them, taken only when the way from the reader to the send
   buffer had been open for six seconds before that save (agent connected and answered, no agent lock, nothing
   waiting in the agent's local socket, reader running);
2. settled: the way has stayed open for four more seconds, so every line read up to those positions has reached
   the send buffer; the number of buffered messages is noted;
3. ready: those messages have left the buffer (it was seen empty since, or that many messages and more were
   sent);
4. confirmed: two keepalives were sent after that, the manager has answered after the second one and more than five
   seconds after the ready moment, all of it on the connection the candidate was taken on. An answer cannot be
   matched to its keepalive: a late answer to an earlier keepalive must not count (answers are taken to come
   within five seconds).

The confirmed positions are kept in `/var/lib/esetlog/delivered.json`, each with the inode of its file (a checkpoint
is taken only while every file is at least as long as its saved position, otherwise a rotation is under way). With a
keepalive every 2 seconds a checkpoint is confirmed 9 to 12 seconds after its positions were saved, and a new one
follows every 10 seconds. Every start of the agent puts the reader on the confirmed positions, with the SHA-1 Wazuh
checks for them, and on position 0 for a file nothing is confirmed of (`esetlog-agent-prestart`). What was read
after the confirmed positions is sent again. A power loss can leave a log the appliance writes without syncing (its
own system log, for example) shorter than the positions read before, or with NUL bytes where its last lines were;
the same inode marks it as the same file (the appliance rotates by making new files), and it is read on from the
confirmed position, or from its end when it is shorter than that, not from its beginning. Wazuh stores the SHA-1 of
a file line by line, each line only up to a NUL byte, but checks the one it is given over the bytes: the start hook
compares with both and gives the reader the second.

The guard restarts the agent, through its service and so through that start hook, whenever something has
happened that a checkpoint cannot vouch for: the connection to the manager was replaced, the agent reported a
message it dropped (a full queue or buffer, a refused socket, a failed send), the agent's processes were
restarted without the service (the manager can do that: an active response, a changed group configuration), a
process of the agent is missing, or a paused reader would continue with an event file it has never seen. The
result is delivery at least once: an event may arrive twice, and it is not lost between the appliance and the
manager as long as three assumptions hold: the manager answers a keepalive within five seconds (a later answer
could confirm a checkpoint too early), the lines read up to a candidate's positions reach the send buffer within
the four seconds of step 2, and the agent logs every message it drops. A confirmation means that the manager has
received the events; storing them in the indexer is the manager's side (the optional pipeline of `wazuh/` keeps one
document per event). When the confirmed positions cannot be given to a new reader, the agent does not start
(`esetlog-agent-prestart` fails and systemd tries again in 10 seconds): a reader started on its own positions could
skip what was read but not confirmed.

Four things keep the repeated part small:

* When the manager stops answering (keepalives going out for more than five seconds after its last answer, no answer
  for 25 seconds, or the agent not connected), the reader process is paused and the receiver keeps writing the file
  the reader already follows. Nothing more is read into memory. When the manager answers again and the agent still
  holds the connection it had before, nothing was lost on it and the reader is continued where it stopped, without
  any repetition. Only a connection that was replaced meanwhile leads to the restart described above.
* The reader is held back while the agent's send buffer fills up (8000 of its 20000 messages) and continued when
  it has emptied, so a backlog never overflows the buffer. One reading thread and a reader queue of 16384 lines
  (instead of four threads and 1024 lines) keep the reader from dropping lines while it catches up.
* While no reader follows the hourly files, the receiver stays with one file, so a backlog is in one file and
  not in many that would be read at the same time.
* An orderly stop or restart of a connected agent waits for a confirmation (at most 45 seconds). The reader is
  stopped as soon as the checkpoint has settled, so the next start repeats only what was read in the few seconds
  between the save of those positions and the stop of the reader. A reader that is paused during an outage is
  ended without being continued.

The receiver does not depend on any of this: rsyslog is not ordered after the agent and keeps accepting events
while the agent is paused, stopped or waiting for the manager.

The appliance's own logs go the same way with one difference: they are rotated. A rotation is allowed only while
the reader runs and a checkpoint was confirmed within the last two minutes to the agent processes that run now
(a confirmation from before their start says nothing about what they are reading again), and after a restart a
rotated file is recognised by its content and read from its beginning. The last seconds of an own log before a
rotation can still be lost when the connection breaks at that very moment; event files are never rotated.

## Several Wazuh nodes

The agent's own failover is used as it is: one `<server>` block per node, one node at a time, the next node when
the current one stops answering, no return by itself. While the agent runs nothing is added on top (no health
check that moves it, no restart that forces a return): each of these would restart the agent and make it send
again what the manager had not confirmed yet (previous section). The switch itself is, for the appliance, an
outage of the current node: the outage guard holds the reader until a node answers again, and because the agent
then has a new connection, to another node, it is restarted and reads again from the confirmed positions. What
the first node received in its last seconds can therefore arrive a second time through the next node. Only a
start of the agent is helped: the nodes that answer at that moment are written first, in the configured order,
so that the agent does not spend a minute and a half on a node that is down. The restart the guard makes after a
switch is the one exception to that order: the node the agent has just moved to is written first, so that the
restart does not lead back to the node it has just left.

Two values keep the switch from taking a quarter of an hour. The agent connects with a plain blocking `connect()`,
so an attempt at a node that is down lasts as long as the kernel repeats the SYN, about 130 seconds by default;
`net.ipv4.tcp_syn_retries = 3` ends it after about 19 seconds (eight SYNs: the kernel of Debian 13 adds the four
retries of `tcp_syn_linear_timeouts` one second apart), ample for a manager on the LAN or
behind a site-to-site link. And every `<server>` block carries `max_retries` 3 and `retry_interval` 10 instead of
the defaults 5 and 10. The agent then leaves a node that was shut down after about a minute and a half, and a node
whose services are stopped after about half a minute. Lower values would only move the agent away during every
short restart of a manager; the events wait on disk either way. A node that vanishes without closing its
connections is noticed when its keepalive answers stop: the agent sends a keepalive every 2 seconds
(`notify_time`) and gives the node up after a minute without an answer (`time-reconnect`), so it leaves that node
after about two minutes and forty seconds. A node that still accepts connections but answers nothing is left after
about five and a half minutes, because every attempt then waits a minute for the answer (`agent.recv_timeout`).
That internal option of the agent is left at its default: a busy manager may answer late, and a shorter wait would
move the agent away from it. The measured times and what arrived in each case: [wazuh/README.md](../wazuh/README.md)
section 3.

Enrollment has no address of its own (`<manager_address>` is not set) and follows the same list; a worker node
passes the request to the master. That is why the enrollment password has to be on every listed node.

A load balancer in front of the cluster is one address to the appliance, and nothing is added for it either. The
outage guard works on the agent's connection, whatever is at its other end: a node the balancer replaces is a
replaced connection (the agent is restarted and reads again from the confirmed positions), a node the balancer
does not replace is an outage (the reader is held until an answer comes). Which of the two happens is the
balancer's decision: one that only tries the port keeps a hanging node in use, and the events wait on disk
meanwhile. The measurements are in the same section of [wazuh/README.md](../wazuh/README.md).

## BOM and framing

ESET's RFC 5424 messages carry a UTF-8 BOM in front of the JSON. rsyslog's `mmjsonparse` fails on it in the
versions shipped by Debian 13; the configuration extracts the `{...}` object with `re_extract` and validates it with
`parse_json`, writing the original bytes. Octet-counted framing is handled by `imtcp`, with one worker thread (the
worker pool of rsyslog 8.2504 in Debian 13 has known races, fixed upstream in 8.2508); a frame above the 64 KB
message limit is truncated and its remainder discarded (`DiscardTruncatedMsg`) instead of being processed as a
message of its own.

Nothing that arrives is kept back from the manager. The agent forwards a line of an event file only as one JSON
object, so every message becomes one: a JSON event is written unchanged but for one added member, `collector_id` (a
hash of the event as received, which lets the manager's rules tell a copy delivered twice; wazuh/README.md); an
event that ESET shortened (and so left as damaged JSON) is written with the members that arrived complete, a mark
and the rest of the text; a heartbeat, a CEF or LEEF message and anything else are written as received inside a
small JSON object. Both syslog envelopes are accepted (RFC 5424 and BSD), and bytes that are not UTF-8 are replaced,
because one invalid byte would make the agent skip the line. Heartbeats are recognised by content before the tenant
filter.

## Kernel and firewall log

The receiver runs without access to the kernel log, and journald does not forward kernel messages to the syslog
socket, so the kernel's messages, the firewall's drop messages among them, never reach rsyslog. A separate small
service (`esetlog-fwlog`, service user `esetlog` in the group `systemd-journal`, no network) follows the kernel
messages of the journal and appends the `nft-drop-` lines to `/var/log/esetlog/firewall.log` and every other line
to `/var/log/esetlog/kernel.log`; the Wazuh agent reads both. After a restart it continues at the time of the
last line it wrote, so a boot's first kernel messages are not missed. An outbound drop in that log is meant to
stand for traffic nobody configured, so the appliance itself must send nothing the firewall drops: link-local name
resolution (LLMNR, multicast DNS) is off in the resolver, whose queries at every boot would otherwise be logged.

## Retention

Hourly files in UTC avoid daylight-saving collisions and make retention arithmetic trivial. Compression after one
day, and only of a file the manager has confirmed completely, keeps 7 days of events in a few hundred megabytes;
deletion is by age and additionally by size and disk usage, so the appliance does not fill up even if the volume is
higher than planned. The one exception is the file the receiver writes while no reader follows the hourly files:
it is never compressed or deleted, and a warning is logged when a limit cannot be held because of it.

## Updates with a default-deny firewall

The Debian mirrors are served by a CDN with changing addresses. Instead of allow-listing CDN ranges permanently, the
update window resolves the mirror names through the allowed resolvers, adds the addresses to a timed nftables set
and pins them in `/etc/hosts`, so apt connects exactly to the addresses that were opened. After the run the set is
flushed and the pins removed. `esetlog agent-upgrade` opens packages.wazuh.com the same way; apt verifies that
repository with the signing key shipped in the appliance, so no key is downloaded.

## HA pair: one shared address, not two destinations

ESET's consoles take one syslog destination per configuration and do not describe what they do with a destination
that refuses the connection (when they retry, whether they hold events for it), and ESET Cloud Office Security
requires a destination name that resolves to one fixed address. A pair whose standby node keeps its port closed
behind a second destination would leave the switchover to ESET's retry behaviour and show an error in the console
all the time. The pair therefore keeps one destination and moves the address: VRRP (keepalived) between the LAN
addresses, the shared address on the WAN side, the firewall accepting ESET's connections to the shared address only.
Both nodes start as standby and a node that comes back stays standby, so a node that flaps does not pull the address
back and forth. Each event reaches one node only; what a failed node had not delivered waits on its disk.

Everything the nodes have to agree on travels over one channel with one forced command on the receiving side: the
state of each node, the shared settings (the node that changed them last wins), the certificate (the newer one
wins), the client task types the active node learned, the requests of a switchover and of the update window. The
daemon that applies a request runs as root and checks it like the `esetlog` command would; the sshd that receives
it runs the forced command as an unprivileged user that can only drop requests into the inbox.

## ESET's products on the appliance: recommended, optional

The appliance is a security component itself, so it may be covered by ESET like the endpoints it reports on; it is
also a relay whose trust boundary is small. Installing ESET's agent widens it: the console can run commands on the
appliance, the products need outbound access, kernel modules and more memory. The appliance recommends them and shows
their state, but leaves the decision to the operator (`esetlog edr-recommend off`). The outbound path is limited to
the addresses of ESET's domains as they are resolved (a local resolver that fills a firewall set), so the rest of
the default-deny egress stays. The event store must be excluded from scanning: an event file that held a script
fragment from an alert could otherwise be quarantined before the Wazuh agent reads it. ESET's own logs live in
`/var/log/eset/RemoteAdministrator/`: the size of the event store counts the hourly event files only.

## Rules without suppression

The manager rules differentiate by severity, score and type and add time-based correlations (same threat on several
endpoints, repeated detections, bursts of EDR alerts, failed console logins), but they never drop or silence events.
Noise handling is left to the analysts and their own local rules.
