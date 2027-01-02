# Design notes

## Why Debian 13 and not a smaller base

The Wazuh agent is the deciding component: official packages exist for Debian (and other mainstream distributions),
while Alpine support ended with Wazuh 4.9 and immutable systems (MicroOS, Fedora CoreOS, Flatcar, NixOS) have no
supported agent path. Debian's cloud image is small (the "generic" variant with the full kernel is about 440 MB and
runs on every hypervisor; the "genericcloud" variant with the reduced cloud kernel is available for Hyper-V/KVM-only
setups), ships cloud-init, AppArmor and a hardened rsyslog unit, and is supported until 2028 (LTS 2030). After the
first boot the provisioning stack (cloud-init, netplan, python) is removed, which brings the installed footprint
close to a hand-built minimal system without giving up reproducibility.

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
the agent can be done through files (read by the agent's logcollector) or by injecting into the agent's queue
socket. The socket path was tested and discarded: rsyslog's `omuxsock` does not retry when the agent is down, so
events would be lost during agent restarts, and the socket is internal to the agent. Files are durable, inspectable,
give the operator a local copy for `RETENTION_DAYS`, and every agent version reads them. The receiver syncs every
batch of events to the disk before it writes the next one: a machine that loses its power (a node of an HA pair that
fails hard, too) keeps what it had written, and it is delivered when the machine is back. Without the sync the last
half minute of events could be only in the page cache, and the file would end in zeros after the restart. What the
receiver has read from a connection and not written yet waits in its queue, up to 5000 events in memory and more on
the disk: at the usual rates that is nothing or the last few events, but while events arrive faster than the disk
takes them, a power loss costs what waits there, although ESET has sent it ([DEPLOYMENT.md](DEPLOYMENT.md),
"Sizing", has the rates).

## Why the appliance feeds the agent

The receiver writes hourly event files (`/var/log/eset/eset-YYYYMMDD-HH.json`, UTC) that the agent never reads. The
delivery guard (`esetlog-watchdog`) copies their lines, in order, into a feed file the agent is told to read
(`/var/log/eset/feed/eset-<time>-<n>.json`), a dose at a time. Reading the event files directly would tie the
appliance to the behaviour of one agent version, and the versions differ:

* the logcollector opens a file it finds while it runs at the file's end, whatever `only-future-events` says: the
  first lines of a new hourly file, or of any file written while the agent was stopped, would be skipped;
* agents before 4.12.0 drop the line that follows a full batch of `logcollector.max_lines` lines read from one file in
  one go, without a trace (`tests/agent-contract` showed it on every version from 4.0 to 4.11);
* the agent keeps its read positions in an internal file whose form Wazuh does not document, and a restarted agent
  takes up a file where that file says, not where the manager has confirmed;
* the agent's processes, sockets and files changed their names over the versions (`ossec-` before 4.2, the local
  sockets between 4.14.9 and 4.14.11).

The feed leaves all of this to the appliance. A feed file is created empty and written only once the agent's reader
holds it open, so it is read from its start, and no feed file name is ever used again, so no read position an agent
kept for an earlier file applies to it. A dose has at most 500 lines, a quarter of what the reader takes from one
file in one go (2000): no agent meets a full batch of the feed, even a slow one that finds several doses at once.
The next dose follows only once the reader has read the last one. The appliance decides what the agent reads and
when; of the agent it needs only what every version does with a log file it is told to read.

## Delivery to the manager

The Wazuh agent has no acknowledgement per event. A line the reader has taken exists only in memory (the reader's
queue, a local socket, the agent's send buffer) until the manager has received it, and whatever was in memory or on
its way when a connection broke, a process of the agent ended or a queue overflowed is gone without a trace. The
appliance therefore keeps its own account of what the manager has received, and feeds again from there whenever
something may have been lost. The account rests on the one answer the protocol gives: the manager answers every
keepalive of the agent (every 2 seconds), on the same connection and in order, so an answer to a keepalive sent after
an event proves that the event has arrived. At every look (every second; every five seconds while everything fed has
been read and confirmed and nothing waits to be fed, as the limits below count seconds, not looks) the guard moves a
checkpoint on by one step:

1. candidate: the reader has read everything fed so far, the way to the manager has been open for six seconds (the
   manager answering, the reader holding the feed file, nothing waiting in the agent's local socket); the positions
   fed in the event files are noted;
2. settled: the way has stayed open for four more seconds, so the lines of those doses have reached the agent's send
   buffer; the number of buffered messages is noted;
3. ready: those messages have left the buffer (it was seen empty since, or that many messages and more were sent);
4. confirmed: the manager has answered a keepalive sent after "ready", more than five seconds after it, on the
   connection the candidate was taken on. An answer cannot be matched to its keepalive: a late answer to an earlier
   keepalive must not count (answers are taken to come within five seconds).

The confirmed positions are kept in `/var/lib/esetlog/delivered.json` (the one before as `delivered.json.prev`), each
with the inode of its event file. A checkpoint is confirmed about ten seconds after its doses were read, and a new
one follows as soon as there is something new.

The guard feeds again from the confirmed positions (a rewind: a new feed file, every event file from its confirmed
position) whenever something may have been lost: the agent's connection to the manager was replaced, another process
of the agent holds the feed file or the connection (a crash, a restart without the service, an upgrade), the agent
dropped a message (its reader's statistics count one, its send buffer is full, or its log tells of one), the reader
passed over lines (it is at the end of the feed and counts fewer lines than were fed), or the feed file is not as the
guard left it. Nothing is confirmed and nothing fed between such a moment and the rewind; at most one rewind follows
in 30 seconds. Every start of the agent is such a moment too: its start hook (`esetlog-agent-prestart`) gives it a new
feed file and has the guard feed from the confirmed positions. Nothing is written to the agent's own files. The
result is delivery at least once: an event may arrive twice, and it is not lost between the appliance and the manager
as long as three assumptions hold: the manager answers a keepalive within five seconds (a later answer could confirm
a checkpoint too early), the lines read reach the send buffer within the four seconds of step 2, and a message the
agent drops is counted in its reader's statistics, fills its send buffer or is logged. A confirmation means that the
manager has received the events; storing them in the indexer is the manager's side (the optional pipeline of `wazuh/`
keeps one document per event).

The feed carries only lines that are one JSON object, from `{` to `}`, as the receiver writes every line. The agent
forwards nothing else from a JSON file and does not count what it leaves out: another line in the feed would look
like lines passed over and bring a rewind about every 35 seconds, without end. A line cut short (the receiver killed
while it wrote, a power cut) is therefore passed over: the guard logs a warning (rule 100611) and moves its position
past the line. So that the next event is not appended to such a line, `esetlog-precreate` ends a cut last line of the
current hour's file before the receiver starts.

Three things keep the repeated part small:

* When the manager stops answering (keepalives going out for more than five seconds after its last answer, no answer
  for 25 seconds, or no connection), nothing more is fed: the events wait in their files, the agent holds at most the
  last dose. When the manager answers again and the agent still holds the connection it had before, nothing was lost
  on it and feeding goes on where it stopped, without any repetition. Only a connection that was replaced meanwhile
  leads to a rewind.
* Feeding is held back while the agent's send buffer fills up (40 % of it) and goes on when it has emptied (5 %), so a
  backlog never overflows the buffer; without the agent's state file, while its connection holds more than 256 KB the
  manager has not taken yet.
* An orderly stop or restart of an agent the manager answers waits for the manager's confirmation of everything fed
  (at most 45 seconds), so the next start feeds little or nothing again.

The receiver does not depend on any of this: rsyslog is not ordered after the agent and keeps accepting events and
writing the hourly files while the agent is stopped or the manager does not answer. The agent is ordered after the
receiver, so a shutdown or a restart of the machine stops the receiver only once the agent's stop, with its wait for
the confirmation, has ended.

The appliance's own logs (its system log, logins, audit records, firewall drops, the agent's log and the logs of the
appliance's tools) are read by the agent itself, as on any host with the agent: after a restart the agent takes them
up at its saved position (from Wazuh 4.2 on: an older agent keeps no read positions and begins at the end of each
file at every start, so what was written while it did not run is not delivered), and what it held in memory when a
connection broke or a process ended is lost. They are rotated only while the agent runs and the manager answers: a
rotated log is read to its end only by the reader that has it open.

## Agent versions

The appliance works with any Wazuh 4 agent, whichever way it was installed (the medium, `esetlog agent-upgrade`, a
package installed by hand, an older or a newer version than the appliance was tested with). Of the
agent it needs only what every version does:

* it reads the files of its `<localfile>` blocks, a new file from its start when it was empty when found, and sends
  their lines to the manager over one connection, with a keepalive every `notify_time` seconds that the manager
  answers;
* its configuration is `ossec.conf` and `local_internal_options.conf`, written by the appliance for the version
  installed (`agentconf.sh`: an older agent refuses to start with an element it does not know, so what it does not
  know is left out; `esetlog agent-upgrade` writes it again for the new version).

Everything else the guard reads it checks before it relies on it, for every process of the agent, against what the
system itself shows: which process holds the feed file open and how far it has read it (`/proc`), which one holds
the connection to a node, how many bytes wait in it and when data last came back on it (`ss`). Two statistics files
Wazuh documents make the guard faster and see more: the agent's state file (`wazuh-agentd.state`: connection, last
keepalive and answer, messages sent and buffered) and its reader's statistics (`wazuh-logcollector.state`: bytes and
lines read per file, messages dropped). A statistics file that is missing, out of date or does not fit the system's
view for half a minute is left aside for that process (said once, `esetlog status` and the daily self-check
name it), and the guard goes by the system's view alone: it then counts a checkpoint as ready only once a full send
buffer could have left (25 seconds) and the connection holds nothing unsent, and as confirmed once answers came back
twice after that. It confirms later and feeds more again after a failure; it loses nothing. No view alone holds the
events back: feeding pauses only while no view sees the manager answer.

The agents before 4.2 name their processes and files `ossec-`; the agents 4.0 and 4.1 write no reader statistics and
keep no read positions (they begin at the end of each file at every start), and 4.0 no send buffer in its state file
and knows neither the enrollment block nor the agent-upgrade module: it enrolls only through `agent-auth`, which the
appliance runs for it (at the first boot, after `esetlog agent-upgrade`, and from the guard whenever such an agent
has no key). The reader of every version before 4.12.0 drops a line after a full batch: the feed never gives it one,
the appliance's own logs can when the agent catches up with one, which `esetlog status` notes.

`tests/agent-contract/run.sh` runs the appliance's guard against real agents of every version this release names as
tested (`ESETLOG_AGENT_TESTED`, from 4.0 to the newest), with a real manager whose archive tells what arrived: every
event must arrive through a crash of the agent's processes, a restart outside its service, a manager frozen for a
minute, a backlog of 5000 events at once, messages the agent drops, and another agent version installed under the
running appliance. GitHub Actions runs it for these versions on every change of the guard, and every week for the
newest agent and manager Wazuh has published, so a release that changes what the appliance relies on shows up
before an appliance meets it.

The installer medium carries the newest agent the release was tested with (the published ISOs; `installer/build.env`)
or a version chosen at the build (`WAZUH_AGENT_VERSION`); Wazuh refuses an agent of a newer minor version than its
manager (a 4.14 manager takes every 4.14 agent), so an older manager needs its version chosen in the installer
(downloaded at the first start), an ISO built with it, or `esetlog agent-upgrade <version>` after the installation.
From Wazuh 4.1 on,
the appliance's agent takes no upgrades from the manager (`<agent-upgrade>` off: the manager cannot replace its code);
an agent of 4.0 has no such setting.

## Several Wazuh nodes

The agent's own failover is used as it is: one `<server>` block per node, one node at a time, the next node when
the current one stops answering, no return by itself. While the agent runs nothing is added on top (no health
check that moves it, no restart that forces a return): each of these would make the guard feed again what the
manager had not confirmed yet ("Delivery to the manager"). The switch itself is, for the appliance, an outage of the
current node: the delivery guard feeds nothing until a node answers again, and because the agent then has a new
connection, to another node, the guard feeds again from the confirmed positions. What the first node received in its
last seconds can therefore arrive a second time through the next node. Only a start of the agent is helped: the
nodes that answer at that moment are written first, in the configured order, so that the agent does not spend a
minute and a half on a node that is down.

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
delivery guard works on the agent's connection, whatever is at its other end: a node the balancer replaces is a
replaced connection (the guard feeds again from the confirmed positions), a node the balancer does not replace is an
outage (nothing is fed until an answer comes). Which of the two happens is the
balancer's decision: one that only tries the port keeps a hanging node in use, and the events wait on disk
meanwhile. The measurements are in the same section of [wazuh/README.md](../wazuh/README.md).

## BOM and framing

ESET's RFC 5424 messages carry a UTF-8 BOM in front of the JSON. rsyslog's `mmjsonparse` fails on it in the
versions shipped by Debian 13; the configuration extracts the `{...}` object with `re_extract` and validates it with
`parse_json`, writing the original bytes. `parse_json` is libfastjson (rsyslog's json-c), which reads the first value
and leaves what follows it unread, and takes a raw control character in a string: the object is also checked inside
brackets, so an object followed by other text, or one with a raw tab (which the receiver keeps for LEEF), is other
text. libfastjson takes more than JSON, too: literals in any case, NaN and Infinity, a comma after the last member,
single quotes, comments, leading zeros. Such text is written as received, and the manager's JSON decoder may not
take it; ESET sends JSON, and TLS keeps a message from changing on its way. Octet-counted
framing is handled by `imtcp`, with one worker thread (the
worker pool of rsyslog 8.2504 in Debian 13 has known races, fixed upstream in 8.2508); a frame above the 64 KB
message limit is truncated and its remainder discarded (`DiscardTruncatedMsg`) instead of being processed as a
message of its own.

Nothing that arrives is kept back from the manager. The agent forwards a line of the feed only as one JSON object,
so every message becomes one: a JSON event is written unchanged but for one added member, `collector_id` (a
hash of the event as received, which lets the manager's rules tell a copy delivered twice; wazuh/README.md); an
event that ESET shortened (and so left as damaged JSON) is written with the members that arrived complete, a mark
and the rest of the text; a heartbeat, a CEF or LEEF message and anything else are written as received inside a
small JSON object. Both syslog envelopes are accepted (RFC 5424 and BSD), and bytes that are not UTF-8 are replaced,
because one invalid byte would make the agent skip the line: `mmutf8fix` replaces them in the message part, the BSD
parser takes a tag only when it ends with a colon (so a message without a header stays the message part), and a
message whose envelope has bytes outside printable ASCII (a field of an RFC 5424 header, a BSD host name or tag),
which `mmutf8fix` leaves as they are, is wrapped with its message part alone (`collector_envelope`); it is other
text when its object begins in that envelope (text without a header, taken as the tag up to its first colon), an
event as received when the object lies in the message part. Heartbeats are recognised by content before the tenant
filter.

## Kernel and firewall log

The receiver runs without access to the kernel log, and journald does not forward kernel messages to the syslog
socket, so the kernel's messages, the firewall's drop messages among them, never reach rsyslog. A separate small
service (`esetlog-fwlog`, service user `esetlog` in the group `systemd-journal`, no network) follows the kernel
messages of the journal and appends the `nft-drop-` lines to `/var/log/esetlog/firewall.log` and every other line
to `/var/log/esetlog/kernel.log`; the Wazuh agent reads both. After a restart it continues at the time of the
last line it wrote, so a boot's first kernel messages are not missed; when the clock was set back behind that time
(a host whose time had been ahead), it takes the lines of the current boot instead, and a restart of the service
within the same boot can copy them again. An outbound drop in that log is meant to stand for traffic nobody
configured, so the appliance itself must send nothing the firewall drops: link-local name resolution (LLMNR,
multicast DNS) is off in the resolver, whose queries at every boot would otherwise be logged.

## Retention

Hourly files in UTC avoid daylight-saving collisions and make retention arithmetic trivial. Compression after one
day, and only of a file the manager has confirmed completely, keeps 7 days of events in a few hundred megabytes;
deletion is by age and additionally by size and disk usage, so the appliance does not fill up even if the volume is
higher than planned (a file deleted before the manager confirmed it completely is logged as a warning). The feed is a
copy of the last doses only: a feed file is removed once it is read to its end and a new one is open.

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
the default-deny egress stays. The event store must be excluded from scanning: an event file (or the feed) that held
a script fragment from an alert could otherwise be quarantined before it is fed to the Wazuh agent. ESET's own logs
live in `/var/log/eset/RemoteAdministrator/`: the size of the event store counts the hourly event files only.

## Rules without suppression

The manager rules differentiate by severity, score and type and add time-based correlations (same threat on several
endpoints, repeated detections, bursts of EDR alerts, failed console logins), but they never drop or silence events.
Noise handling is left to the analysts and their own local rules.
