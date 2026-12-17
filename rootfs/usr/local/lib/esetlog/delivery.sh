# shellcheck shell=sh
# shellcheck disable=SC2034
# delivery.sh - how the ESET events reach the Wazuh manager: the appliance feeds them to the Wazuh agent in doses and
# keeps its own account of what the manager has confirmed
#   . /usr/local/lib/esetlog/delivery.sh    (POSIX sh)
# Shared by the delivery guard (esetlog-watchdog), the hooks of the agent's unit, the retention and the status tools.
# SC2034 is off because several names set here are used only by the scripts that source this file.
#
# The receiver writes the events into hourly files (ESETLOG_EVENTS/eset-YYYYMMDD-HH.json, UTC), which the agent never
# reads. The guard copies their complete lines, in order, into a feed file (ESETLOG_FEED_DIR/eset-<time>-<n>.json), the
# one file of ESET events the agent is told to read, in doses of at most ESETLOG_DOSE_LINES lines, and appends a dose
# only once the agent's reader has read the one before (its position in the feed file, /proc). The appliance decides
# what the agent reads and when, and relies only on what every agent version does with a log file it is told to read:
#   * a feed file is created empty and written only once the reader holds it open, so it is read from its start; its
#     name is never used again, so no read position an agent kept for an earlier file can apply to it
#   * a dose has at most a quarter of the lines the reader takes from one file in one go (logcollector.max_lines), so
#     even the doses a slow reader finds in one go stay below it: the agents before 4.12, which drop the line that
#     follows a full batch, never meet a full batch of the feed
#   * nothing is fed while the manager does not answer or the agent's send buffer fills up: the events wait in their
#     files, and the agent holds at most one dose of them
#   * whenever something may have been lost on the way (another connection, another agent process, a message the agent
#     dropped, lines its reader skipped), the guard starts a new feed file and feeds again from what the manager has
#     confirmed (a rewind): an event may arrive twice, none is lost
# Confirmation (checkpoint_step, at every look of the guard): the manager answers each keepalive of the agent at once,
# on the same connection and in order, so an answer to a keepalive sent after a dose had left the agent proves that the
# dose has arrived.
#   candidate: the positions fed up to the last dose the reader has read through (the lines its statistics count, or
#              its position a look before), with the way to the manager open for ESETLOG_FLOW_BEFORE s
#   settled:   it stayed open ESETLOG_FLOW_AFTER s more: those lines are in the agent's send buffer
#   ready:     they have left it (the buffer was seen empty since, or that many messages and more were sent)
#   confirmed: the manager answered a keepalive sent after "ready", more than ESETLOG_KEEPALIVE_GRACE s after it, on the
#              connection the candidate was taken on
# The confirmed positions (with each event file's inode) go to delivered.json, and a rewind feeds again from there.
#
# What the guard reads about the agent: its state file (wazuh-agentd.state) and its reader's statistics
# (wazuh-logcollector.state), two statistics files Wazuh documents, and the system's own view of the agent's
# processes, whatever their names: which one holds the feed file open and how far it has read it (/proc), which one
# holds the connection to a Wazuh node and when data last came back on it (ss). The views are checked against each
# other while the agent runs; a statistics file that is missing or does not fit is left aside and the system's view
# decides alone (it confirms later and sends more again, it loses nothing). Details: docs/DESIGN.md.
ESETLOG_EVENTS=/var/log/eset
# in the event store, whose location the Wazuh rules match (rule 100600), and root's alone: the store is root's with
# the receiver's group and the sticky bit (esetlog-precreate), so the receiver may create files there but cannot rename
# or replace a directory root made; anything else found under this name is removed before root makes it (feed_new).
# The event files are read only by name (eset-YYYYMMDD-HH.json), as the regular file and inode listed, never through
# a symbolic link.
ESETLOG_FEED_DIR=/var/log/eset/feed
ESETLOG_FEED_SEQ=/var/lib/esetlog/feed.seq            # the last number a feed file got: none is given twice
ESETLOG_FEED_CUR=/run/esetlog/feed-current            # "<feed file> <epoch created>": the file doses go to
ESETLOG_FEED_RD=/run/esetlog/feed-reader              # "<pid> <fd> <epoch>": the process holding it open, since
ESETLOG_FED=/run/esetlog/fed                          # "<offset> <inode> <event file>" per line: fed since the rewind
ESETLOG_FEED_BASE=/run/esetlog/feed-base              # ESETLOG_FED when the current feed file was made
ESETLOG_JOURNAL=/run/esetlog/feed-journal             # "<feed bytes> <feed lines> <offset> <inode> <event file>" per dose
ESETLOG_DOSE=/run/esetlog/feed-dose                   # "<bytes> <lines> <epoch>" of the feed file after the last dose
ESETLOG_READ=/run/esetlog/feed-read                   # "<bytes> <epoch>": the reader seen at that position since
ESETLOG_READ_PREV=/run/esetlog/feed-read-prev         # "<bytes> <epoch>": the reader's position at the guard's last look
ESETLOG_DELIVERED=/var/lib/esetlog/delivered.json     # confirmed: {time, confirmed, files: [{path, offset, ino}]}
ESETLOG_PACKED_FED=/var/lib/esetlog/packed-fed         # the packed event files packed with the guard off: fed, not confirmed
ESETLOG_CAND=/run/esetlog/checkpoint-candidate        # the positions of the candidate (as ESETLOG_FED)
ESETLOG_CAND_ST=/run/esetlog/checkpoint-candidate.state  # "<connection> <tp> <ts> <sent> <buffer> <ready> <ka1> <how>"
ESETLOG_CONN=/run/esetlog/agent-connection            # "<agentd pid>|<connection>": the connection the guard follows
ESETLOG_PROCS=/run/esetlog/agent-processes            # "<agentd pid> <reader pid>" the doses since the rewind went to
ESETLOG_FLOW=/run/esetlog/flowing-since               # epoch of the first look of the current open way (flow_look)
ESETLOG_UNSURE=/run/esetlog/delivery-uncertain        # something may have been lost (holds what): a rewind is due
ESETLOG_REWIND=/run/esetlog/rewind-at                 # the last rewind (holds its time)
ESETLOG_STOPPING=/run/esetlog/agent-stopping          # "<agentd pid>": that agent process is being stopped: no dose
ESETLOG_LOGPOS=/run/esetlog/agent-log-position        # "<inode> <size>": how far the agent's own log was examined
ESETLOG_CLOCK=/run/esetlog/agent-clock                # "<agentd pid> <s>": the zone offset of its state file's times
ESETLOG_VIEWS=/run/esetlog/agent-views                # "<agentd pid> <bad looks> <reader pid> <bad looks> <drops>"
ESETLOG_AGENT_LOG=/var/ossec/logs/ossec.log
ESETLOG_KEEPALIVE_GRACE=5     # s: keepalives (one every 2 s) may go out this long after the last answer
ESETLOG_ACK_MAX=25            # s: no answer for longer: the manager does not answer (also when no keepalive goes out)
ESETLOG_FLOW_BEFORE=6         # s of an open way before a candidate
ESETLOG_FLOW_AFTER=4          # s of an open way after it (the reader hands what it read to the agent within that time)
ESETLOG_DRAIN_SYS=25          # s: without the agent's state file a settled candidate counts as ready this much later,
                              #   when nothing waits in the connection (a full send buffer, 20000 messages at 1000 per
                              #   second, has left by then)
ESETLOG_MAX_LINES=${ESETLOG_MAX_LINES:-2000}   # logcollector.max_lines (agentconf.sh): lines the reader takes from a file
                              #   in one go; the environment of the guard may set another, 100 to 100000, to measure other
                              #   doses (tests/vm/run.sh, MAX_LINES); agentconf.sh writes the same value for the agent.
                              #   2000 since 1.3.0 (1000 before): measured in docs/DEPLOYMENT.md, "Sizing"
case "$ESETLOG_MAX_LINES" in ''|*[!0-9]*|0*) ESETLOG_MAX_LINES=2000 ;; esac
if [ "$ESETLOG_MAX_LINES" -lt 100 ] || [ "$ESETLOG_MAX_LINES" -gt 100000 ]; then ESETLOG_MAX_LINES=2000; fi
ESETLOG_DOSE_LINES=$(( ESETLOG_MAX_LINES / 4 ))   # a dose has at most a quarter (500)
ESETLOG_DOSE_BYTES=1048576    # and at most this many bytes (a line is never longer than 64 KiB)
ESETLOG_FEED_ROTATE=33554432  # bytes: a new feed file once the current one is this large and read to its end
ESETLOG_REWIND_GAP=30         # s: at most one rewind within this time (what happens meanwhile waits for the next)
ESETLOG_VIEW_BAD=30           # looks in a row (half a minute) a statistics file does not fit before it is left aside
# how fast events are written, fed and confirmed (delivery/rates.sh)
ESETLOG_RATES=/run/esetlog/rates                      # a sample per minute (the last 60): "<epoch> <s> <written> <fed>
                                                      #   <confirmed> <not fed> <held 0|1> <busy 0|1>", bytes
ESETLOG_RATES_LAST=/run/esetlog/rates-last            # the positions at the last sample: "t <epoch> <not fed> <held>",
                                                      #   then "<w|f|c> <bytes> <inode> <event file>" per file
ESETLOG_FEED_CAP=/var/lib/esetlog/feed-capacity       # "<bytes a second> <epoch>": the feed's speed in the last hour it
                                                      #   had a backlog all along (the fastest such minute)
ESETLOG_RATE_GAP=60           # s between two samples

# The parts, in this order. Sourcing them only sets constants; their functions call each other when they run.
ESETLOG_LIB=${ESETLOG_LIB:-/usr/local/lib/esetlog}
# shellcheck source=/dev/null
. "$ESETLOG_LIB/delivery/agent.sh"
# shellcheck source=/dev/null
. "$ESETLOG_LIB/delivery/store.sh"
# shellcheck source=/dev/null
. "$ESETLOG_LIB/delivery/feed.sh"
# shellcheck source=/dev/null
. "$ESETLOG_LIB/delivery/transport.sh"
# shellcheck source=/dev/null
. "$ESETLOG_LIB/delivery/checkpoint.sh"
# shellcheck source=/dev/null
. "$ESETLOG_LIB/delivery/decide.sh"
# shellcheck source=/dev/null
. "$ESETLOG_LIB/delivery/rates.sh"
