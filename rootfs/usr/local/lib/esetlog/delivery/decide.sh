# shellcheck shell=sh
# shellcheck disable=SC2034  # DECISION is read by the guard (esetlog-watchdog) and the tests
# delivery/decide.sh - the delivery guard's decisions, apart from what it then does (esetlog-watchdog acts on them)
# Part of delivery.sh, which sources this file (POSIX sh).
#
# Contract of every decide_ function: its inputs are its arguments only (numbers are whole numbers, flags 0 or 1,
# names as noted), it reads no file, writes nothing, logs nothing and runs no other program, and it sets DECISION
# to one of the words it names. The guard gathers the inputs from what it observed and from its state files, calls
# the function, and acts on DECISION. Where the guard used to work something out only when it was needed (whether
# the manager has confirmed everything fed, how long the agent's service has been active), the word says so and
# the guard works it out afterwards, as before.

# --- the feed file ----------------------------------------------------------------------------------------------------
decide_feed_file(){ # decide_feed_file <exists 0|1> <bytes fed into it> <mode on|off>
  # ok: the current feed file is there; rewind: it is gone after doses went into it (guard on): feed again from the
  # confirmed positions; new: a new feed file (none yet, nothing fed into it, or the guard is off)
  if [ "$1" = 1 ]; then DECISION=ok
  elif [ "$2" -gt 0 ] && [ "$3" != off ]; then DECISION=rewind
  else DECISION=new; fi
}

# --- what may have been lost ------------------------------------------------------------------------------------------
decide_stopping(){ # decide_stopping <pid the stop names> <agentd pid> <reader pid> <s since the stop began>
  # (an orderly stop under way: esetlog-agent-prestop named the agentd process it stops; empty pids: none seen; the
  # age counts only when a process runs and no other agentd does: the caller may pass 0 otherwise)
  # restarted: another agentd process runs: the agent was started again without its service (lost: yes);
  # stale: a process runs and the stop began more than 600 s ago, a stop that never came (the mark goes);
  # wait: the stop goes on
  if [ -n "$2" ] && [ "$2" != "$1" ]; then DECISION=restarted
  elif { [ -n "$2" ] || [ -n "$3" ]; } && [ "$4" -gt 600 ]; then DECISION=stale
  else DECISION="wait"; fi
}
decide_procs(){ # decide_procs <"agentd reader" pids noted> <agentd pid> <reader pid>
  # same: nothing to note; first: noted for the first time; changed: other processes than noted (lost: yes, unless
  # the manager has confirmed everything fed)
  if [ -z "$2" ] || [ -z "$3" ] || [ "$1" = "$2 $3" ]; then DECISION=same
  elif [ -z "$1" ]; then DECISION=first
  else DECISION=changed; fi
}
decide_conn(){ # decide_conn <"agentd pid|connection" noted> <agentd pid> <connection (several: separated by commas)>
  # none: no single connection to note; first: the first connection of this agentd process; same; replaced: another
  # connection of the same process (lost: yes, unless the manager has confirmed everything fed)
  if [ -z "$2" ] || [ -z "$3" ] || [ "${3#*,}" != "$3" ]; then DECISION=none
  elif [ "${1%%|*}" != "$2" ]; then DECISION=first
  elif [ "$1" != "$2|$3" ]; then DECISION=replaced
  else DECISION=same; fi
}
decide_drops(){ # decide_drops <reader's statistics in use 0|1> <its drop count, empty: none> <reader pid noted with
  # the count> <count noted> <reader pid>
  # none: nothing to look at; note: note the count; dropped: the same reader dropped more since (lost: yes)
  if [ "$1" != 1 ] || [ -z "$2" ]; then DECISION=none
  elif [ "$3" = "$5" ] && [ "$2" -gt "$4" ] 2>/dev/null; then DECISION=dropped
  else DECISION=note; fi
}
decide_buffer_full(){ # decide_buffer_full <state file in use 0|1> <messages in the send buffer> <full at>
  # full (lost: yes) or room
  if [ "$1" = 1 ] && [ "$2" -ge "$3" ]; then DECISION=full; else DECISION=room; fi
}
decide_skipped(){ # decide_skipped <statistics in use 0|1> <reader's position> <bytes fed> <lines fed> <now> <since
  # when the reader has been at its position> <time of its statistics> <lines its statistics count, empty: unknown>
  # skipped: the reader is at the end of the feed file and its statistics, written since, count fewer lines than were
  # fed: it passed over lines (lost: yes); fine otherwise
  if [ "$1" = 1 ] && [ "$2" = "$3" ] && [ "$4" -gt 0 ] && [ $(( $5 - $6 )) -ge 4 ] && [ "$7" -ge $(( $6 + 2 )) ] &&
     [ -n "$8" ] && [ "$8" -lt "$4" ]; then DECISION=skipped; else DECISION=fine; fi
}
decide_rewind(){ # decide_rewind <something may have been lost 0|1> <mode on|off> <now> <time of the last rewind> <gap>
  # rewind: feed again from the confirmed positions now; wait: not before the gap has passed; no: nothing is due
  if [ "$1" != 1 ] || [ "$2" = off ]; then DECISION=no
  elif [ $(( $3 - $4 )) -ge "$5" ]; then DECISION=rewind
  else DECISION="wait"; fi
}

# --- holding back -----------------------------------------------------------------------------------------------------
decide_hold(){ # decide_hold <mode on|off> <answering 0|1> <reader holds the feed 0|1> <a stop under way 0|1>
  # <held back 0|1> <why: outage|buffer|empty> <s since the agent's start> <s a start gets> <state file in use 0|1>
  # <messages in the send buffer> <bytes waiting in the connection, empty: unknown> <buffer low> <buffer high>
  # <connection low> <connection high> <reconnection noted 0|1> <s since it was noted> <s it must last> <s at most>
  # The words, and what the guard does on them:
  #   off-resume   guard off while held back: held back no more (said)
  #   off          guard off: nothing
  #   idle         no answer while the agent does not run (stopped, starting, being changed): no outage; the
  #                reconnection note and the checkpoint's candidate go
  #   grace        no answer within a fresh start's first seconds: as idle, nothing said
  #   outage       no answer while the agent runs: as idle, and held back because of an outage from now (said)
  #   outage-wait  no answer, held back because of an outage already: as idle
  #   buffer-resume  held back because the send buffer filled up, and it has emptied: held back no more (said)
  #   buffer-wait  held back because of the buffer, not emptied yet: nothing
  #   mark         answering again after an outage: the reconnection is noted now
  #   resume       answering again long enough (the buffer empty, or the longest wait over): held back no more (said)
  #   mark-wait    answering again, not long enough yet: nothing
  #   buffer-state, buffer-conn  the send buffer (state file), the connection (system's view) fills up: held back (said)
  #   none         nothing to do
  if [ "$1" = off ]; then
    if [ "$5" = 1 ]; then DECISION=off-resume; else DECISION=off; fi
  elif [ "$2" = 0 ] && { [ "$3" = 0 ] || [ "$4" = 1 ]; }; then DECISION=idle
  elif [ "$2" = 0 ]; then
    if [ "$7" -lt "$8" ] && [ "$5" = 0 ]; then DECISION=grace
    elif [ "$5" = 0 ] || [ "$6" = buffer ]; then DECISION=outage
    else DECISION=outage-wait; fi
  elif [ "$5" = 1 ]; then
    if [ "$6" = buffer ]; then
      if { [ "$9" = 1 ] && [ "${10}" -le "${12}" ]; } || { [ "$9" = 0 ] && [ "${11:-0}" -le "${14}" ]; }; then DECISION=buffer-resume
      else DECISION=buffer-wait; fi
    elif [ "${16}" = 0 ]; then DECISION=mark
    else
      _dd=0; if [ "$9" = 1 ]; then [ "${10}" -eq 0 ] && _dd=1; else [ "${11:-1}" = 0 ] && _dd=1; fi
      if { [ "$_dd" = 1 ] && [ "${17}" -ge "${18}" ]; } || [ "${17}" -ge "${19}" ]; then DECISION=resume; else DECISION=mark-wait; fi
    fi
  elif [ "$9" = 1 ] && [ "${10}" -ge "${13}" ]; then DECISION=buffer-state
  elif [ "$9" = 0 ] && [ "${11:-0}" -ge "${15}" ]; then DECISION=buffer-conn
  else DECISION=none; fi
}

# --- the way to the manager and the next dose -------------------------------------------------------------------------
decide_flow(){ # decide_flow <answering 0|1> <reader holds the feed 0|1> <something may have been lost 0|1> <held back
  # because of an outage 0|1> <bytes waiting in the agent's local socket, empty: unknown>
  # ok: the way from the reader to the manager is open (the checkpoint may move); no otherwise
  if [ "$1" = 1 ] && [ "$2" = 1 ] && [ "$3" = 0 ] && [ "$4" = 0 ] && { [ -z "$5" ] || [ "$5" = 0 ]; }; then DECISION=ok
  else DECISION=no; fi
}
decide_feed(){ # decide_feed <reader holds the feed 0|1> <it has read all of it 0|1> <a stop under way 0|1> <mode
  # on|off> <answering 0|1> <held back 0|1> <something may have been lost 0|1> <bytes fed into the feed file>
  # <a new feed file from>
  # rotate: the feed file is large and read to its end: the next dose goes to a new one; dose: the next dose may
  # follow; none: not now
  if [ "$1" = 1 ] && [ "$2" = 1 ] && [ "$3" = 0 ] && { [ "$4" = off ] || { [ "$5" = 1 ] && [ "$6" = 0 ] && [ "$7" = 0 ]; }; }; then
    if [ "$8" -ge "$9" ]; then DECISION=rotate; else DECISION=dose; fi
  else DECISION=none; fi
}

# --- slower checks and the next look ----------------------------------------------------------------------------------
decide_repair(){ # decide_repair <reader holds the feed 0|1> <s since the feed file was made> <s the agent's service
  # has been active (0: not worked out)> <s to wait for the reader> <it has read all of it 0|1> <bytes fed> <answering
  # 0|1> <s since the last dose> <s a dose may stay unread>
  # unopened: the agent does not open the feed file; unread: it does not read the last dose; none
  # (the guard works the service's time out only when the reader is missing for that long, as before)
  if [ "$1" = 0 ] && [ "$2" -ge "$4" ] && [ "$3" -ge "$4" ]; then DECISION=unopened
  elif [ "$1" = 1 ] && [ "$5" = 0 ] && [ "$6" -gt 0 ] && [ "$7" = 1 ] && [ "$8" -ge "$9" ]; then DECISION=unread
  else DECISION=none; fi
}
decide_quiet(){ # decide_quiet <nothing more to feed 0|1> <answering 0|1> <held back 0|1> <something may have been
  # lost 0|1> <a stop under way 0|1> <mode on|off>
  # quiet: the next look may come later; quiet-if-confirmed: so if the manager has confirmed everything fed (guard on);
  # busy: the next look in a second
  if [ "$1" = 1 ] && [ "$2" = 1 ] && [ "$3" = 0 ] && [ "$4" = 0 ] && [ "$5" = 0 ]; then
    if [ "$6" = off ]; then DECISION=quiet; else DECISION=quiet-if-confirmed; fi
  else DECISION=busy; fi
}
