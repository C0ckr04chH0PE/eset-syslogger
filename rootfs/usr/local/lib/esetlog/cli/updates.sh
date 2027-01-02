# shellcheck shell=sh
# cli/updates.sh - esetlog: updates: the OS update window, upgrades of the appliance itself, the first boot run again
# Sourced by esetlog (rootfs/usr/local/sbin/esetlog), which sets CFG, TLS, PKI, LOGD, META, LIB, TASKD, TAUGHT
# and VERSION, reads the configuration and the libraries first and runs as root (POSIX sh).

update_timer(){ # the update window's timer follows UPDATE_HOUR
  sed -i "s/^OnCalendar=.*/OnCalendar=*-*-* $(printf '%02d' "${UPDATE_HOUR:-4}"):00:00/" /etc/systemd/system/esetlog-update.timer &&
    systemctl daemon-reload && systemctl restart esetlog-update.timer; }
# update_window_runs: a window of this node runs now (a oneshot unit: activating); it takes no package staged after it
# began, and a start of the unit meanwhile is only merged into it
update_window_runs(){ [ "$(systemctl is-active esetlog-update.service 2>/dev/null)" = activating ]; }

cmd_update_now(){ # esetlog update-now
    # through its unit: one window at a time, also with the timer or a request of the other node
                 systemctl start esetlog-update.service; tail -n 15 $META/update.log 2>/dev/null
}

cmd_firstboot_retry(){ # esetlog firstboot-retry
    # the first boot once more after FIRST BOOT FAILED, the cause fixed (a Debian mirror or DNS server that did not
    # answer, a wrong value): it installs what cloud-init's package stage could not, and the appliance restarts when it
    # has finished, as after the first run. Not on an appliance whose first boot finished
    st=/etc/esetlog/state
    if [ -f $st/firstboot.done ] && [ ! -f $st/firstboot.failed ]; then
      echo "the first boot finished on $(cut -c1-19 $st/firstboot.done): nothing to run again (esetlog doctor; a missing package: esetlog update-now)"
      exit 1
    fi
    c "Running the first boot again (also written to $META/firstboot.log); the appliance restarts when it has finished"
    /usr/local/sbin/esetlog-firstboot 2>&1 | tee -a $META/firstboot.log
    if [ -f $st/firstboot.done ] && [ ! -f $st/firstboot.failed ]; then
      c "The first boot has finished: restarting the appliance"; systemctl reboot
    else
      echo "the first boot did not finish: the lines above and $META/firstboot.log name the cause; fix it and run esetlog firstboot-retry again"
      exit 1
    fi
}

cmd_upgrade(){ # esetlog upgrade
    # the appliance's own code from a signed package; the update window installs it (a pair: node by node)
    case "${2:-status}" in
      status) /usr/local/sbin/esetlog-upgrade status ;;
      rollback) /usr/local/sbin/esetlog-upgrade rollback ;;
      *)
        f="$2"; [ -f "$f" ] || { echo "usage: esetlog upgrade <eset-syslogger-update-<version>.pgp> | status | rollback"; exit 1; }
        a=$(/usr/local/sbin/esetlog-upgrade stage "$f"); printf '%s\n' "$a"
        case "$a" in OK*) ;;
          *"holds version $VERSION, installed is $VERSION: nothing to do")
            # a pair on two versions (an upgrade that stopped half-way): the command belongs on the other node
            if ha_enabled && ha_paired; then
              pv=$(ha_peer version)
              [ -z "$pv" ] || [ "$pv" = "$VERSION" ] || echo "node $(ha_other | tr 'ab' 'AB') runs version $pv: run this command there (docs/HA.md, Updates)"
            fi
            exit 1 ;;
          *) exit 1 ;; esac
        if ha_enabled && ha_paired; then
          o=$(ha_other | tr 'ab' 'AB')
          a=$(ha_request upgrade-stage "$f" | tail -n 1)
          case "$a" in OK*) c "node $o: $a" ;;
            *) /usr/local/sbin/esetlog-upgrade unstage "node $o did not take it" >/dev/null 2>&1
               echo "node $o did not take the package (${a:-no answer}): nothing is installed"; exit 1 ;; esac
          if [ "$(ha_role)" = MASTER ]; then
            if update_window_runs; then
              c "an update window is running: the package goes in with the next one" \
                "(esetlog update-now once it has ended)"; exit 0; fi
            systemctl start --no-block esetlog-update.service
          else a=$(ha_request upgrade-start | tail -n 1)
            case "$a" in
              "OK the update window is already running"*)
                c "node $o runs an update window: the package goes in with its next one" \
                  "(esetlog update-now on node $o once it has ended)"; exit 0 ;;
              OK*) ;;
              *) echo "node $o did not start the update window (${a:-no answer})"; exit 1 ;;
            esac
          fi
          c "update window started: the standby node upgrades first, then the active node hands over and upgrades (esetlog upgrade status, esetlog ha status)"
        else
          if update_window_runs; then
            c "an update window is running: the package goes in with the next one" \
              "(esetlog update-now once it has ended)"; exit 0; fi
          systemctl start --no-block esetlog-update.service && c "update window started: it installs the new version and restarts the appliance (esetlog upgrade status)"
        fi ;;
    esac
}

cmd_set_update_hour(){ # esetlog set-update-hour
    case "${2:-}" in [0-9]|1[0-9]|2[0-3]) ;; *) echo "usage: esetlog set-update-hour <0-23>   (local hour of the daily update window)"; exit 1 ;; esac
    setcfg UPDATE_HOUR "$2"; UPDATE_HOUR=$2; update_timer && c "daily update window at $2:00"
}
