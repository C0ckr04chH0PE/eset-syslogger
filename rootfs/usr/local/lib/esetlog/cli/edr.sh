# shellcheck shell=sh
# cli/edr.sh - esetlog: ESET's products on the appliance (esetlog-edr)
# Sourced by esetlog (rootfs/usr/local/sbin/esetlog), which sets CFG, TLS, PKI, LOGD, META, LIB, TASKD, TAUGHT
# and VERSION, reads the configuration and the libraries first and runs as root (POSIX sh).

# --- ESET on the appliance (esetlog-edr) --------------------------------------------------------------------
cmd_edr_status(){ # esetlog edr-status
    edr_status_lines
}

cmd_edr_remove(){ # esetlog edr-remove
    /usr/local/sbin/esetlog-edr remove "${2:-}"
}

cmd_edr_install(){ # esetlog edr-install
    # the link opens the company's ESET installer: asked for, or read from stdin with "-", because sudo and the
    # audit log record the command line; passed on in the environment
    _a="${2:-}"
    if [ -z "$_a" ]; then read_secret _a "download link of the ESET PROTECT installer, or a file on the appliance"
    elif [ "$_a" = - ]; then IFS= read -r _a; fi
    shift $(( $# > 1 ? 2 : 1 )); EDR_LINK="$_a" /usr/local/sbin/esetlog-edr install - "$@"
}

cmd_edr_recommend(){ # esetlog edr-recommend
    case "${2:-}" in
      on) setcfg EDR_RECOMMEND yes; c "the status banner recommends ESET on this appliance while it is missing" ;;
      off) setcfg EDR_RECOMMEND no; c "no recommendation of ESET on this appliance (decided): the banner says so, no warnings" ;;
      *) echo "usage: esetlog edr-recommend on|off"; exit 1 ;;
    esac
    /usr/local/sbin/esetlog-banner --no-redraw 2>/dev/null
}
