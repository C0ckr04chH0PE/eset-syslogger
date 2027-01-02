# shellcheck shell=sh
# cli/help.sh - esetlog: the command overview (esetlog help)
# Sourced by esetlog (rootfs/usr/local/sbin/esetlog), which sets CFG, TLS, PKI, LOGD, META, LIB, TASKD, TAUGHT
# and VERSION, reads the configuration and the libraries first and runs as root (POSIX sh).

cmd_help(){ # esetlog help|*
    cat <<H
esetlog $VERSION - administration of the eset-syslogger appliance (run by the administrator; sudo is used as needed)

  Command                              Description
  -----------------------------------  ------------------------------------------------------------------
  STATUS
  status [--json]                      overview: services, agent, certificate, listener, tenants, files
                                       (--json: the state as one JSON object, for scripts and monitoring)
  doctor                               pass/fail health check with hints
  selfcheck-now                        run the periodic self-check now and show its last warnings
  test-tls                             local TLS handshake against the receiver on port 6514
  version                              appliance version

  INSPECT
  show-ca                              root CA certificate (PEM) for the ESET PROTECT console, with fingerprint
  show-chain                           server certificate and root CA (PEM) for ESET Cloud Office Security
  show-cert                            details of the server certificate presented to ESET
  show-config                          the configuration file without secrets
  config-export                        the settings as an answers file of the installer, for a new installation
                                       that takes them over (passwords left empty, nothing else secret)
  tail                                 follow the event file the receiver writes (the current UTC hour's)
  nonjson [n]                          last n messages that were not a complete JSON event (forwarded all the same)
  rejected [n]                         last n messages rejected by the tenant filter
  fw                                   the active firewall ruleset
  fw-log [n]                           last n packets dropped by the firewall
  wazuh-log [n]                        last n lines of the Wazuh agent log
  trace-event "<text>"                 where the events holding this text are: written, fed, confirmed
  verify-store                         every event file against its hourly seal, and the chain of the seals
  support-bundle                       an archive for whoever helps: tool output, logs, positions (no events,
                                       no keys, no passwords)

  OPERATE
  fw-reload                            re-render the firewall from the configuration and load it
  wazuh-restart                        queue a restart of the Wazuh agent (its stop waits up to 45 s for the
                                       manager's confirmation of what was fed)
  retention-now                        run the event file retention right now
  replay --from <time> --to <time>     send the events of those hours (UTC) to the manager once more, marked as
    [--type T] [--tenant U] [--id I]   replayed and not mailed; at most --rate a second (100); --dry-run counts
    [--rate N] [--dry-run]             them only. replay status, replay stop
  update-now                           run the OS update window right now (it also installs a package the
                                       appliance needs that is missing)
  firstboot-retry                      run the first boot again after FIRST BOOT FAILED, the cause fixed; it
                                       installs what is missing and restarts the appliance when it has finished
  upgrade <file> | status | rollback   install a signed upgrade package of the appliance (a pair: node by node),
                                       show the versions, or go back to the version before the last upgrade
  agent-upgrade <version>              install any Wazuh 4 agent version from packages.wazuh.com and pin it
                                       (also an older one: the agent must not be newer than the manager)

  CONFIGURE
  set-region [code|none]               ESET PROTECT source addresses by region (no code: list regions)
  set-ecos-region [code|none]          ESET Cloud Office Security source address by data center (no code: list)
  set-sources "ip ..."                 custom list of ESET PROTECT source addresses
  set-test-sources "ip ..."            extra addresses allowed on 6514 for tests ("" = none)
  set-tenant "<id> [<id> ...]"         accept only these ESET PROTECT tenants (tenant= in the audit log; "" = any)
  set-wazuh <ip>[,<ip>...] [group]     Wazuh manager, or the nodes of one cluster in failover order; optional group
  set-lan-gw <address>                 router on the LAN subnet towards nodes or SSH sources outside it ("" = none)
  set-agent-name <name>                Wazuh agent name (unique on the manager); the agent enrolls again under it
  set-enroll-password                  set the manager's enrollment password (asks for it)
  set-manager-ca                       paste the manager's CA certificate: enrollment verifies the manager
  set-retention <days>                 keep event files for 7 to 14 days
  set-delivery-guard auto|off          the delivery guard: auto (holds the events back while the manager does not
                                       answer, feeds again after a failure) or off (only feeds: events the agent
                                       holds when a connection breaks are lost)
  set-state-report on|off              the state of the appliance for the Wazuh manager, every 15 minutes
                                       (rules 100627, 100688 and 100689): on or off
  set-update-hour <0-23>               local hour of the daily update window
  set-dns <ip> [ip]                    DNS resolvers (through the WAN side)
  set-ntp <ip> [ip] | none             time servers (none: the hypervisor's clock)
  set-timezone <name>                  time zone (tz database name, e.g. Europe/Warsaw)
  ssh-enable ["<public key>"] [from]   administrative SSH on the LAN side; without a key: account password until a key is added
  ssh-keys-only                        after ssh-copy-id: keys only, password login off
  ssh-disable                          turn the SSH access off (server masked) and remove the key
  seed-apply                           take the identity (FQDN, IP SAN, days) and the TLS material from a seed ISO

  CLIENT TASKS
  task-types                           what the appliance knows: task names and the types of their runs
  set-task-type "<name>" "<type>"      the type of a task's runs set by hand (no type: list of the types)
  del-task-type "<name>"               remove a type set by hand

  HA PAIR (two appliances, one shared address held by the active node)
  ha role [--short]                    the role of this node: MASTER (active, holds the shared address), BACKUP
                                       (standby), FAULT (not eligible); --short: the word only, for scripts
  ha status | ha log [n]               both nodes, the role, the channel, settings and certificate in step
  ha switchover [--force]              the active node hands the shared address to the other node
  ha hold on|off                       keep this node standby (maintenance), or make it eligible again
  ha sync                              send this node's shared settings and certificate to the other node
  ha pair                              pair again (asks for the pairing password; the same on both nodes)
  ha prefer a|b|none                   the preferred active node: it takes the role back after the daily updates
  ha enable a|b <peer> <vip/prefix>    make this appliance a node of a pair (node a keeps its certificate)

  ESET ON THE APPLIANCE (recommended, not required)
  edr-status                           ESET Management Agent, ESET Server Security, ESET Inspect on this appliance
  edr-install [<link|file>|-] [--yes]  install from the download link of an ESET PROTECT installer or from a file (asked for when not given; --yes: no confirmation)
  edr-remove                           remove ESET's products from the appliance
  edr-recommend on|off                 recommend ESET on this appliance while it is missing, or not (decided)

  CERTIFICATES (root CA key stored encrypted on the appliance)
  cert-renew [days]                    new server certificate from the root CA (asks passphrase)
  cert-export-ca                       print the encrypted CA key and the CA certificate
  cert-forget-ca                       remove the encrypted CA key from the appliance
  cert-import-ca                       paste the encrypted CA key back (asks passphrase)

  Files: /etc/esetlog/config (settings), /var/log/eset/ (events), /var/log/esetlog/ (diagnostics)
H
}
