# Wazuh manager integration

Files for the **production Wazuh manager** that receives the appliance's events. The appliance runs the Wazuh agent
its installer medium carried (the newest agent its release was tested with) or the version chosen in the installer
([docs/INSTALLER.md](../docs/INSTALLER.md)); any Wazuh 4 agent from 4.0.4 on works, and
`esetlog agent-upgrade <version>` changes it. The manager must run the agent's minor version or a newer one: Wazuh
refuses an agent of a newer minor version (a 4.13 manager refuses a 4.14 agent, a 4.14.9 manager takes a 4.14.12
agent). For an older manager, choose its version in the installer or install an older agent with
`esetlog agent-upgrade`. The rules are tested on the managers 4.9.2, 4.14.9, 4.14.11 and 4.14.12
(`tests/rules/run.sh`, run by CI on each of them).

## 1. Rules: `eset-syslogger-rules.xml` (IDs 100500-100889)

```bash
cp eset-syslogger-rules.xml /var/ossec/etc/rules/
chown root:wazuh /var/ossec/etc/rules/eset-syslogger-rules.xml && chmod 660 /var/ossec/etc/rules/eset-syslogger-rules.xml
/var/ossec/bin/wazuh-analysisd -t            # syntax check (no output = OK)
systemctl restart wazuh-manager               # Docker: /var/ossec/bin/wazuh-control restart
```

The ESET rules work on the built-in `json` decoder and the file location `/var/log/eset/`: every member of an ESET
message in JSON becomes a field of the alert (`data.*`), so no decoder of its own is needed (empty values are left
out by the decoder). The stock ESET rules 42001-42009 require a BSD syslog header with program name `ERAServer`
and do not match these events. The rules for
the appliance itself match the firewall's kernel lines on top of the stock rule 4100, the messages of the update
window, the retention, the self-check, the delivery guard and the agent's start and stop by program name, the tenant
filter by the location `/var/log/esetlog/eset-rejected.log` and the agent's own log by the location
`/var/ossec/logs/ossec.log`. The rest of the appliance's system logs (logins, sudo, services, kernel, packages)
is covered by the manager's stock rules. If the IDs collide with your local rules, renumber `id`, `if_sid` and
`if_matched_sid` consistently.

| ID | Level | Alert |
|---|---|---|
| 100600 | 3 | every line of the event files (parent rule); alone: a JSON object without an event type |
| 100500 | 3 | every ESET event (a JSON object with an event type) |
| 100508 | 3 | the test message of the ESET PROTECT console (event type `Test`) |
| 100509 | 3 | event types without a rule of their own (parent of 100501-100503) |
| 100501 / 100502 / 100503 | 5 / 7 / 12 | such an event with ESET severity Warning / Error / Critical or Fatal |
| 100510 | 12 | malware detection (`Threat_Event`), also one dealt with by ESET |
| 100504 | 12 | web shell (name with "Webshell") found and dealt with by ESET |
| 100516 | 6 | potentially unwanted or unsafe application (threat types "Potentially unwanted application", "Potentially unsafe application", "Application", "Suspicious application", EICAR "test file"), dealt with |
| 100511 | 12 | detection NOT handled (`threat_handled` false): malware left on the endpoint |
| 100517 | 9 | not handled, potentially unwanted or unsafe application |
| 100519 | 12 | not handled, web shell (name with "Webshell", whatever ESET's threat type) |
| 100518 | 14 | ransomware family (name with "Filecoder" or "Ransom"), handled or not |
| 100512 | 12 | detection that requires an endpoint restart |
| 100513 | 12 | the same malware 3 times within an hour, on more than one endpoint |
| 100506 | 8 | the same potentially unwanted or unsafe application 3 times within an hour, on more than one endpoint |
| 100514 | 12 | 4 or more malware detections on one endpoint within 30 minutes |
| 100507 | 7 | 4 or more detections of potentially unwanted or unsafe applications on one endpoint within 30 minutes |
| 100520 | 5 | firewall event (`FirewallAggregated_Event`) |
| 100521 | 8 | firewall event naming a threat (IDS) |
| 100522 | 9 | firewall event with ESET severity Critical or Fatal (counted by the network attack correlation 100781) |
| 100530 | 6 | HIPS event |
| 100540 | 5 | web protection event |
| 100550 | 7 | blocked file |
| 100505 | 9 | web protection or blocked-file event with ESET severity Critical or Fatal (a HIPS one is 100783) |
| 100560 | 5 | ESET Inspect alert (score below 40 or none) |
| 100562 | 8 | ESET Inspect alert with `severity_score` 40-69 |
| 100563 | 10 | ESET Inspect alert with `severity_score` 70-89 |
| 100565 | 12 | ESET Inspect alert with `severity_score` 90-100 |
| 100561 | 12 | ESET Inspect alert with ESET severity Critical or Fatal |
| 100564 | 12 | 5 or more ESET Inspect alerts on one endpoint within 10 minutes |
| 100570 | 8 | incident updated (or another action) |
| 100571 | 12 | NEW incident with ESET severity Warning or higher |
| 100572 | 10 | new incident with ESET severity Information |
| 100580 | 3 | console audit event |
| 100581 | 7 | failed console login (not mailed: a run of them is, 100582) |
| 100582 | 12 | 5 or more failed logins of the same account within 5 minutes |
| 100583 | 12 | console account created, deleted or modified |
| 100584 | 5 | console audit event with ESET severity Warning, Error, Critical or Fatal |
| 100585 | 10 | exclusion created, changed or removed in the console |
| 100586 | 6 | policy changed in the console |
| 100587 | 8 | syslog export (the feed into Wazuh) created or changed |
| 100588 / 100589 | 12 | syslog export switched off or deleted (by its detail text / by its action) |
| 100640 | 12 | Live Terminal session opened on an endpoint (domain `Computer`, action `Terminal connection`) |
| 100641 | 5 | Live Terminal session closed (`Terminal disconnection`) |
| 100642 / 100643 | 12 | other wordings: a domain or action naming a terminal or remote shell / an ESET Inspect entry whose action or detail does |
| 100700 | 3 | client or server task created, of a type without a rule of its own |
| 100701-100739 | by type | client or server task created, one rule per task type (table below) |
| 100590 | 4 | appliance firewall: inbound packet dropped |
| 100591 | 9 | 8 or more inbound drops within a minute (the appliance logs at most 10 per minute): scan or misconfiguration |
| 100592 | 6 | appliance firewall: outbound packet blocked (unexpected traffic from the appliance) |
| 100593 | 7 | update window failed |
| 100594 | 5 | retention warning: event file deleted early or before the manager had confirmed it completely |
| 100595 | 6 | disk high-water mark reached, oldest event files deleted |
| 100596 | 8 | message from another ESET tenant rejected by the tenant filter |
| 100597 | 7 | self-check warning (the message names the condition; among them an event type that came every day and has not come for 48 hours) |
| 100598 | 12 | ESET stopped sending (self-check): no ESET heartbeat for 30 minutes, of either ESET service while both are configured; or a service that sent every day has sent no event for 48 hours |
| 100599 | 10 | the delivery guard is off (self-check, once a day): events in flight when a connection breaks can be lost |
| 100625 | 12 | the ESET events do not reach the Wazuh agent on the appliance (self-check: the delivery guard not running, the agent not reading the feed, nothing fed for 10 minutes) |
| 100686 | 12 | the receiver runs but does not listen on 6514: ESET cannot deliver (self-check; its TLS driver or certificate could not be loaded) |
| 100687 | 10 | packages the appliance needs are missing (self-check; a first boot whose Debian mirror did not answer, a package removed by hand); the update window installs them |
| 100601 | 3 | a line the appliance wrote itself into the event files (parent of 100602-100604) |
| 100602 | 3 | ESET heartbeat (every 1 to 3 minutes; without the full log) |
| 100603 | 6 | event that ESET shortened before its event type (an event shortened after its type keeps the rule of its type and carries `collector_truncated: yes`) |
| 100604 | 6 | message that is neither JSON, CEF nor LEEF, as received |
| 100605 | 3 | CEF or LEEF message (parent of 100606-100610) |
| 100606 / 100607 / 100608 | 5 / 7 / 12 | CEF or LEEF message with severity Warning / Error / Critical or Fatal |
| 100609 | 8 | CEF or LEEF detection (`ESET Threat Event`) |
| 100610 | 10 | CEF or LEEF incident (`ESET Incident Event`) |
| 100740 | 3 | run of a client task, of a type without a rule of its own (object `collector_event: task_run` written by the appliance) |
| 100741 | 8 | run of a client task whose type the appliance does not know (`task_type_source: unknown`: it never saw the task created) |
| 100742-100771 | by type | run of a client task, one rule per task type (table below) |
| 100780 | 13 | 100 or more antivirus detections within 10 minutes (ESET's default notification "malware outbreak"); with the same malware on several endpoints 100513 fires first and 100780 may come before the 100th |
| 100781 | 12 | 100 or more firewall events within a minute (ESET's "network attack") |
| 100782 | 12 | detection by the advanced memory scanner |
| 100783 | 12 | HIPS event of severity Critical or Fatal |
| 100784 | 6 | a computer connected for the first time (`Creating found computer`); not mailed, a rollout connects many |
| 100785 | 10 | an ESET notification fired in the console (audit `Notification` / `Start`, with the notification's name); never mailed (`no_email_alert`): ESET mails it already |
| 100611 | 3 | message of the appliance's delivery guard (parent of 100612-100616, 100624 and 100626) |
| 100612 | 12 | the manager did not answer the appliance: event feeding paused, the events wait on the appliance |
| 100613 | 5 | event feeding continued after a pause, nothing repeated |
| 100614 | 7 | the events are fed again from the positions the manager had confirmed, as something may have been lost (some arrive a second time) |
| 100615 | 4 | event feeding held back while the agent sends a backlog |
| 100616 | 12 | the Wazuh agent on the appliance does not read the event feed; the guard restarts it |
| 100626 | 5 | a statistics file of the installed agent does not fit: the guard confirms from the system's view (later, nothing lost) |
| 100627 | 3 | the state the appliance reports every 15 minutes (`data.collector_state.*`: agent, delivery guard, what is not fed and not confirmed yet, event store, HA role; docs/OPERATIONS.md, "The state as JSON"); not an alarm; a report in which the receiver did not listen is 100688, or 100689, in its place (`data.collector_event:state` finds every report) |
| 100688 | 5 | a state report in which the receiver did not listen on 6514 (restarting, or down); not mailed |
| 100689 | 12 | the receiver did not listen in two state reports in a row: ESET cannot deliver (see below) |
| 100628 | 3 | the seal of an hourly event file of the appliance (every hour: its lines, bytes, SHA-256, sample `collector_id` and the hash of the seal before; `data.*`) |
| 100629 | 12 | an event file of the appliance changed after it was sealed, or its chain of seals is broken (self-check, once a day; `esetlog verify-store` on the appliance) |
| 100617 | 3 | start or stop of the Wazuh agent on the appliance (parent of 100618-100620) |
| 100618 | 5 | after the agent's start, the events the manager had not confirmed are fed again |
| 100619 | 10 | an error at the start or stop of the agent on the appliance |
| 100620 | 4 | an orderly stop of the agent did not get the manager's confirmation in time; the next start feeds the rest again |
| 100621 / 100622 | 5 / 7 | warning / error in the log of the Wazuh agent on the appliance |
| 100623 | 9 | the Wazuh agent on the appliance dropped a message (the delivery guard feeds the ESET events again; a line of the appliance's own logs, or an event with the guard off, is lost) |
| 100624 | 12 | the delivery guard was set off by the administrator: it only feeds the agent, events in flight when a connection breaks can be lost |
| 100650 | 3 | event of an HA pair of appliances (tag `esetlog-ha`; parent of 100651-100658) |
| 100651 | 12 | HA pair: the standby node took over the shared address without a plan |
| 100652 | 12 | HA pair: both or neither node holds the shared address |
| 100653 / 100659 | 12 | HA pair: the update of the pair stopped (a node not healthy after its update restart, or no takeover) |
| 100654 | 10 | HA pair: the other node does not answer on the channel |
| 100655 | 10 | HA pair: a node is not eligible for the shared address, gave up the active role, or a switchover failed |
| 100656 | 8 | HA pair: different settings or certificates on the two nodes for 10 minutes |
| 100657 | 8 | HA pair: the nodes paired, or a node forgot the other one |
| 100658 | 5 | HA pair: role of a node (planned switchover, start, maintenance) |
| 100660 / 100661 / 100662 | 12 / 10 / 8 | self-check of an HA pair: both or neither node active / the pair incomplete / other conditions of the pair |
| 100670 | 3 | self-check: ESET's products are not installed on the appliance (recommended; once a day; silenced with `esetlog edr-recommend off`) |
| 100671 / 100672 | 10 | self-check: ESET's agent or protection on the appliance does not work / its scanning does not exclude the event store |
| 100676 | 5 | self-check: ESET's protection on the appliance waits for its module signing key (Secure Boot) |
| 100673 / 100674 / 100675 | 3 / 8 / 7 | ESET's products on the appliance: a step / installed, removed or outbound path changed / a failed step |
| 100680 / 100681 / 100682 / 100683 | 3 / 5 / 10 / 12 | upgrade of the appliance (`esetlog upgrade`): an event / staged, installed or finished / failed / not healthy after its restart, the old version put back |
| 100684 / 100685 | 3 / 7 | CIS settings of the appliance (`esetlog-harden`, first boot and every upgrade): an event / a failed step |
| 100630 | 3 | ESET Cloud Office Security: every message in JSON (member `LogType`; parent of 100631-100637) |
| 100631 | 3 | ECOS scan result (`scanResultLog`) |
| 100632 | 3 | the test message of the ECOS console (Syslogs, Send test log) |
| 100633 | 12 | ECOS scan result Malware, also "Malware (detected by ESET LiveGuard Advanced)": a member whose whole value is the result, not one whose text a sender or an administrator chooses (addresses and names, subject, object and file name, applied rules); ESET does not document the member |
| 100634 | 12 | ECOS scan result Error (the same members as 100633) |
| 100636 | 3 | ECOS audit message (`auditLog`): action, section, user, address, status |
| 100637 | 6 | ECOS audit message of an operation that did not succeed |

The correlation rules count every detection and every EDR alert, whatever rule it ended in: 100513, 100514, 100506
and 100507 use the group `eset_threat` (rules 100504, 100510-100512, 100516-100519 and 100782; the threat type of
the detection that completes the count decides between the malware and the potentially unwanted variant), 100780
the group `eset_detection` (the same rules and these four correlations), 100564 the group `eset_edr` (rules
100560-100565).

The detection that completes a count is alerted as the correlation, at the correlation's level: a rule with
`if_matched_group` and no `if_sid` is a child of every rule of that group loaded before it, and Wazuh alerts the
deepest rule that matches. Ransomware keeps its own level, which is higher: 100518 (level 14) does not complete
100513, 100514 or 100780. The correlations of potentially unwanted or unsafe applications, 100506 and 100507, also
have `if_sid` 100516, as the repeat rules 100800-100833 combine the two: they are children of 100516 alone, so only
such an application that ESET handled and that no rule of a higher level took completes them, at level 8 or 7. One
that ESET did not handle (100517, level 9), a web shell (100504), ransomware (100518), one found in memory (100782)
or one that needs a restart (100512) keeps its rule and level, the last four mailed. Every detection is still
counted: after three ransomware detections on one endpoint, a detection of other malware there is 100514, and after
the same potentially unwanted application was found in memory on two endpoints, a handled detection of it on a third
endpoint, not in memory, is 100506. Ransomware that spreads from endpoint to endpoint is therefore mailed at level 14
with every detection; 100513, which counts the detections of one threat name, does not fire for it.

Every other detection that completes a correlation takes the correlation's rule and level. A detection not handled
(100511) or a web shell not handled (100519) that completes 100513 or 100514 stays at level 12, under the
correlation's description, without "NOT HANDLED"; an ESET Inspect alert rated Critical or Fatal (100561) or scored
90-100 (100565) that completes 100564 is 100564, level 12, without its rule name and console link.

### Client tasks

ESET logs the creation of a client task in its audit log with the task's type ("Client task" / "Create":
`Creating client task ''NAME'' of type ''TYPE''.`), and every run of it with the task's name only ("Client
trigger" / "Assign": `Assigning client task ''NAME'' to computer ''TARGET'' with trigger ''TRIGGER''.`). The
creation is matched by type here (100700-100739, case-insensitive: ESET writes `Product activation` and
`Quarantine Management` alike). For the runs the appliance looks the type up: it learns name and type from the
creations and writes, next to ESET's entry, one more object with `collector_event: task_run`, `task_name`,
`task_target`, `task_trigger`, `task_type` and `task_type_source` (`learned`, `taught` when set with
`esetlog set-task-type`, `unknown`), matched by type here (100740-100771). ESET sends its audit entries in batches
and not in order (a run was seen 30 seconds before the creation of its task): the appliance waits up to 5 minutes
for the creation before it writes the run without a type (100741).

| Task type | Kind | Created | Run | Level (created and run, unless the row says otherwise) |
|---|---|---|---|---|
| Modules update | client task | 100701 | 100742 | 3 |
| Modules update rollback | client task | 100702 | 100743 | 3 |
| Check for application update | client task | 100703 | 100744 | 3 |
| Delete ransomware remediation backup | client task | 100704 | 100745 | 12 |
| Diagnostics | client task | 100705 | 100746 | 3 |
| End computer isolation from network | client task | 100706 | 100747 | 3 |
| Export managed application configuration | client task | 100707 | 100748 | 3 |
| Isolate computer from network | client task | 100708 | 100749 | 12 |
| Product activation | client task | 100709 | 100750 | 3 |
| On-demand scan | client task | 100710 | 100751 | 3 |
| Quarantine management | client task | 100711 | 100752 | 3 |
| Restore ransomware remediation backup | client task | 100712 | 100753 | 12 |
| Run SysInspector script | client task | 100713 | 100754 | 3 |
| Server scan | client task | 100714 | 100755 | 3 |
| Software install | client task | 100715 | 100756 | 3 |
| SysInspector log request | client task | 100716 | 100757 | 3 |
| Upload quarantined file | client task | 100717 | 100758 | 3 |
| Vulnerability scan | client task | 100718 | 100759 | 3 |
| Reset cloned agent | client task | 100719 | 100760 | 3 |
| Rogue Detection Sensor database reset | client task | 100720 | 100761 | 3 |
| Stop managing (uninstall ESET Management Agent) | client task | 100721 | 100762 | 12 |
| Upgrade agent | client task | 100722 | 100763 | 3 |
| Display message | client task | 100723 | 100764 | 3 |
| Log out | client task | 100724 | 100765 | 3 |
| Operating system update | client task | 100725 | 100766 | 3 |
| Run command | client task | 100726 | 100767 | 12; the creation never mailed (`no_email_alert`), a run mailed |
| Shutdown computer | client task | 100727 | 100768 | 3 |
| Software uninstall | client task | 100728 | 100769 | 3 |
| Anti-Theft actions | client task | 100729 | 100770 | 12 |
| Delete not connecting computers | server task | 100730 | none (not a client task) | 3 |
| Generate report | server task | 100731 | none (not a client task) | 3 |
| Rename computers | server task | 100732 | none (not a client task) | 3 |
| Disable user | response action (if ESET logs it as a task) | 100733 | none (not a client task) | 3 |
| Enable user | response action (if ESET logs it as a task) | 100734 | none (not a client task) | 3 |
| Reset user passwords | response action (if ESET logs it as a task) | 100735 | none (not a client task) | 3 |
| Revoke sessions | response action (if ESET logs it as a task) | 100736 | none (not a client task) | 3 |
| Disable all associated devices | response action (if ESET logs it as a task) | 100737 | none (not a client task) | 3 |
| Enable all associated devices | response action (if ESET logs it as a task) | 100738 | none (not a client task) | 3 |
| Live Terminal | client task | 100739 | 100771 | created 10, run 12 |

Change a level in a rule of your own with `overwrite="yes"`, or in this file before it is installed.

### ESET's notifications in Wazuh

ESET PROTECT mails its notifications from its cloud. The rules let Wazuh alert instead, with ESET's own thresholds:
switch a notification off in the console (More, Notifications) when a rule below stands for it, and change the
level of that rule (or silence it with a rule of your own, `overwrite="yes"`) when ESET's threshold does not fit.
What only the console knows (subscriptions, outdated software and modules, computers that stopped connecting)
does not come through the syslog export: keep those notifications on in ESET, they stay ESET's mail (ESET needs
an e-mail or a webhook for every notification). When a notification fires, the console's audit log records it
("Notification" / "Start", detail `Starting notification ''NAME''.`; seen for a notification created in the
console, ESET does not document the entry), and rule 100785 shows it in Wazuh at level 10, never mailed
(`no_email_alert`): ESET mails it already.

| ESET PROTECT notification (default threshold) | In Wazuh |
|---|---|
| malware outbreak: more than 100 antivirus detections within 10 minutes | 100780 (13) |
| network attack: more than 100 firewall events within a minute | 100781 (12) |
| malicious file detected (trojan, worm, virus, application) | 100510 (12); ESET's type "Application" (adware, riskware) stays with the potentially unwanted applications, 100516 (6) and 100517 (9) |
| a computer scan found an infected file it could not clean | 100511 (12) |
| detection in memory (advanced memory scanner) | 100782 (12) |
| HIPS alarm of high severity | 100783 (12) |
| new computer connected for the first time | 100784 (6) |
| user login attempt | 100580 (3), failed: 100581 (7), 5 failed within 5 minutes: 100582 (12) |
| suspicious, potentially unwanted or potentially unsafe application detected | 100516 (6), not handled 100517 (9) |
| subscription about to expire (30 days), overused, over 90% of its limit | ESET only; when it fires 100785 (10, no mail) |
| outdated ESET software or modules, computers not connecting (14 days; 5% for 2 days), computers reporting problems | ESET only; when it fires 100785 (10, no mail) |
| server task failed, client task or notification with an invalid configuration | ESET only; when it fires 100785 (10, no mail) |
| computer identity recovered, possible cloning or hardware change | ESET only; when it fires 100785 (10, no mail) |

### Levels and e-mail

Wazuh mails an alert of level 12 or more (`<email_alert_level>12</email_alert_level>`, the default, in the
`<alerts>` section of `ossec.conf`, once `<email_notification>` is on; `email_maxperhour`, default 12, caps the
number of mails). The levels are set so that a mail means something needs a person now:

| Mail (level 12 and above) | Rules |
|---|---|
| every malware detection, also one ESET removed; malware left on an endpoint; a web shell; ransomware (14) | 100510, 100511, 100504, 100519, 100518 |
| a detection that requires an endpoint restart | 100512 |
| 4 or more malware detections on one endpoint within 30 minutes, the same malware 3 times within an hour on more than one endpoint | 100514, 100513 |
| ESET Inspect detection rated Critical or Fatal by ESET, or scored 90-100; 5 or more on one endpoint within 10 minutes | 100561, 100565, 100564 |
| new incident (ESET severity Warning or higher) | 100571 |
| a run of failed logins to the ESET console (5 within 5 minutes), a change of a console account | 100582, 100583 |
| the syslog export switched off or deleted | 100588, 100589 |
| a Live Terminal session opened on an endpoint, and the run of the task "Live Terminal" that opens it (two mails a session opened from the console) | 100640, 100642, 100643, 100771 |
| client tasks created or run that isolate an endpoint, stop managing it, delete or restore ransomware remediation backups, or run anti-theft actions | 100704, 100708, 100712, 100721, 100729, 100745, 100749, 100753, 100762, 100770 |
| a run of a "Run command" task | 100767 |
| the equivalents of ESET's default notifications (malware outbreak, network attack, detection in memory, HIPS of high severity) | 100780-100783 |
| ECOS: malware, a scan error | 100633, 100634 |
| ESET stopped sending (no heartbeat for 30 minutes), the Wazuh manager does not answer the appliance | 100598, 100612 |
| the delivery guard set off; the ESET events do not reach the agent (it does not read the feed, the guard is not running) | 100624; 100616, 100625 |
| the receiver runs but does not listen on 6514: ESET cannot deliver (self-check) | 100686 |
| the receiver did not listen in two state reports in a row, also while it does not run | 100689 |
| an event file changed after it was sealed, or the chain of seals broken (self-check, once a day) | 100629 |
| HA pair: a takeover without a plan, both or neither node holding the shared address, a stopped update of the pair | 100651, 100652, 100653, 100659, 100660 |
| an upgrade of the appliance rolled back because the new version was not healthy | 100683 |
| an event type the rules do not know, or a CEF/LEEF message, rated Critical or Fatal by ESET | 100503, 100608 |

Below the mail threshold stay what is a risk without being an attack: potentially unwanted or unsafe
applications (riskware, hack tools, licence crackers, adware), found again at every scheduled scan of the
endpoints that keep them (9 when not handled, 6 when handled), ESET Inspect alerts by score (5, 8, 10), incident
updates (8), console changes (6 to 10), the other client task types (3; a run of a task of unknown type 8), an
ESET notification that fired (10, never mailed: ESET mails it). The creation of a "Run command" task is level 12
and never mailed (100726, `no_email_alert`): its runs are.

Measured on 1012 real messages of an ESET PROTECT console (October and December 2026: 458 audit events, 222
detections, 150 ESET Inspect alerts, 28 incidents, 40 blocked websites): these rules mail 69 of them (35 malware
detections ESET removed, 13 web shells, 12 ESET Inspect detections rated Critical, 7 new incidents, 2 detections
left without a threat type), plus the correlations on the real times of the messages
(4 runs of repeated malware on one endpoint, 4 bursts of ESET Inspect alerts). An earlier calibration without
mail for malware ESET removed sent 33. To mail less, raise `email_alert_level` or lower a level in a rule of your
own that overwrites one of these (`overwrite="yes"`); a rule that drops events is not the way.

No suppression rules are shipped on purpose: every event becomes an alert; tune levels, do not drop events.

### A receiver that does not listen (100688, 100689)

The state report (100627, every 15 minutes) says whether a socket listened on TCP 6514 when the state was taken
(`data.collector_state.receiver_listens`, `yes` or `no`). The Wazuh agent reads the report from its own file, so it
reaches the manager also while the receiver does not run. The self-check's warnings go through the receiver (the
system log): while it does not run, they arrive only once it runs again, 100598 (no ESET heartbeat) among them.

* One report with `no` is 100688 (level 5, not mailed). A report taken while the receiver restarts says so: an
  `esetlog` command that changes its sources, tenant filter or certificate restarts it, and so do the same settings
  taken over from the other node of a pair and a Debian update of rsyslog.
* A report with `no` while a 100688 of the same appliance is at most 30 minutes old, the second of two reports in a
  row, is 100689 (level 12, mailed): the receiver has not listened for 15 minutes or more, although the self-check
  starts it again every 10 minutes when it does not run. It cannot start (for example while the firewall cannot be
  loaded), or it runs without its TLS listener (then 100686 comes as well). ESET cannot deliver to the appliance, or
  to that node of a pair.
* No alert comes from the first start (it enables the reports at its end; the first report comes 4 minutes after the
  restart that follows), from a restart of the appliance by the update window or an upgrade (the first report 4
  minutes after the boot) or from node B of a pair before the pairing (its receiver runs with a throw-away
  certificate until then). A receiver stopped by hand gives at most one 100688: the self-check starts it again within
  10 minutes (no `esetlog` command stops it).
* The count is per appliance (the agent; no `global_frequency`) and goes by the time the reports reach the manager:
  reports that arrive together, after the agent could not send, count as within 30 minutes, also with a report
  between them in which the receiver listened. The manager keeps the count in memory: after its restart, or when the
  next report reaches another node of a Wazuh cluster, the count starts anew.
* While the receiver does not listen, every report with `no` is 100689 as long as a 100688 of the appliance is at
  most 30 minutes old (100689 takes no earlier report out of the count). In real time that is about every second
  report (the 100688 two reports before is then usually just over 30 minutes old), sometimes two in a row, and of
  reports that arrive together every one after the first. With the reports off (`esetlog set-state-report off`)
  neither rule comes.

### The same event twice (100800-100833)

After a failure an event can reach the manager twice: the appliance sends again what the manager had not
confirmed, and ESET repeats some events after a broken connection (section 3, section 6). The appliance adds
`collector_id` to every JSON event, a 64-bit hash of the event as received, equal for both copies whichever node
of a pair they came through. Each mailing rule for a single event (level 12 and up, not the correlations) has a
group of its own (`eset_r<id>`) and a repeat rule: a copy with the same `collector_id` as an alert of that rule
in the last 15 minutes is logged at level 3, "Repeat of <rule>, not mailed: <the description of that rule>",
and not mailed. No field of ESET is compared, so a change in ESET's field names (`occured` or `occurred`, for
example) cannot break it. It is still an alert; in the index it is a document of its own (section 6).

* A repeat rule compares with alerts of its own rule only. The hash of rsyslog (djb2) is not a cryptographic one;
  an event made to collide with another can only pass for a copy of an alert that says the same, within 15
  minutes, and it is still logged and stored: only its mail is left out.
* The manager keeps alerts in memory only (`memory_size` in `<global>`, 8192 alerts of all agents by default) and
  on each node of a cluster separately. A copy that comes later than that, through another node of a Wazuh
  cluster, or after a restart of the manager is mailed again. With the keepalive every 2 seconds the appliance
  sends little again (section 3).
* A repeat rule is a correlation of level 3: it takes the newest earlier alert of its rule with the same
  `collector_id`, and Wazuh does not let it recognize the copy when a correlation of level 3 or more has used that
  alert. A repeat uses only the copy, so every copy of an event within 15 minutes is recognized, a third one and two
  resends that overlap (through both nodes of a pair) too. A correlation of 3 or more events uses the alert it raises
  and the newest earlier alert it counted: the copy of that alert is not recognized, and is mailed again when the
  alert was a mailed detection or ESET Inspect alert (counted by 100506, 100507, 100513, 100514, 100564 or 100780).
* No repeat rule for failed console logins (100581): identical attempts within one second are separate attempts,
  and 100582 counts them. CEF and LEEF messages carry no `collector_id`, so a copy of a Critical one (100608) is
  mailed again.
* An event that completed a correlation (the fourth detection on one endpoint, for example) is mailed again when
  its copy arrives, and a copy can complete a correlation itself.
* The correlations over ESET events (100506, 100507, 100513, 100514, 100564, 100582, 100780, 100781) count the
  events of both nodes of a pair together (`global_frequency`).

### Replayed events (100850-100889)

`esetlog replay` on the appliance sends events of its event files once more (docs/OPERATIONS.md, "Replaying
events"), each with the `collector_id` it had and the field `collector_replay`, the number of the replay. Such an
event raises the alert of its rule as before; for each rule that mails an ESET event (the 34 rules with a repeat rule
and the correlations that mail: 100513, 100514, 100564, 100582, 100780, 100781) a rule here takes it over at level 3,
"Replay of <rule>, not mailed: <the description of that rule>", without mail. Rules that do not mail keep it at their
level. A replayed event still counts in the correlations, together with the events that come in meanwhile. The
optional pipeline of section 6 leaves `collector_replay` out of the document id as well, so two replays of one event
end in one document.

Test without the appliance (rule 100600 requires the location of an event file):

```
/var/ossec/bin/wazuh-logtest -l /var/log/eset/eset-20260101-00.json
# then paste one JSON line, e.g.:
{"event_type":"Threat_Event","hostname":"PC-1","ipv4":"10.0.0.5","severity":"Warning","threat_name":"Eicar","threat_type":"test file","object_uri":"file:///C:/eicar.com","action_taken":"cleaned by deleting","threat_handled":true}
```

## 2. Agent group and enrollment

* Create the group named in `WAZUH_AGENT_GROUP` before the first boot: `/var/ossec/bin/agent_groups -a -g eset-syslogger -q`.
  No `agent.conf` is required: the appliance keeps its configuration locally and refuses remote configuration
  (`agent.remote_conf=0`, `logcollector.remote_commands=0`).
* The appliance enrolls through 1515/tcp with the name `WAZUH_AGENT_NAME` and ships events through 1514/tcp. While
  the manager does not answer, the events wait on the appliance.
* An enrollment password is **required**: the appliance does not enroll into a manager that accepts agents
  without one. On the manager set `<use_password>yes</use_password>` in the `<auth>` section of `ossec.conf`,
  put the password into `/var/ossec/etc/authd.pass` (mode 0640, owner root:wazuh) and restart the manager. Give
  the same value to the wizard (or `WAZUH_ENROLL_PASSWORD`); the appliance keeps it only in its own
  `/var/ossec/etc/authd.pass`.
* The ESET events reach the manager from a feed file of the appliance (location
  `/var/log/eset/feed/eset-<time>-<n>.json`): the appliance's delivery guard feeds them to its agent in doses, from
  hourly files the agent does not read ([docs/DESIGN.md](../docs/DESIGN.md), "Why the appliance feeds the agent").
  The rules match the location `/var/log/eset/` and so both.
* Manager outage: the appliance's receiver keeps accepting events. As soon as the manager stops answering the
  agent's keepalives, the appliance feeds the agent nothing more; the events wait on disk within the retention of 7
  to 14 days and are delivered when the manager is back.
* Delivery at least once: the appliance records what the manager has confirmed by answering the agent's
  keepalives, and feeds again from there after anything that may have lost events on the way (a lost connection, a
  switch to another node, a crash or restart of the agent, a message the agent dropped, a crash of the appliance).
  The manager then receives the events of the last 10 to 25 seconds before it a second time, identical to the first
  copy; after an orderly restart of the agent none or those of the last seconds. Rules 100612-100618 report what the
  appliance did (see [docs/OPERATIONS.md](../docs/OPERATIONS.md), "Delivery to the manager"). When the manager
  restarts the agent's processes itself (an active response `restart-wazuh`), the appliance notices the new
  processes and feeds again from the confirmed positions.
* The appliance sends a keepalive every 2 seconds (the Wazuh default is 10) and expects the answer within seconds:
  the answers confirm what has arrived, so the shorter interval leaves less to send again after a failure. A
  manager that answers late is treated as not answering for that time: feeding pauses and goes on, nothing is lost
  or repeated by that.
* To verify the manager's identity during enrollment, set `WAZUH_MANAGER_CA` to the manager's CA certificate (PEM)
  in the build-host workflow, or paste it on the appliance with `esetlog set-manager-ca`. Without it, enrollment
  trusts whoever answers at the manager's address on 1515/tcp.
* The appliance's file integrity monitoring excludes `authd.pass` and `client.keys`, so no hash of the enrollment
  password or of the agent key reaches the manager.
* Upgrading the agent: upgrade the manager first, then on the appliance `esetlog agent-upgrade <version>` (the
  repository is enabled and opened in the firewall only for that command; apt verifies it with the repository key
  shipped in the appliance; the agent's configuration is written for the new version). From Wazuh 4.1 on, the
  appliance's agent takes no upgrades from the manager: an upgrade task for it ends with an error in the Wazuh
  dashboard (an agent of 4.0 has no such setting).
* Firewall on the manager: allow 1514/tcp and 1515/tcp from the appliance's LAN address.
* Re-deploying the appliance under the same agent name: remove the old entry first (`manage_agents -r <id>`);
  `authd` rejects a duplicate name until the old agent has been disconnected for more than an hour.

## 3. Wazuh cluster: several server nodes

Instead of a single manager the appliance can be given up to five server nodes of **one** Wazuh cluster: in the
wizard one address per screen, in an answers file or `config.env` as `WAZUH_MANAGER="10.10.20.5 10.10.20.6"`, on
a running appliance with `esetlog set-wazuh 10.10.20.5,10.10.20.6`. The same rules apply everywhere: no address
twice, none of the appliance's own, none in the WAN subnet (the nodes are reached through the LAN interface only),
and a node outside the LAN subnet needs the LAN-side gateway. The appliance writes one `<server>` block per node
into the agent configuration, in the order given, and opens 1514/1515 tcp towards exactly these addresses.

How the Wazuh agent (4.x) uses the list:

* It reports to **one node at a time**. It starts with the first node and moves to the next one when the current
  node stops answering; after the last node it starts again with the first. At every start of the agent the
  appliance writes the nodes that answer on 1514/tcp first (in the order given), so a start never begins with a
  node that is down.
* It does **not return by itself** to the first node when that node is back: it stays where it is until that node
  fails too, or until the agent is restarted (`esetlog wazuh-restart`). `esetlog status` and the login banner name
  the node the agent is connected to; on the cluster `cluster_control -a` lists the node of every agent.
* Enrollment follows the same list: the appliance sets no separate enrollment address, so the agent asks the nodes
  in their order for its key. A worker node passes the request on to the master node, which registers the agent;
  the key reaches every node within seconds.
* The nodes must belong to the same cluster: an agent key issued by one cluster means nothing to another. Moving
  the appliance to another manager or cluster is a new enrollment (`esetlog set-wazuh` with the new addresses;
  remove the agent on the old one).

What the cluster needs:

* 1514/tcp and 1515/tcp open from the appliance's LAN address on every node that is given to the appliance;
* the enrollment password on **every** such node: `<use_password>yes</use_password>` and the same
  `/var/ossec/etc/authd.pass`. A node checks the password itself before it passes the request to the master, and
  the cluster does not copy `authd.pass` between its nodes;
* the rules (section 1) and the agent group (section 2) on the **master** node: the cluster copies custom rules
  and groups from the master to the workers;
* with a load balancer in front of the cluster, give the appliance the balancer's address alone (what the balancer
  then decides is measured at the end of this section).

A switch to another node loses no events. As soon as the current node stops answering, the appliance feeds the agent
nothing more and the events wait on disk (the outage handling of section 2). Once the agent is connected to the next
node, the appliance feeds again from the positions the old node had confirmed: what the old node received in about
its last half minute arrives a second time through the new node, and nothing is left out.
`esetlog doctor` reports each node (a node that does not answer is a note while the agent is connected to another
one, a failure when no node answers).

How long a switch takes: the agent gives the node it lost three connection attempts ten seconds apart, tries once
to enroll there again and then moves to the next node (`max_retries` and `retry_interval`, which the appliance
writes into every `<server>` block; the Wazuh defaults are five attempts). An attempt at a node that does not
answer at all lasts as long as the operating system keeps trying to connect: about 19 seconds on the appliance
(`net.ipv4.tcp_syn_retries = 3`; the Linux default is about 130 seconds). An attempt at a node that accepts the
connection and then stays silent lasts a minute, the time the agent waits for an answer (`agent.recv_timeout`, an
internal option of the agent that the appliance leaves at its default). A node that falls silent without closing
its connections is given up by the agent after about a minute without an answer to its keepalives (`notify_time`
2 and `time-reconnect` 60 in the agent configuration). Measured with version 1.1.0 of the appliance and a two-node
cluster of Wazuh 4.14.9 under a steady stream of ten events per second:

| The node the agent reports to | Feeding held back after | Agent connected to the next node after | Events flow again after | Events lost | Events that arrived twice |
|---|---|---|---|---|---|
| stays up with its Wazuh services stopped (connections are refused at once) | 3 seconds | 33 seconds | 41 seconds | none | 288 |
| is shut down: its connections end, then nothing answers | 2 seconds | 1.5 minutes | 1 minute 38 seconds | none | 233 |
| vanishes without closing its connections (power loss, network cut) | 7 seconds | 2 minutes 48 seconds | 2 minutes 57 seconds | none | 236 |
| accepts connections and answers nothing (its Wazuh service hangs) | 8 seconds | 5.5 minutes | 5 minutes 40 seconds | none | 318 |

Events flow again eight or nine seconds after the agent has reached the next node: the appliance feeds again from
what the old node had confirmed once the new node has answered for eight seconds. With the defaults of Wazuh and
Linux the second case takes about a quarter of an hour.

The events that arrived twice are those of the 23 to 32 seconds before the failure: the old node had received them
(a node that hangs works through them when it answers again) but had not confirmed them yet, so the appliance sent
them again through the next node. The manager then holds two identical copies. What was fed in the seconds between
a silent failure and the moment the appliance held the feed back went into a connection that led nowhere; it arrived
once, through the next node. See "Delivery to the manager" in [docs/SECURITY.md](../docs/SECURITY.md); it is the
same with a single manager.

While no node answers, the agent keeps going round the list (about a minute and a half for a node that is down,
five and a half minutes for one that accepts connections without answering) and connects to the first node that
answers when its turn comes; the events wait on disk meanwhile. Measured under the same stream with both nodes
hanging for three minutes: the feed was held back 8 seconds after the failure, the agent was connected again as soon
as the nodes answered and events flowed 8 seconds later (none lost, 300 arrived twice).

With three nodes the agent goes on through its list in the same way. Measured with version 1.0 of the appliance
(which paused the agent's reader where 1.1.0 holds the feed back; the agent's own switching is the same) and a
three-node cluster under the same stream for twelve minutes: the first node vanished without closing its connections
(the agent was connected to the second node 2 minutes 50 seconds later), then the Wazuh services of the second node
were stopped (third node after 31 seconds), then those of the third (next node of the list after 30 seconds). None
of the 7200 events was lost; 1158 arrived twice (201, 600 and 357 at the three switches).

With a load balancer in front of the cluster the appliance knows one address: the balancer decides which node is
reached and when a failed node is left, and the agent's own switching has nothing to choose from. Measured with
version 1.0 of the appliance under the same stream with nginx (TCP `stream`, the node chosen by the client address,
no health check besides the connection attempt itself) in front of the three-node cluster, the appliance given the
balancer's address alone:

| What failed | Reader paused after | Events flow again | Events lost | Events that arrived twice |
|---|---|---|---|---|
| the Wazuh services of the node in use were stopped | not paused: the balancer connected the agent to another node in the same second | 5 seconds after the stop | none | 204 |
| the node in use accepted connections and answered nothing for four minutes | 11 seconds | 17 seconds after the node answered again | none | 262 |
| the same for seven minutes | 8 seconds | 16 seconds after the node answered again | none | 260 |
| the balancer was stopped for two minutes | 8 seconds | 17 seconds after it was back | none | 245 |
| the balancer's address vanished for two minutes (network cut) | 12 seconds | 21 seconds after it was back | none | 360 |

A node that refuses connections is replaced by the balancer at once. A node that hangs is not: a balancer that
only tries the port keeps sending the agent to it (nginx did so at every attempt, a minute each), and the events
wait on disk until the node answers again or the balancer takes it out of its pool. Four minutes into the longer
hang the agent asked for a new key, as it does before it moves on in a list; the master node refused the request
because it did not hold the agent as disconnected, and the agent kept its key. So give the balancer a health check
that tells a hanging node from a working one (an open port is not enough), or give the appliance the nodes' own
addresses: it then leaves a hanging node by itself after about five and a half minutes. The balancer is also the
one way to the cluster: while it is down the events wait on disk, as they do while a single manager is down.

## 4. What the events contain

Common keys: `event_type`, `hostname`, `ipv4`, `ipv6`, `source_uuid`, `occured` (sic) or `occurred`, `severity`
(Information/Notice/Warning/Error/Critical/Fatal), `group_name` (ESET static group path), `group_description`,
`os_name`, `tenant_name`, `tenant_uuid`. Per type (ESET documentation "Events exported to JSON format"):

| event_type | keys |
|---|---|
| Threat_Event | threat_type, threat_name, threat_flags, scanner_id, scan_id, engine_version, object_type, object_uri, action_taken, action_error, threat_handled, need_restart, username, processname, circumstances, hash (SHA-1), firstseen, detection_uuid |
| FirewallAggregated_Event | event, source_address, source_port, target_address, target_port, protocol, account, process_name, rule_name, rule_id, inbound, threat_name, aggregate_count, action, handled |
| HipsAggregated_Event | application, operation, target, action, action_taken, rule_name, rule_id, aggregate_count, handled |
| FilteredWebsites_Event | processname, username, hash, event, rule_id, action_taken, scanner_id, object_uri, target_address, handled |
| BlockedFiles_Event | processname, username, hash, object_uri, action, firstseen, cause, description, handled |
| ESET Inspect Alert | processname, username, rulename, count, hash, eiconsolelink, computer_severity_score, severity_score, trigger_event, command_line, operation, resolved, detection_uuid |
| Incident_Event | uuid, name, status, url, indicator_count, device_count, process_count, module_count, action (Create/Update) |
| Audit_Event | domain, action, target, detail, user, result |

The appliance adds the label `eset_collector` (its agent name) and, on what it had to write itself, members whose
names begin with `collector_`:

| Line in the event files | Members |
|---|---|
| an ESET event in JSON | `collector_id`: a 64-bit hash of the event as received (the repeat rules 100800-100833 use it) |
| an event ESET shortened (messages above 8000 characters) | the members that arrived complete, `collector_truncated` (`yes`), `collector_rest` (the rest of the received text); `collector_event` (`truncated`) when the event type itself was cut off |
| a CEF or LEEF message, or any other text | `collector_event` (`unparsed`), `received`, `srcip`, `tenant`, `format` (`cef`, `leef`, `other`), `category`, `name`, `severity_number`, `class_id`, `message` (as received, envelope included); `collector_envelope` (`left out`) when the envelope (a field of an RFC 5424 header, a BSD host name or tag) held bytes outside printable ASCII, `message` then holding the message part alone |
| a heartbeat | `collector_event` (`heartbeat`), `received`, `srcip`, `tenant`, `message`; `collector_envelope` (`left out`) when the envelope (a field of an RFC 5424 header, a BSD host name or tag) held bytes outside printable ASCII, `message` then holding the message part alone |

ESET has announced that `count`, `eialarmid` and `computer_severity_score` leave the ESET Inspect alerts on March
9th, 2027; no rule depends on them.

ESET Cloud Office Security (format JSON) sends flat objects with members in Pascal case and `LogType` naming the
kind of message. Its test message: `From`, `To`, `Subject` ("ESET Cloud Office Security test message"),
`MailboxOwner`, `Sender`, `TimeStamp`, `LogType: scanResultLog`; an audit message: `Action`, `Objects`, `Status`,
`IpAddress`, `User`, `Section`, `TimeStamp`, `LogType: auditLog`. A scan result carries the optional fields chosen
in the ECOS console (up to 32). Wazuh reserves the name `Status` for a static field of its own, also in this
spelling: a rule cannot read it with `<field>`, so rule 100637 reads it in the event text.

Field mapping worth knowing: the JSON decoder stores the ESET key `user` as `data.dstuser` (the rules use
`$(dstuser)`), and console login attempts carry the account name in `target`, not in `user`. A synthetic audit
event for testing the audit rules is in `tests/audit-sample.json` (send it with `tests/send-test-event.sh`).

## 5. Suggested next steps on the manager

* VirusTotal/MISP enrichment on `data.hash` (Threat_Event, BlockedFiles_Event, Inspect alerts).
* E-mail/Slack integration for level >= 10 (`<integration>` in `ossec.conf`).
* Dashboard: detections per `data.group_name`, top `data.rulename`, endpoints with `data.threat_handled=false`, incidents.
* Liveness: rule 100598 reports a silent ESET feed (no heartbeat for 30 minutes, measured on the appliance, of each
  ESET service on its own while both are configured; or nothing for 48 hours from a service that sent every day); the
  heartbeats themselves arrive as alerts of rule 100602 (level 3, every 1 to 3 minutes; lower its level in a local
  rule if you do not want them in the indexer). A receiver that does not listen is rule 100689 (two state reports in
  a row); while it does not run at all, 100689 is the alert that comes, as 100598 then waits until the receiver runs
  again (section 1, "A receiver that does not listen"). Watch the appliance's own agent connection on the manager as
  well.
* Duplicates after failures: section 6 stores each ESET event once in the indexer.
* A counted check of the whole way, from the appliance's port to your manager (optional, before ESET is connected
  or after a change on the manager): `tests/load/send.py` of the repository sends numbered test events at a rate of
  your choice, from a host the appliance allows (`esetlog set-test-sources`), and `tests/load/count.sh` says on the
  manager which of them arrived. The events are of the type `Test`, as the "Test log" of the ESET PROTECT console
  (rule 100508, level 3), each with its own number, so none merges with another. For example 1200 events in a
  minute, with the appliance's certificate verified as ESET verifies it:

  ```
  python3 send.py <appliance address> CHECK1 --rate 20 --seconds 60 --ca ca.pem --name <name in the certificate>
  # on the manager, a minute later:
  sh count.sh CHECK1 1 1200 /var/ossec/logs/alerts/alerts.json
  ```

  `count.sh` names the numbers that are missing and those that arrived more than once; `esetlog trace-event
  CHECK1-0000600` on the appliance says where a single one is. Run it with the rate and the event size you expect
  from ESET (`--size`) to see what your manager takes; [docs/DEPLOYMENT.md](../docs/DEPLOYMENT.md), "Sizing",
  has the figures measured for the appliance.

## 6. One document per ESET event (optional)

Delivery is "at least once" on both ways. The appliance sends again what the manager has not confirmed (the
events of the last 10 to 25 seconds after a node lost its power, after a restart of the manager, after the agent
moved to another node of a cluster), and ESET itself sends some events a second time after its connection broke.
Nothing is lost, but each copy becomes a second alert; in a busy tenant (hundreds of events a second) one restart
of the manager repeats thousands of them.

`eset-syslogger-dedup.sh` stores every ESET event once in the indexer. It installs the ingest pipeline
`eset-syslogger-dedup` (`eset-syslogger-dedup-pipeline.json`, next to the script) and adds a call of it as the last
processor of the Wazuh alerts pipeline (`filebeat-*-wazuh-alerts-pipeline`). The pipeline gives each alert of an
ESET event a document id: the SHA-256 of the event's fields as ESET sent them (`data` without the label
`eset_collector`, which names the node, and without `collector_id`) and the id of the rule that alerted. A copy
that ends in the same rule replaces the first document, whichever node of a pair or of a Wazuh cluster it came
through, and whether the appliance or ESET sent it again. A copy that ends in another rule (a repeat rule, a
correlation it completes) is a document of its own. Alerts of other agents, and the appliance's own alerts, pass
unchanged. Two events that ESET produced with exactly the same fields, their time included, cannot be told from an
event sent twice: with the pipeline they are one document, without it two.

```
# on a manager node, or anywhere the indexer's REST API answers (curl and python3; on a manager node Wazuh's own
# python3 is used when there is no other). INDEXER_CA: the CA of the indexer, as in Filebeat's configuration
# (on a manager node the CA named in /etc/filebeat/filebeat.yml is taken when INDEXER_CA is not set;
# INDEXER_INSECURE=1 skips the check, except for watch).
INDEXER_URL=https://<indexer>:9200 INDEXER_USER=admin INDEXER_CA=<root-ca.pem> bash eset-syslogger-dedup.sh install
bash eset-syslogger-dedup.sh status        # the pipeline, and whether the call is in the alerts pipeline
bash eset-syslogger-dedup.sh repair        # puts back what is missing (after a Wazuh upgrade)
bash eset-syslogger-dedup.sh watch         # as root: a timer runs repair every 10 minutes
bash eset-syslogger-dedup.sh unwatch       # the timer and its account removed
bash eset-syslogger-dedup.sh remove        # the call and the pipeline taken out again
```

* Only the indexer changes: nothing on the managers or in Filebeat, no restart. `install` saves a copy of the Wazuh
  alerts pipeline in the current directory before it changes it, and does nothing when the call is already there.
* An index template with a final pipeline does not work for this: the Wazuh alerts pipeline moves each alert to
  the index of its day, and the indexer then runs no final pipeline.
* A Wazuh upgrade that loads the alerts pipeline again (`filebeat setup --pipelines`) drops the call. `watch`
  (run as root on a manager node, or on any machine with systemd or cron that reaches the indexer) creates an
  indexer account `eset-syslogger-dedup` that may only read and store ingest pipelines, keeps its random password
  in `/etc/eset-syslogger-dedup.env` (root only) and runs `repair` every 10 minutes. The account that runs `watch`
  needs access to the indexer's security API (`admin` has it). Without the timer, run `repair` after an upgrade
  (`status` tells). Without the call nothing is lost; the copies are stored again, as before.
* `install` stores the pipeline again, so it also brings a newer version of it; `repair` never replaces one.
* What the manager sends itself for a copy (mail, integrations): see the repeat rules in section 1.
* ESET events identical in every field (several identical audit entries of the same second, for example) are
  stored once. Detections are not concerned: each one carries its own `detection_uuid`.
* A copy that lands in the index of the next day (just after midnight UTC) is a second document.
* Tested on a two-node Wazuh cluster: both manager nodes stopped for a minute while 5 events a second arrived;
  140 events reached the manager twice (the copies through the other node of the cluster), the indexer holds each
  of the 1500 events once, and the call stayed in place across the restart of the managers and Filebeat.
  `filebeat setup --pipelines` removed the call; `repair`, run with the account of `watch`, put it back. That
  account got 403 for a search of the alerts, the list of indices and the security API.

## 7. Checks on the manager

`eset-syslogger-check.sh` is run by hand by the administrator of the Wazuh manager, on a manager node; it is not a
service. It needs bash, curl and python3 (Wazuh's own python3 serves). The credentials of the indexer stay on the
side of the manager: the appliance never needs them.

| Command | What it checks |
|---|---|
| `eset-syslogger-check.sh rules [SHA256SUMS]` | the installed rules file: the release it names (`eset-syslogger rules, version` in its header), its SHA-256 and, given the `SHA256SUMS` of a release (verified with gpg first), whether it is that release's file |
| `eset-syslogger-check.sh logtest` | a sample of each kind the appliance delivers (a test message of ESET PROTECT and of ESET Cloud Office Security, a failed console login, a heartbeat, a seal, the state report and one in which the receiver did not listen, the warning of a silent feed) through `wazuh-logtest`: the rule and level each gets against the ones these rules give it |
| `eset-syslogger-check.sh index [days]` | the seals of the last days (default 2) as the indexer holds them (rule 100628): each seal's hash computed again from its fields, the chain of each appliance without a gap and without a branch, and the sample `collector_id` each seal names found among the alerts, so that the events of the sealed files are known to have reached the index |
| `eset-syslogger-check.sh template install\|status` | an index template that maps the numbers of the state report (`data.collector_state.*`, rule 100627) as numbers, so that they can be charted; it applies to the daily indices made from then on, those made before keep text |

`index` and `template` reach the indexer as `eset-syslogger-dedup.sh` does: `INDEXER_URL` (default
`https://localhost:9200`), `INDEXER_USER` (default `admin`), `INDEXER_PASSWORD` (asked for when not set),
`INDEXER_CA` (default: the CA in Filebeat's settings), `INDEXER_INSECURE=1` to skip the certificate check;
`ALERTS` (default `wazuh-alerts-*`) names the alerts indices they read and the indices the template applies to. The
exit status is 0 when everything is as expected, 1 when not and 2 when something could not be asked (the indexer did
not answer). A gap in a chain is a seal whose seal before is not in the indexer: it was lost on the way (the delivery
guard confirms seals like events, so look at the appliance's `esetlog verify-store` and its feed), or it lies before
the days asked for (ask for more days). A branch is a seal followed by two seals, or a file sealed twice: an
appliance seals one file at a time and never seals a file again, so its event store was written anew from that
point, or the appliance came back from an older copy of its disk (a restored backup of its virtual machine). The line
counts of the two seals of a file show what the indexer holds that the appliance no longer has. A sample event
missing from the alerts is an event of a sealed file that the manager received but the indexer does not hold, or one
the rules did not raise an alert for.
