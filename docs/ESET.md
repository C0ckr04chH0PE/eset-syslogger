# ESET side

The appliance receives the syslog export of ESET's cloud services: ESET PROTECT (Syslog Forwarder) and ESET Cloud
Office Security (Syslogs). Each of them is optional, at least one is configured: the wizard asks for the region of
each (or none), a running appliance changes them with `esetlog set-region` and `esetlog set-ecos-region`. Both
connect to the same address and port over TLS, each from its own source addresses; on-premises ESET servers are not
a source of this appliance.

Both consoles step by step, with screenshots: [INSTALL-SINGLE.md](INSTALL-SINGLE.md#5-eset) and, for a pair,
[INSTALL-HA.md](INSTALL-HA.md#6-eset).

## ESET PROTECT: Syslog Forwarder settings

ESET PROTECT (cloud): Integrations > Marketplace > **Syslog Forwarder** > Connect (older consoles: More > Settings >
Syslog). Required permission set: "Settings" or "Integrations & Marketplace".

| Setting | Value |
|---|---|
| Format of payload | **JSON** |
| Format of envelope | **Syslog** (RFC 5424) |
| Minimal log level | Information |
| Destination IP or FQDN of TLS-compatible syslog server | your `FQDN` (DNS A record pointing to the appliance's public IPv4) or the public IPv4 itself |
| Port | **6514** |
| Octet-counted framing | **on** (RFC 5425) |
| Event types to log | Antivirus, HIPS, Firewall, Web protection, Audit log, Blocked files, ESET Inspect alerts, Incidents |
| Validate CA Root certificates of TLS connections | **on** |
| Insert certificate chain including root cert (PEM) | the private root CA: printed by `esetlog show-ca` on the appliance (installer ISO), or `out/ca.pem` from `build.sh` (build-host workflow) |

The configuration becomes effective within about 10 minutes. **Test Log** sends a test message (event type `Test`,
rule 100508; its Syslog header has an empty host name, which the appliance accepts). The status of the integration
(Error / Active) is shown on the Integrations page; "the syslog server refused the connection" means that no TCP
connection could be established; almost always a firewall/port-forwarding/source-address issue, see below.

## ESET Cloud Office Security: Syslogs settings

ESET Cloud Office Security (Microsoft 365 and Google Workspace: mailboxes, OneDrive and Google Drive, SharePoint sites,
Teams groups): Settings > Syslogs > New syslog; Create syslog saves it.

| Setting | Value |
|---|---|
| Select Tenants | the tenants whose messages are to reach Wazuh |
| Format | **JSON** (CEF, LEEF and ECS are received and forwarded too; the manager rules are written for JSON) |
| IP/Hostname | your `FQDN` or the public IPv4, as for ESET PROTECT |
| Port | **6514** (ECOS accepts 6400 to 6600; the appliance listens on 6514) |
| Terminate the log with newline character | **on**: ECOS does not count octets, so without a line feed the messages that follow each other on an open connection run together |
| Log detections | the kinds you want; **Clean** adds one message per clean mail or file (ECOS itself keeps them three days only), so expect many on a busy tenant |
| Optional fields for scan logs | All |
| Send audit logs | on |
| Use custom certificate | **on**, with the chain printed by `esetlog show-chain`: the server certificate followed by the root CA |

ECOS checks the server certificate itself: the root CA alone is refused ("The TLS certificate on the server is
invalid", the receiver logs `tlsv1 alert unknown ca`). Because the chain holds the server certificate, paste the new
chain after every `esetlog cert-renew` (the command reminds of it). **Send test log** sends a test message (rule
100632).

## ESET source addresses (allow-list)

ESET publishes the addresses its data centers use for syslog export in KB332 ("Ports and addresses required to use
your ESET product with a third-party firewall", section "Syslog security restrictions and limits"). The console URL
shows the region of your tenant; the region code is what the wizard, the answers file (`ESET_REGION`) and
`esetlog set-region` take:

| Console | Region code | Region | Source addresses (KB332, verify before use) |
|---|---|---|---|
| `eu02.protect.eset.com` | `eu` | Europe | 51.136.106.164, 51.136.106.165, 51.136.106.166, 51.136.106.167, 20.16.120.5 |
| `de01.protect.eset.com` | `de` | Germany | 20.170.86.116, 4.184.232.133 |
| `us02.protect.eset.com` | `us` | USA | 40.81.8.148, 40.81.8.149, 40.81.8.150, 40.81.8.151, 40.86.163.190 |
| `ca01.protect.eset.com` | `ca` | Canada | 20.48.241.160, 20.48.241.161, 20.48.241.162, 20.48.241.163, 52.138.52.138 |
| `jp02.protect.eset.com` | `jp` | Japan | 20.78.10.184, 20.78.10.185, 20.78.10.186, 20.78.10.187, 48.210.54.247 |

ESET Cloud Office Security sends from one address per data center (its online help, "Syslogs", "Additional security
settings"); the ECOS console names the data center of its instance under About. The wizard, the answers file
(`ECOS_REGION`) and `esetlog set-ecos-region` take the code:

| ECOS data center | Code | Source address (verify before use) |
|---|---|---|
| Canada | `ca` | 52.228.24.113 |
| Germany | `de` | 4.184.182.90 |
| Europe | `eu` | 51.144.165.221 |
| USA | `us` | 40.83.165.184 |

With an HA pair ([HA.md](HA.md)) the destination is the shared address (or the public address your edge forwards
to it): one destination per console, the same certificate on both nodes, nothing to change when the active node
changes.

The appliance allows exactly the addresses of the chosen regions (in the build-host workflow put them into
`ESET_SYSLOG_SOURCES` and `ECOS_SOURCES`); configure the same addresses on the edge firewall/port forwarding. A wrong
region shows up as "refused the connection" in the console and nothing at all on the appliance.

## Certificate requirements

ESET's documentation requires, when validation is enabled: the **whole chain in PEM including the root** (there are
no built-in trusted CAs), a CA that is X.509 v3 with Basic Constraints, and a server certificate with a
**Subject Alternative Name** matching the configured destination (`DNS:` for a name, `IP:` for an address). The
appliance's PKI satisfies this: the root CA (`esetlog show-ca`, or `out/ca.pem`) is an X.509 v3 CA with Basic
Constraints, `server.crt` presented by rsyslog contains the leaf and the root, the SAN holds `FQDN` and, if set,
`CERT_IP_SAN` (with a bare IPv4 as the identity the SAN holds only that IP). ESET does not present a client
certificate; the appliance authenticates ESET by source address. ESET PROTECT takes the root CA (`esetlog show-ca`);
ESET Cloud Office Security takes the chain with the server certificate (`esetlog show-chain`), see above.

## What arrives

ESET documents eight event categories for the syslog export, and no others ("Events exported to JSON format",
"Syslog Forwarder"): Antivirus (`Threat_Event`), Firewall (`FirewallAggregated_Event`), HIPS
(`HipsAggregated_Event`), Audit log (`Audit_Event`), Web protection (`FilteredWebsites_Event`), ESET Inspect
alerts (`ESET Inspect Alert` in real exports, `EnterpriseInspectorAlert_Event` in the field list), Blocked files
(`BlockedFiles_Event`) and Incidents (`Incident_Event` in real exports, `Incidents` in the field list). The
payload format is JSON, CEF or LEEF, the envelope RFC 5424 ("Syslog") or RFC 3164 ("BSD"); transport and port
are fixed (TLS, 6514).

The appliance forwards every message it receives to the Wazuh manager, whatever its format. JSON with the Syslog
envelope is the recommended setting, because the manager rules are written for the JSON fields:

| What arrives | What the Wazuh agent forwards | Rules on the manager |
|---|---|---|
| a JSON event, with either envelope | the JSON object unchanged, without the byte order mark, with `collector_id` added (a hash of the event, the same for a copy) | by event type (100500-100584); a type the rules do not know: 100509 and, by severity, 100501-100503; a JSON object without an event type: 100600 |
| a JSON event that ESET shortened | the members that arrived complete, `collector_truncated: yes`, the rest of the received text in `collector_rest`, and `collector_id` | the rules of its type; shortened before its type: 100603 |
| a CEF or LEEF message | a JSON object with `collector_event: unparsed`, the format, the category, name and severity of its header, and the message as received | 100605-100610, by severity and category |
| any other text | the same object with `format: other` and the message as received | 100604 |
| a HEARTBEAT | a JSON object with `collector_event: heartbeat` | 100602 (level 3) |
| the test message of the ESET PROTECT console | the JSON object unchanged (event type `Test`) | 100508 |
| a message of ESET Cloud Office Security in JSON | the JSON object unchanged (member `LogType`: `scanResultLog`, `auditLog`) | 100630-100637: scan results, its test message, audit messages (failed operations level 6) |
| the audit entry of a client task's run (`Client trigger` / `Assign`) | the entry unchanged, and one more object with `collector_event: task_run`: the task's name, target and trigger, its type looked up by the appliance (`task_type`, `task_type_source`) | the entry: 100580; the object: 100740-100771 by task type, 100741 type unknown |

Details:

* A persistent TLS connection per configuration; `HEARTBEAT` messages (facility local7) every 1 to 3 minutes;
  unused connections are closed by ESET after 15 minutes ("Syslog export settings constraints").
* RFC 5424 header: `<PRI>1 <timestamp> <tenant-uuid> ERAServer <procid> - - ` followed by a UTF-8 BOM and one JSON
  object per message. The appliance strips the BOM and writes the JSON unchanged, with `collector_id` added.
* The HOSTNAME field of that header identifies the sending tenant. ESET's source addresses are shared by every
  tenant of the region, so another tenant could point its Syslog Forwarder at your appliance. Pin your own tenant
  once the first events arrived: `esetlog status` lists the identifiers seen (`tenant=` in
  `/var/log/esetlog/eset-audit.log`), `esetlog set-tenant <id>` accepts only that one; messages from other
  tenants go to `/var/log/esetlog/eset-rejected.log` and raise rule 100596 on the manager. A console with several
  companies sends the events of the endpoints under the tenant of their company and its own audit log under the
  tenant above them (seen on a real console: the detections and ESET Inspect alerts under the company, the
  `Audit_Event` messages under the top-level tenant): pin all of them, `esetlog set-tenant "<id> <id>"` (up to
  eight). The console's test message names no tenant and is not filtered either, so **Test Log** still arrives
  once tenants are pinned. This is the one case
  in which a received message is not forwarded. Heartbeats carry no event and are not filtered by tenant. Until a
  tenant is pinned, `esetlog doctor` and the self-check say so. The tenant filter is one of ESET PROTECT: what
  arrives from the addresses of ESET Cloud Office Security is not filtered (its Syslog header names the sending ECOS
  host, e.g. `eu1.ecos.eset.com`, shown as `tenant=` in the audit log; the tenants are chosen in the ECOS console).
* The BSD envelope names no tenant. With it the appliance takes the tenant from the event itself: `tenant_uuid`
  of a JSON event, `cs9` (label `TenantUuid`) of a CEF message, `tenantUuid` of a LEEF message. While a tenant
  is pinned, a message that names none in either place is rejected (plain text in the BSD envelope, for one).
  In the Syslog envelope the envelope decides for CEF, LEEF and plain text; a JSON event is also accepted by its
  own `tenant_uuid`.
* Messages longer than 8000 characters are shortened by ESET, which leaves damaged JSON; long `trigger_event`
  fields of ESET Inspect alerts are the usual cause. The appliance repairs what can be repaired (table above), so
  the event still reaches the manager with its type, endpoint and severity. A local copy of every message that
  was not a complete JSON event is kept in `/var/log/esetlog/eset-nonjson.log` (`esetlog nonjson`; the audit log
  marks them `truncated` or `unparsed`).
* Sizes: a JSON event passes (with `collector_id` added) up to 64 500 bytes, of anything else 32 000 bytes are kept (never a character cut in two)
  (the Wazuh agent sends at most 65 279 bytes per line, the Wazuh indexer stores at most 32 766 bytes in one value).
  ESET's own limit of 8000 characters is far below both. The receiver accepts messages up to 64 KB; a longer frame
  is cut there (rsyslog reports it in `rsyslogd.log`).
* Field variants seen in real exports are covered by the rules: `occured` and `occurred`, the event type names
  above, numbers and booleans sent as strings. ESET has announced the removal of `count`, `eialarmid` and
  `computer_severity_score` from ESET Inspect alerts for March 9th, 2027; no rule depends on them.
* Client tasks: the audit entry that creates a task names its type (`Creating client task ''NAME'' of type
  ''TYPE''.`, rules 100700-100739 by type), the entry of a run only its name (`Assigning client task ''NAME'' to
  computer ''TARGET'' with trigger ''TRIGGER''.`). The appliance learns the types and adds the type to every run
  ([OPERATIONS.md](OPERATIONS.md), "Client tasks"). ESET sends its audit entries in batches and not
  in order: runs were seen 30 seconds before the creation of their task. The console's context menu creates
  tasks of its own, named in the console's language, and reuses them.
* The audit entries of ESET Inspect's own console arrive as `Audit_Event` with domain `ESET Inspect` (logins,
  detections resolved, questions).
* A Live Terminal session (a remote shell on an endpoint, opened from the console) leaves a client task of type
  `Live Terminal` (created, level 10; run, level 12) and the session itself: domain `Computer`, actions `Terminal
  connection` (rule 100640, level 12) and `Terminal disconnection` (100641), the computer, its group, the session
  and the process in the detail. Audit entries now also carry the computer's `hostname`, `ipv4`, `os_name` and
  `group_name`.
* ESET PROTECT's own notifications: rules 100780-100784 stand for those of its default ones that the syslog export
  can stand for (all mailed but the new computer, 100784); the others stay ESET's mail, and 100785 shows each notification that fired, without a mail
  (wazuh/README.md, "ESET's notifications in Wazuh").
* ESET does not document what it does with events it cannot deliver. In the tests ESET PROTECT in the cloud kept
  the events of breaks of 2 to 22 minutes and delivered them once it had connected again ([HA.md](HA.md),
  "Roles"); for longer breaks nothing is known, so count them as lost. Keep restarts short (the update window
  reboots in well under a minute) and monitor the heartbeat (rule 100598). After the receiver closed its
  connection (a restart), ESET PROTECT connects again only with the next event it has to send, minutes later; the
  heartbeats of that time do not arrive.
* Duplicate deliveries by ESET have been observed (identical events milliseconds apart), and the appliance itself
  sends an event again when its arrival at the manager is not confirmed
  ([OPERATIONS.md](OPERATIONS.md), "Delivery to the manager"). De-duplicate by `detection_uuid` where it matters.

## What ESET does not send this way

The syslog export of ESET PROTECT covers the eight categories above. According to ESET's documentation the
following are not part of it, so they cannot reach the appliance through the Syslog Forwarder:

* Vulnerability and patch management data: available through the ESET Connect API only.
* Notifications in plain text: an option of ESET PROTECT On-Prem only.
* The audit log of ESET PROTECT Hub: CSV or PDF export only.
* The results of client task runs (finished, failed): the console and the ESET Connect API only.
* Notifications of the console (e-mail or webhook only). A subscription about to expire, outdated modules and
  computers that stopped connecting are known to the console alone: keep those notifications on in ESET. When
  such a notification fires, the audit log records it (`Notification` / `Start`), and that entry reaches Wazuh
  (rule 100785, level 10, no mail).

## Pitfalls seen in practice

* Saving the configuration fails with "Received status code 403" when the destination is a dynamic-DNS style name
  (e.g. `*.sslip.io`, `*.nip.io`). Use a regular domain name or the IP address.
* Status "Error - the syslog server refused the connection": wrong region addresses, port forwarding missing, or
  the edge device changing the source address. Check with `tests/public-check.sh` (nothing should be visible from
  arbitrary addresses) and with the appliance's firewall log (`esetlog fw-log`) for drops from ESET addresses.
* The console shows the configuration as Active only after the first successful delivery; use **Test Log**.
* ESET Cloud Office Security: "The TLS certificate on the server is invalid" with the root CA alone pasted; paste the
  chain of `esetlog show-chain` (server certificate and root CA). Without "Terminate the log with newline character"
  its messages run together on the open connection.
