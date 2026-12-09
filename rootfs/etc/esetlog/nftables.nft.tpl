#!/usr/sbin/nft -f
# eset-syslogger - host firewall, rendered by esetlog-render from /etc/esetlog/config
# eth0 = WAN/DMZ (ESET side), eth1 = LAN (Wazuh side); drop both ways except for the sets below. @mirror is
# filled during the update window, @eset_out by the local resolver while ESET's products run (esetlog edr-install).
flush ruleset

define WAN = "eth0"
define LAN = "eth1"

table inet filter {
    set eset_src   { type ipv4_addr; flags interval; comment "ESET cloud syslog sources (ESET PROTECT, ESET Cloud Office Security) and test sources"; elements = { @@ESET_SYSLOG_SOURCES@@ } }
    set dns_srv    { type ipv4_addr; comment "DNS resolvers"; elements = { @@DNS_SERVERS@@ } }
    set ntp_srv    { type ipv4_addr; comment "NTP servers"; @@NTP_ELEMENTS@@ }
    set wazuh_mgr  { type ipv4_addr; comment "Wazuh server nodes"; elements = { @@WAZUH_MANAGER@@ } }
    set mirror     { type ipv4_addr; flags timeout; comment "Debian mirrors, timed entries added by esetlog-update"; }
    set ssh_src    { type ipv4_addr; flags interval; comment "administrative SSH from the LAN"; @@SSH_ELEMENTS@@ }
    set eset_out   { type ipv4_addr; comment "addresses of ESET's own services, added when their names are resolved (ESET products on the appliance)"; }

    chain input {
        type filter hook input priority filter; policy drop;
        iif "lo" accept
        ct state invalid counter drop
        ct state established,related accept
        # the only service on the WAN side: syslog over TLS from ESET addresses (HA pair: to the shared address,
        # held by the active node alone). No rate limit: one bucket would be shared by all ESET addresses, which are
        # public and spoofable; SYN cookies and the receiver's MaxSessions bound it
        iifname $WAN @@ESET_DADDR@@ip saddr @eset_src tcp dport 6514 ct state new counter accept comment "ESET syslog TLS"
        # LAN: echo from the Wazuh server nodes (diagnostics) and optional SSH
        iifname $LAN ip saddr @wazuh_mgr icmp type echo-request limit rate 5/second accept
        @@SSH_RULE@@
        @@HA_IN@@
        limit rate 10/minute burst 20 packets log prefix "nft-drop-in: " level info
        counter drop
    }

    chain forward {
        type filter hook forward priority filter; policy drop;
    }

    chain output {
        type filter hook output priority filter; policy drop;
        oif "lo" accept
        ct state invalid counter drop
        ct state established,related accept
        # egress is also bound to the process owner, so the unprivileged receiver cannot use DNS, NTP or the mirrors
        oifname $WAN ip daddr @dns_srv udp dport 53 meta skuid { @@DNS_USERS@@ } accept
        oifname $WAN ip daddr @dns_srv tcp dport 53 meta skuid { @@DNS_USERS@@ } accept
        oifname $WAN ip daddr @ntp_srv udp dport 123 meta skuid { "root", "_chrony" } accept
        oifname $WAN ip daddr @mirror  tcp dport { 80, 443 } meta skuid { "root", "_apt" } counter accept comment "OS updates"
        oifname $LAN ip daddr @wazuh_mgr tcp dport { 1514, 1515 } counter accept comment "Wazuh agent"
        oifname $LAN ip daddr @wazuh_mgr icmp type echo-request limit rate 5/second accept
        @@HA_OUT@@
        @@EDR_OUT@@
        limit rate 10/minute burst 20 packets log prefix "nft-drop-out: " level info
        counter drop
    }
}
