version: 2
ethernets:
  eth0:
    match: { macaddress: "@@WAN_MAC@@" }
    set-name: eth0
    link-local: []
@@WAN_BLOCK@@
  eth1:
    match: { macaddress: "@@LAN_MAC@@" }
    set-name: eth1
    link-local: []
    dhcp4: false
    dhcp6: false
    addresses: [ "@@LAN_ADDR@@" ]
@@LAN_ROUTES@@
