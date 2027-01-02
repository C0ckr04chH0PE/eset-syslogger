#!/usr/bin/env bash
# shellcheck disable=SC2054  # the arguments of QEMU hold commas
# tests/vm/inside.sh - the part of the machine tests that runs inside their container; tests/vm/run.sh starts the
# container and calls the steps below: virtual machines with QEMU and KVM, their network, commands on the installed
# appliances over SSH, the test sender, a port scan.
#
# The network, all of it inside this container (documentation addresses, RFC 5737):
#   br-wan 198.51.100.0/24   the WAN side of the appliances: .1 this container (their gateway and resolver, and the
#                            source the appliances allow for tests), .2 a second address of this container (a source
#                            no list names), .10 the shared address of a pair, .11 node a, .12 node b
#   br-lan 192.0.2.0/24      their LAN side: .1 this container (SSH comes from here; its ports 1514 and 1515 lead to
#                            the Wazuh manager's container), .11 node a, .12 node b
#
#   net <manager address> <enrollment password> <run id>   bridges, taps, resolver, the way to the manager, the SSH
#                                           key and the passwords of this run
#   install <node> <variant> <single|a|b|answers=<file>> [answer ...]   a machine with an empty disk, the installer
#                                           ISO (/iso/installer.iso) and an answers volume: it installs unattended
#                                           (answers=<file>: that file, an export of esetlog config-export, with the
#                                           passwords of this run added)
#   start <node>                            the machine again, from its disk alone (after cut or powerdown)
#   wait-ready <node> <seconds>             until the first start of the appliance has finished
#   wait-up <node> <seconds> [boot id]      until the appliance answers and its start has finished (with a boot id:
#                                           in another start than that one)
#   guest <node> '<commands>'               commands in a root shell of the appliance (T=<seconds>, default 60)
#   put <node> <file> <name>                a file of this container into the administrator's home on the appliance
#   get <node> <file> <local file>          a file of the appliance the administrator can read, into this container
#   ca <node>                               the appliance's root CA into /w/ca.pem (esetlog show-ca)
#   send <name> <send.py arguments>         the test sender in the background: its output in /out/send-<name>.log,
#                                           a line a second in /out/send-<name>.progress
#   send-wait <name> <seconds>              until that sender has ended; prints its output
#   send-stop <name>                        ends it now
#   sent-before <name> <unix time>          the number of the last event that sender had sent by then
#   send-broke <name>                       the number of the event at which that sender last met an error (0: never)
#   now                                     this container's clock (unix time): the senders' progress goes by it
#   bundle <node>                           esetlog support-bundle there; fails when the bundle holds a password of
#                                           this run or a private key; a copy in /out/<node>/
#   scan <target> <source>                  the TCP ports the target shows as open to that source (all 65535 tried)
#   probe <target> <source>                 once the target answers ARP (its interface is up), what it answers that
#                                           source: a ping and a TCP SYN to 22 and 6514 (a firewall that drops all:
#                                           "echo: no reply; 22: filtered; 6514: filtered")
#   cut <node>                              ends the machine at once, as a power cut does
#   cut-at <node> <pattern> <seconds> [lines]   the same once the machine's serial console shows a line with the
#                                           pattern (grep -E), or that many such lines: looked for five times a
#                                           second, so that a step is cut off as it begins; prints the line and the
#                                           console's last line then
#   powerdown <node> <seconds>              the power button (ACPI), as a hypervisor's shutdown sends it
#   shot <node> <label>                     a picture of the machine's screen, /out/<node>/<label>.png
#   manager-cut | manager-back              the way to the manager closed (its connections end), and open again
#   mirror-cut | mirror-back                the way out to the Debian mirrors refused (a connection is rejected at
#                                           once; names still resolve), and open again: a network cut too far
#   wazuh-cut | wazuh-back                  the way out to packages.wazuh.com alone refused in the same way (the
#                                           resolver puts the addresses it answers for that name into a set; the
#                                           Debian mirrors stay open), and open again; wazuh-cut prints how many
#                                           addresses the set holds, wazuh-back how many packets were refused
#   wait-console <node> <pattern> <seconds> [lines]   until the machine's serial console shows a line with the
#                                           pattern (grep -E), or that many such lines (default 1: the console of a
#                                           node goes on through all its machines)
#   console-run <node> '<command>'          logs in on the machine's screen as the administrator and runs the command
#                                           with sudo, typed on its keyboard (an operator at the hypervisor's
#                                           console: for an appliance that has no SSH yet); a picture of the screen
#                                           afterwards, /out/<node>/console-run.png
#
# Machine variants (MEM megabytes, default 1024; CPUS, default 1; DISK_GB, default 16):
#   pve-bios      SeaBIOS, i440fx, virtio-scsi disk, IDE DVD drives, virtio network adapters (Proxmox VE defaults)
#   pve-uefi-sb   OVMF with the Microsoft keys and Secure Boot on, q35, virtio-scsi disk, SATA DVD drives, virtio
#   libvirt-uefi  OVMF, q35, virtio-blk disk (vda), SATA DVD drives, virtio (virt-manager defaults)
#   nvme-uefi     OVMF, q35, NVMe disk (nvme0n1), SATA DVD drives, e1000e
#   vmware-like   SeaBIOS, i440fx, VMware's device models (pvscsi, vmxnet3) and DMI vendor: the drivers and the first
#                 start's branch for VMware, not VMware itself
#   vmware-sata   OVMF, q35, AHCI disk, e1000e, DMI vendor of VMware
#   vbox-like     SeaBIOS, i440fx, AHCI disk, IDE DVD drives, e1000, DMI vendor of VirtualBox
set -u
W=/w; OUT=/out; SRC=/src
WAN=198.51.100; LAN=192.0.2
ADMIN=vmadmin; NAME=syslog.vm.test
say(){ echo "[$(date -u +%T)] $*"; }
die(){ echo "inside.sh: $*" >&2; exit 2; }

node(){ # node <a|b>: the values of that machine
  local hex
  case "${1:-}" in a) IDX=11; hex=0a ;; b) IDX=12; hex=0b ;; *) die "node: a or b" ;; esac
  N=$1; D=$W/$N; O=$OUT/$N; WANIP=$WAN.$IDX; LANIP=$LAN.$IDX; MACW=52:54:00:e5:$hex:01; MACL=52:54:00:e5:$hex:02
  # one SSH connection carries all commands for a node (the appliance limits how fast new ones may come)
  SSHO=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o BatchMode=yes -o LogLevel=ERROR
        -o ServerAliveInterval=5 -o ServerAliveCountMax=2 -o ControlMaster=auto -o "ControlPath=$W/ssh-$N.ctl" -o ControlPersist=300 -i "$W/key")
}
variant(){ # variant <name>: the hardware of a machine
  FW=bios; MACHINE=pc; DISK=virtio-scsi; NIC=virtio-net-pci; TARGET=sda; VENDOR=""; PRODUCT=""
  case "${1:-}" in
    pve-bios)     ;;
    pve-uefi-sb)  FW=uefi-sb; MACHINE=q35 ;;
    libvirt-uefi) FW=uefi; MACHINE=q35; DISK=virtio-blk; TARGET=vda ;;
    nvme-uefi)    FW=uefi; MACHINE=q35; DISK=nvme; NIC=e1000e; TARGET=nvme0n1 ;;
    # SeaBIOS has a driver for VMware's paravirtual SCSI controller, the OVMF build of Debian has none
    vmware-like)  DISK=pvscsi; NIC=vmxnet3; VENDOR="VMware, Inc."; PRODUCT="VMware Virtual Platform" ;;
    vmware-sata)  FW=uefi; MACHINE=q35; DISK=ahci; NIC=e1000e; VENDOR="VMware, Inc."; PRODUCT="VMware Virtual Platform" ;;
    vbox-like)    DISK=ahci; NIC=e1000; VENDOR="innotek GmbH"; PRODUCT="VirtualBox" ;;
    *) die "unknown variant ${1:-} (pve-bios pve-uefi-sb libvirt-uefi nvme-uefi vmware-like vmware-sata vbox-like)" ;;
  esac
}
qmp(){ python3 $SRC/tests/vm/qmp.py cmd "$D/qmp.sock" "$1" 2>&1; }
alive(){ [ -s "$D/pid" ] && kill -0 "$(cat "$D/pid")" 2>/dev/null; }
console(){ # console [lines]: the end of the machine's serial console, readable
  tr -d '\r' < "$O/serial.log" 2>/dev/null | sed 's/\x1b\[[!-?]*[ -\/]*[@-~]//g; s/\x1b\][^\x07]*\x07//g; s/\x1b[()][0-9A-B]//g' | grep -v '^ *$' | tail -n "${1:-12}" | cut -c1-200 | sed 's/^/   | /'; }
ssh_reset(){ ssh "${SSHO[@]}" -O exit "$ADMIN@$LANIP" > /dev/null 2>&1; rm -f "$W/ssh-$N.ctl"; }

guest(){ # guest '<commands>': a root shell on node N (sudo takes the first line as the password, every time)
  # shellcheck source=/dev/null
  . $W/secrets.env
  timeout "${T:-60}" ssh "${SSHO[@]}" "$ADMIN@$LANIP" 'sudo -k -S -p "" bash -s' <<EOF
$ADMIN_PASSWORD
$1
EOF
}

net(){ # net <manager address> <enrollment password> <run id>
  [ $# = 3 ] || die "net <manager address> <enrollment password> <run id>"
  local n s
  rnd(){ head -c 64 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | cut -c1-"$1"; }
  ip link add br-wan address 02:00:00:00:01:01 type bridge && ip addr add $WAN.1/24 dev br-wan && ip addr add $WAN.2/24 dev br-wan && ip link set br-wan up || return 1
  ip link add br-lan address 02:00:00:00:02:01 type bridge && ip addr add $LAN.1/24 dev br-lan && ip link set br-lan up || return 1
  for n in a b; do for s in wan lan; do
    ip tuntap add dev "$s-$n" mode tap && ip link set "$s-$n" master "br-$s" && ip link set "$s-$n" up || return 1
  done; done
  # the appliances reach the Debian mirrors through this container (first start, update window), nothing else leads out
  # (vmwazuh: the addresses of packages.wazuh.com, which the resolver adds as it answers for that name; wazuh-cut)
  nft -f - <<EOF || return 1
table ip vmtest {
  chain post { type nat hook postrouting priority 100; ip saddr $WAN.0/24 oifname != "br-wan" masquerade; }
  chain lan_stays { type filter hook forward priority 0; policy accept; iifname "br-lan" oifname != "br-lan" drop; }
}
table ip vmwazuh {
  set refused { type ipv4_addr; }
  chain refuse { type filter hook forward priority -10; policy accept; }
}
EOF
  dnsmasq --listen-address=$WAN.1 --bind-interfaces --no-hosts --nftset=/packages.wazuh.com/4#ip#vmwazuh#refused \
    --pid-file=$W/dnsmasq.pid --log-facility=$OUT/dnsmasq.log || return 1
  echo "$1" > $W/manager; echo "$3" > $W/run
  ssh-keygen -q -t ed25519 -N "" -C esetlog-vm-test -f $W/key || return 1
  # passwords of this run: long enough, with a lower-case and an upper-case letter, a digit and another character
  printf 'ADMIN_PASSWORD=%s\nCA_PASSPHRASE=%s\nHA_PAIR_PASSWORD=%s\nENROLL=%s\n' "Vm-$(rnd 16)-a1B" "Ca-$(rnd 24)-a1B" "Ha-$(rnd 24)-a1B" "$2" > $W/secrets.env
  chmod 0600 $W/secrets.env
  manager_back
  say "network up: WAN $WAN.0/24 and LAN $LAN.0/24 in this container, the Wazuh manager at $1 behind $LAN.1"
}
manager_back(){ local p
  for p in 1514 1515; do
    setsid socat "TCP-LISTEN:$p,bind=$LAN.1,reuseaddr,fork" "TCP:$(cat $W/manager):$p" > /dev/null 2>&1 < /dev/null &
  done; }
manager_cut(){ pkill -f "socat TCP-LISTEN:151[45]"; return 0; }
mirror_cut(){ # the appliances' way out through this container refused: apt gets an error at once, not a long wait
  nft -f - <<EOF
table ip vmcut {
  chain refuse { type filter hook forward priority -10; ip saddr $WAN.0/24 oifname != "br-wan" counter reject; }
}
EOF
}
mirror_back(){ nft delete table ip vmcut 2>/dev/null; return 0; }
# packages.wazuh.com alone: its addresses are in the set refused (net), the Debian mirrors are not
wazuh_cut(){ # the rule, then the number of addresses the resolver has put into the set so far
  nft add rule ip vmwazuh refuse ip saddr $WAN.0/24 ip daddr @refused counter reject || return 1
  nft list set ip vmwazuh refused | grep -o -E '([0-9]{1,3}\.){3}[0-9]{1,3}' | wc -l; }
wazuh_back(){ # the packets refused meanwhile, then the way open again
  nft list chain ip vmwazuh refuse 2>/dev/null | sed -n 's/.* counter packets \([0-9]*\) .*/\1/p' | awk '{ n += $1 } END { print n + 0 }'
  nft flush chain ip vmwazuh refuse 2>/dev/null; return 0; }
wait_console(){ # wait-console <node> <pattern> <seconds> [lines]
  node "$1"; local t0 n=${4:-1}; t0=$(date +%s)
  while [ $(( $(date +%s) - t0 )) -lt "$3" ]; do
    if [ "$(tr -d '\r' < "$O/serial.log" 2>/dev/null | grep -a -c -E -- "$2")" -ge "$n" ]; then
      say "node $N: the console shows /$2/$([ "$n" = 1 ] || echo " ($n lines)") $(( $(date +%s) - t0 )) s after this wait began"; return 0; fi
    alive || { echo "the machine of node $N has ended by itself; its console:"; console; return 1; }
    sleep 5
  done
  echo "node $N: the console did not show /$2/$([ "$n" = 1 ] || echo " in $n lines") in $3 s; its console:"; console 20; shot "$N" wait-console; return 1
}
console_run(){ # console-run <node> '<command>': the administrator logs in on the screen and runs sudo <command>
  node "$1"; local cmd=$2
  # shellcheck source=/dev/null
  . $W/secrets.env
  alive || { echo "node $N does not run"; return 1; }
  type_keys(){ printf '%s' "$1" | python3 $SRC/tests/vm/qmp.py type "$D/qmp.sock"; }
  # a fresh login prompt first; then each answer once its prompt has had time to appear
  type_keys $'\n' && sleep 3 && type_keys "$ADMIN"$'\n' && sleep 3 && type_keys "$ADMIN_PASSWORD"$'\n' && sleep 8 &&
    type_keys "sudo $cmd"$'\n' && sleep 4 && type_keys "$ADMIN_PASSWORD"$'\n' || { echo "the keys could not be typed on node $N"; return 1; }
  sleep 5; shot "$N" console-run
  say "node $N: typed on its console: login as $ADMIN, sudo $cmd"
}

qemu_start(){ # qemu_start <media|disk>: the machine of node N, as its variant says; media: with the installer DVDs
  variant "$(cat "$D/variant")"
  local smm="" args
  [ "$FW" != uefi-sb ] || smm=",smm=on"
  args=(-name "esetlog-$N" -machine "$MACHINE,accel=kvm$smm" -cpu host -smp "${CPUS:-1}" -m "${MEM:-1024}" -nodefaults -display none -vga std
    # the serial console goes on in one file through every start of the machine
    -chardev "file,id=ser,path=$O/serial.log,append=on" -serial chardev:ser -pidfile "$D/pid" -daemonize
    -qmp "unix:$D/qmp.sock,server=on,wait=off" -chardev "socket,id=evc,path=$D/ev.sock,server=on,wait=off" -mon chardev=evc,mode=control
    # the guest agent channel, as Proxmox VE and libvirt offer it (the appliance installs the agent on KVM)
    -device virtio-serial-pci -chardev "socket,id=qga,path=$D/qga.sock,server=on,wait=off" -device "virtserialport,chardev=qga,name=org.qemu.guest_agent.0"
    -drive "if=none,id=d0,file=$D/disk.qcow2,format=qcow2"
    -netdev "tap,id=wan,ifname=wan-$N,script=no,downscript=no" -netdev "tap,id=lan,ifname=lan-$N,script=no,downscript=no"
    -device "$NIC,netdev=wan,mac=$MACW" -device "$NIC,netdev=lan,mac=$MACL")
  case "$FW" in
    uefi)    args+=(-drive "if=pflash,format=raw,unit=0,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd" -drive "if=pflash,format=raw,unit=1,file=$D/vars.fd") ;;
    uefi-sb) args+=(-drive "if=pflash,format=raw,unit=0,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.ms.fd" -drive "if=pflash,format=raw,unit=1,file=$D/vars.fd"
                    -global driver=cfi.pflash01,property=secure,value=on) ;;
  esac
  [ -z "$VENDOR" ] || args+=(-smbios "type=1,manufacturer=${VENDOR//,/,,},product=${PRODUCT//,/,,}")
  case "$DISK" in
    virtio-scsi) args+=(-device virtio-scsi-pci,id=scsi0 -device scsi-hd,drive=d0,bus=scsi0.0,bootindex=2) ;;
    virtio-blk)  args+=(-device virtio-blk-pci,drive=d0,bootindex=2) ;;
    pvscsi)      args+=(-device pvscsi,id=scsi0 -device scsi-hd,drive=d0,bus=scsi0.0,bootindex=2) ;;
    nvme)        args+=(-device nvme,drive=d0,serial=VMTEST0001,bootindex=2) ;;
    ahci)        if [ "$MACHINE" = pc ]; then args+=(-device ich9-ahci,id=ahci0 -device ide-hd,drive=d0,bus=ahci0.0,bootindex=2); else args+=(-device ide-hd,drive=d0,bus=ide.0,bootindex=2); fi ;;
  esac
  if [ "$1" = media ]; then
    # the installer DVD is first in the start order and the disk second: the appliance starts only when the
    # installer's eject is honoured or, with UEFI, through the boot entry the installer has written
    args+=(-drive "if=none,id=cd0,media=cdrom,readonly=on,file=/iso/installer.iso" -drive "if=none,id=cd1,media=cdrom,readonly=on,file=$D/answers.iso")
    if [ "$MACHINE" = pc ]; then args+=(-device ide-cd,drive=cd0,bus=ide.1,unit=0,bootindex=1 -device ide-cd,drive=cd1,bus=ide.1,unit=1)
    else args+=(-device ide-cd,drive=cd0,bus=ide.2,bootindex=1 -device ide-cd,drive=cd1,bus=ide.3); fi
  fi
  printf '%s ' qemu-system-x86_64 "${args[@]}" >> "$O/qemu-command.txt"; echo >> "$O/qemu-command.txt"
  rm -f "$D/qmp.sock" "$D/ev.sock" "$D/qga.sock" "$D/pid"
  qemu-system-x86_64 "${args[@]}" >> "$O/qemu.log" 2>&1 || { echo "QEMU did not start: $(tail -n 5 "$O/qemu.log")"; return 1; }
  setsid python3 $SRC/tests/vm/qmp.py events "$D/ev.sock" "$O/qmp-events.log" > /dev/null 2>&1 < /dev/null &
  say "node $N: machine started ($(cat "$D/variant"): firmware $FW, machine $MACHINE, disk $DISK, network adapters $NIC, ${MEM:-1024} MB, ${CPUS:-1} CPU; $1)"
}

install(){ # install <node> <variant> <single|a|b|answers=<file>> [answer ...]
  [ $# -ge 3 ] || die "install <node> <variant> <single|a|b|answers=<file>> [answer ...]"
  node "$1"; variant "$2"; local vname=$2 mode=$3 other x; shift 3
  [ -c /dev/kvm ] || die "no /dev/kvm in this container"
  [ -s /iso/installer.iso ] || die "no /iso/installer.iso"
  mkdir -p "$D/ans" "$O"; echo "$vname" > "$D/variant"
  # shellcheck source=/dev/null
  . $W/secrets.env
  cat > "$D/ans/answers.env" <<EOF
# tests/vm: unattended installation of node $N
TARGET_DISK="$TARGET"
WAN_IF="$MACW"
LAN_IF="$MACL"
WAN_ADDR="$WANIP/24"
WAN_GW="$WAN.1"
LAN_ADDR="$LANIP/24"
WAZUH_MANAGER="$LAN.1"
DNS_SERVERS="$WAN.1"
FQDN="$NAME"
TIMEZONE="UTC"
ESET_SYSLOG_SOURCES="203.0.113.5"
TEST_SOURCES="$WAN.1"
WAZUH_AGENT_NAME="vm-$(cat $W/run)-$N"
WAZUH_ENROLL_PASSWORD="$ENROLL"
SSH_ALLOWED_FROM="$LAN.1"
SSH_ADMIN_PUBKEY="$(cat $W/key.pub)"
CA_PASSPHRASE="$CA_PASSPHRASE"
ADMIN_USER="$ADMIN"
ADMIN_PASSWORD="$ADMIN_PASSWORD"
EDR_RECOMMEND="no"
EOF
  case "$mode" in
    single) ;;
    a|b) if [ "$mode" = a ]; then other=$LAN.12; else other=$LAN.11; fi
         printf 'HA_MODE="%s"\nHA_PEER="%s"\nHA_VIP="%s"\nHA_PAIR_PASSWORD="%s"\n' "$mode" "$other" "$WAN.10/24" "$HA_PAIR_PASSWORD" >> "$D/ans/answers.env" ;;
    # an exported answers file, as an administrator fills it in: its empty passwords given
    answers=*) cp "${mode#answers=}" "$D/ans/answers.env" || die "no answers file ${mode#answers=}"
         printf 'ADMIN_PASSWORD="%s"\nWAZUH_ENROLL_PASSWORD="%s"\nCA_PASSPHRASE="%s"\n' "$ADMIN_PASSWORD" "$ENROLL" "$CA_PASSPHRASE" >> "$D/ans/answers.env" ;;
    *) die "install: single, a, b or answers=<file>" ;;
  esac
  for x in "$@"; do printf '%s\n' "$x" >> "$D/ans/answers.env"; done
  xorriso -as mkisofs -quiet -V ESETANS -J -R -o "$D/answers.iso" "$D/ans" 2>/dev/null || die "the answers volume could not be made"
  qemu-img create -q -f qcow2 "$D/disk.qcow2" "${DISK_GB:-16}G" || die "the disk image could not be made"
  case "$FW" in uefi) cp /usr/share/OVMF/OVMF_VARS_4M.fd "$D/vars.fd" ;; uefi-sb) cp /usr/share/OVMF/OVMF_VARS_4M.ms.fd "$D/vars.fd" ;; esac
  qemu_start media
}

wait_ready(){ # wait-ready <node> <seconds>: the first start has finished (packages installed, agent enrolled, disk trimmed)
  node "$1"; local t0 i=0; t0=$(date +%s)
  while [ $(( $(date +%s) - t0 )) -lt "$2" ]; do
    alive || { echo "the machine of node $N has ended by itself; its console:"; console; return 1; }
    if T=15 guest 'test -e /etc/esetlog/state/firstboot.done && ! test -e /etc/esetlog/state/trim-pending && echo READY' 2>/dev/null | grep -q READY; then
      say "node $N ready $(( $(date +%s) - t0 )) s after this wait began"; return 0; fi
    i=$((i + 1)); [ $((i % 10)) != 0 ] || say "node $N: waiting for $(( $(date +%s) - t0 )) s; console:$(console 1 | cut -c6-120)"
    sleep 12
  done
  echo "node $N NOT READY after $2 s; its console:"; console 20; shot "$N" not-ready; return 1
}
wait_up(){ # wait-up <node> <seconds> [boot id]: answers, the start finished, in another start than <boot id>
  node "$1"; local t0 out=""; t0=$(date +%s)
  [ -z "${3:-}" ] || ssh_reset
  while [ $(( $(date +%s) - t0 )) -lt "$2" ]; do
    alive || { echo "the machine of node $N has ended by itself; its console:"; console; return 1; }
    out=$(T=15 guest 'echo "UP $(cat /proc/sys/kernel/random/boot_id) $(systemctl is-system-running)"' 2>/dev/null | grep '^UP ')
    case "$out" in "UP ${3:-none} "*) ;; "UP "*" running") say "node $N up $(( $(date +%s) - t0 )) s after this wait began"; return 0 ;; esac
    sleep 6
  done
  echo "node $N NOT UP after $2 s (last answer: ${out:-none}); failed units: $(T=15 guest 'systemctl --failed --no-legend --plain | cut -d" " -f1 | tr "\n" " "' 2>/dev/null); its console:"; console 20; shot "$N" not-up; return 1
}

shot(){ node "$1"; alive || return 0; qmp "{\"execute\":\"screendump\",\"arguments\":{\"filename\":\"$O/$2.png\",\"format\":\"png\"}}" > /dev/null; }
cut_power(){ node "$1"; alive || { echo "node $N does not run"; return 1; }
  kill -9 "$(cat "$D/pid")"; while alive; do sleep 0.2; done; ssh_reset; say "node $N: power cut"; }
cut_at(){ # cut-at <node> <pattern> <seconds> [lines]
  node "$1"; local t0 n=${4:-1} at last; t0=$(date +%s)
  while [ $(( $(date +%s) - t0 )) -lt "$3" ]; do
    if [ "$(tr -d '\r' < "$O/serial.log" 2>/dev/null | grep -a -c -E -- "$2")" -ge "$n" ]; then
      kill -9 "$(cat "$D/pid")"; while alive; do sleep 0.2; done; ssh_reset
      at=$(tr -d '\r' < "$O/serial.log" | grep -a -E -- "$2" | sed -n "${n}p" | sed 's/^\[ *[0-9.]*\] //' | cut -c1-150)
      last=$(console 1 | cut -c6-150)
      say "node $N: power cut $(( $(date +%s) - t0 )) s after this wait began, at the console's line: $at" \
        "(its last line then: $last)"
      return 0
    fi
    alive || { echo "the machine of node $N has ended by itself; its console:"; console; return 1; }
    sleep 0.2
  done
  echo "node $N: the console did not show /$2/$([ "$n" = 1 ] || echo " in $n lines") in $3 s; its console:"; console 20
  shot "$N" cut-at; return 1
}
powerdown(){ node "$1"; alive || { echo "node $N does not run"; return 1; }
  local t0; t0=$(date +%s); qmp '{"execute":"system_powerdown"}' > /dev/null
  while alive; do [ $(( $(date +%s) - t0 )) -lt "$2" ] || { echo "node $N still runs $2 s after the power button"; return 1; }; sleep 2; done
  ssh_reset; say "node $N: off $(( $(date +%s) - t0 )) s after the power button"; }

send(){ # send <name> <send.py arguments>
  local name=$1; shift
  setsid python3 $SRC/tests/load/send.py "$@" --progress "$OUT/send-$name.progress" > "$OUT/send-$name.log" 2>&1 < /dev/null &
  echo $! > "$W/send-$name.pid"; }
send_wait(){ local pid t0; pid=$(cat "$W/send-$1.pid"); t0=$(date +%s)
  while kill -0 "$pid" 2>/dev/null; do
    [ $(( $(date +%s) - t0 )) -lt "$2" ] || { echo "the sender $1 still runs after $2 s"; tail -n 3 "$OUT/send-$1.log"; return 1; }; sleep 1; done
  cat "$OUT/send-$1.log"; }
send_stop(){ kill "$(cat "$W/send-$1.pid")" 2>/dev/null; sleep 1; cat "$OUT/send-$1.log"; }

bundle(){ # bundle <node>: the support bundle of the appliance, searched for this run's passwords and for private keys
  node "$1"; local f
  # shellcheck source=/dev/null
  . $W/secrets.env
  T=180 guest "S1='$ADMIN_PASSWORD'; S2='$CA_PASSPHRASE'; S3='$ENROLL'; S4='$HA_PAIR_PASSWORD'
$(cat <<'EOF'
f=$(esetlog support-bundle | grep -o '/var/lib/esetlog/support/[^ ]*\.tar\.gz' | tail -n 1)
[ -s "$f" ] || { echo "no bundle was written"; exit 1; }
d=$(mktemp -d); tar -xzf "$f" -C "$d" || exit 1
echo "BUNDLE $f"
echo "$(du -k "$f" | cut -f1) KB, $(find "$d" -type f | wc -l) files"
n=0
for s in "$S1" "$S2" "$S3" "$S4"; do
  if grep -r -q -F -e "$s" "$d"; then n=1; grep -r -l -F -e "$s" "$d" | sed "s#^$d/#holds a password of this run: #"; fi
done
if grep -r -q -e "PRIVATE KEY" "$d"; then n=1; grep -r -l -e "PRIVATE KEY" "$d" | sed "s#^$d/#holds a private key: #"; fi
rm -rf "$d"; exit $n
EOF
)" > "$W/bundle.out" 2>&1; local rc=$?
  f=$(sed -n 's/^BUNDLE //p' "$W/bundle.out"); grep -v '^BUNDLE ' "$W/bundle.out"
  [ -z "$f" ] || scp -q "${SSHO[@]}" "$ADMIN@$LANIP:$f" "$O/" 2>/dev/null || echo "the administrator could not fetch $f"
  return $rc
}

scan(){ # scan <target> <source>: "open: <ports>" or "open: none"; "scan failed" when nmap did not finish
  local dev=br-wan out; case "$1" in "$LAN".*) dev=br-lan ;; esac
  out=$(nmap -Pn -n -sS -p- --min-rate 3000 --max-retries 1 -S "$2" -e "$dev" -oG - "$1" 2>&1)
  grep -q '1 host up' <<< "$out" || { echo "scan failed: $(tail -n 2 <<< "$out" | tr '\n' ' ')"; return 1; }
  awk -F'Ports: ' '/Ports: / { sub(/\t.*/, "", $2); n = split($2, p, ", "); for (i = 1; i <= n; i++) { split(p[i], f, "/"); if (f[2] == "open") o = o " " f[1] + 0 } }
    END { print "open:" (o == "" ? " none" : o) }' <<< "$out"
}
probe(){ # probe <target> <source>: "echo: <reply|no reply>; 22: <state>; 6514: <state>" (nmap's port states); first
  # until the target answers ARP, which no packet filter stops: no answer then comes from its filter, not from a
  # machine whose network is not up yet
  local dev=br-wan t0 e="no reply" out; case "$1" in "$LAN".*) dev=br-lan ;; esac; t0=$(date +%s)
  until nmap -sn -PR -n -S "$2" -e "$dev" "$1" 2>&1 | grep -q '1 host up'; do
    [ $(( $(date +%s) - t0 )) -lt 120 ] || { echo "no ARP answer from $1 in 120 s"; return 1; }; sleep 5; done
  if nmap -sn -PE --disable-arp-ping -n -S "$2" -e "$dev" "$1" 2>&1 | grep -q '1 host up'; then e=reply; fi
  out=$(nmap -Pn -n -sS -p 22,6514 --max-retries 2 -S "$2" -e "$dev" -oG - "$1" 2>&1)
  grep -q '1 host up' <<< "$out" || { echo "probe failed: $(tail -n 2 <<< "$out" | tr '\n' ' ')"; return 1; }
  awk -v e="$e" -F'Ports: ' '/Ports: / { sub(/\t.*/, "", $2); n = split($2, p, ", "); s = "echo: " e
    for (i = 1; i <= n; i++) { split(p[i], f, "/"); s = s "; " (f[1] + 0) ": " f[2] } print s }
    END { if (s == "") print "echo: " e "; no port states in the output of nmap" }' <<< "$out"
}

[ $# -ge 1 ] || die "a step is needed (see the head of this file)"
step=$1; shift
case "$step" in
  net) net "$@" ;;
  install) install "$@" ;;
  start) node "${1:-}"; qemu_start disk ;;
  wait-ready) wait_ready "$@" ;;
  wait-up) wait_up "$@" ;;
  guest) node "${1:-}"; guest "${2:?commands}" ;;
  put) node "${1:-}"; scp -q "${SSHO[@]}" "$2" "$ADMIN@$LANIP:$3" ;;
  get) node "${1:-}"; scp -q "${SSHO[@]}" "$ADMIN@$LANIP:$2" "$3" ;;
  ca) node "${1:-}"; guest 'esetlog show-ca' | sed -n '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/p' > $W/ca.pem; [ -s $W/ca.pem ] ;;
  send) send "$@" ;;
  send-wait) send_wait "$@" ;;
  send-stop) send_stop "$@" ;;
  sent-before) awk -v t="$2" '$1 <= t { s = $3 } END { print s + 0 }' "$OUT/send-$1.progress" ;;
  send-broke) sed -n 's/.* send error at [A-Za-z0-9]*-\([0-9]*\):.*/\1/p' "$OUT/send-$1.log" | tail -n 1 | awk '{ n = $1 } END { print n + 0 }' ;;
  now) date +%s ;;
  bundle) bundle "$@" ;;
  scan) scan "$@" ;;
  probe) probe "$@" ;;
  cut) cut_power "$@" ;;
  cut-at) cut_at "$@" ;;
  powerdown) powerdown "$@" ;;
  shot) shot "$@" ;;
  manager-cut) manager_cut ;;
  manager-back) manager_back ;;
  mirror-cut) mirror_cut ;;
  mirror-back) mirror_back ;;
  wazuh-cut) wazuh_cut ;;
  wazuh-back) wazuh_back ;;
  wait-console) wait_console "$@" ;;
  console-run) console_run "$@" ;;
  *) die "unknown step $step" ;;
esac
