#!/usr/bin/env bash
# deploy-proxmox.sh - creates the eset-syslogger VM on Proxmox VE from out/ (eset-syslogger.qcow2, seed.iso, vm.env)
#   ./deploy-proxmox.sh <vmid> <storage> <wan-bridge> <lan-bridge> [iso-storage]
#   e.g. ./deploy-proxmox.sh 9001 local-lvm vmbr1 vmbr0 local
# Run as root on the Proxmox host, with the out/ directory copied there.
set -euo pipefail
VMID="${1:?vmid}"; STORAGE="${2:?storage}"; WAN_BR="${3:?wan bridge}"; LAN_BR="${4:?lan bridge}"; ISO_STORAGE="${5:-local}"
OUT="$(dirname "$0")/../../out"; [[ -f "$OUT/vm.env" ]] || OUT="$(dirname "$0")"
# shellcheck disable=SC1091
source "$OUT/vm.env"
ISO_DIR="$(pvesm path "$ISO_STORAGE:iso/placeholder.iso" | xargs dirname)" || { echo "ISO storage $ISO_STORAGE not usable (pvesm path failed)"; exit 1; }
[[ -d "$ISO_DIR" ]] || { echo "ISO directory $ISO_DIR of storage $ISO_STORAGE does not exist"; exit 1; }
cp "$OUT/seed.iso" "$ISO_DIR/eset-syslogger-seed-$VMID.iso"
# a half-created VM is removed again (the seed copy holds the TLS key and the enrollment password)
cleanup(){ echo "deployment failed: removing VM $VMID and the seed copy"; qm destroy "$VMID" --purge 2>/dev/null || true; rm -f "$ISO_DIR/eset-syslogger-seed-$VMID.iso"; }
trap cleanup ERR

qm create "$VMID" --name eset-syslogger --memory 1024 --cores 1 --cpu host --bios ovmf --machine q35 --ostype l26 \
  --efidisk0 "$STORAGE:1,efitype=4m,pre-enrolled-keys=1" --scsihw virtio-scsi-single \
  --net0 "virtio=$WAN_MAC,bridge=$WAN_BR" --net1 "virtio=$LAN_MAC,bridge=$LAN_BR" \
  --agent enabled=1 --serial0 socket --vga serial0 --onboot 1
# import-from names the volume correctly on every storage type (LVM, ZFS, RBD, directory, NFS, CIFS)
qm set "$VMID" --scsi0 "$STORAGE:0,import-from=$(realpath "$OUT/eset-syslogger.qcow2"),discard=on,ssd=1" --boot order=scsi0
qm set "$VMID" --ide2 "$ISO_STORAGE:iso/eset-syslogger-seed-$VMID.iso,media=cdrom"
trap - ERR
echo "VM $VMID created (WAN $WAN_MAC on $WAN_BR, LAN $LAN_MAC on $LAN_BR). Start: qm start $VMID ; console: qm terminal $VMID"
echo "After the first boot detach the seed: qm set $VMID --delete ide2 && rm $ISO_DIR/eset-syslogger-seed-$VMID.iso"
echo "Note: virtio NICs are recommended."
