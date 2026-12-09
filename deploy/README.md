# Deployment helpers

All hypervisors boot the same generic disk image; everything specific to your environment comes from `out/seed.iso`
(cloud-init NoCloud, volume label `cidata`). Requirements for any platform:

* UEFI firmware (Secure Boot optional: Debian's shim is signed by Microsoft), 1 vCPU, 1 GB RAM, the disk from `out/` (15 GB),
* two virtual NICs with the MAC addresses from `out/vm.env` (`WAN_MAC` on the ESET/DMZ network, `LAN_MAC` on the Wazuh network);
  the appliance matches interfaces by MAC and renames them `eth0`/`eth1`,
* the seed ISO attached as a CD-ROM for the first boot only; detach and delete it afterwards (it holds the TLS key),
* virtio NICs are recommended on Proxmox/KVM; e1000/vmxnet3 work too with the default "generic" image (full kernel),
* time: enable the hypervisor's time synchronization or set `NTP_SERVERS` in `config.env`.

| Platform | Helper |
|---|---|
| Hyper-V (Windows Server / Windows 11) | `hyperv/Deploy-HyperV.ps1` (Gen2, Secure Boot template "Microsoft UEFI Certificate Authority", integration services, static MACs) |
| Proxmox VE | `proxmox/deploy-proxmox.sh` (OVMF, virtio-scsi, qemu-guest-agent, serial console) |
| libvirt / KVM | `virt-install --import --os-variant debian13 --boot uefi --disk out/eset-syslogger.qcow2 --disk out/seed.iso,device=cdrom --network bridge=br-dmz,mac=<WAN_MAC>,model=virtio --network bridge=br-lan,mac=<LAN_MAC>,model=virtio --memory 1024 --vcpus 1 --graphics none --console pty` |
| VMware (ESXi / Workstation) | build with `OUTPUT_FORMATS="vmdk"`, create a VM with EFI firmware, attach the VMDK and `seed.iso`; set the MAC addresses manually on both adapters |

Console access without SSH: Hyper-V `vmconnect`, Proxmox `qm terminal`, libvirt `virsh console`. On Hyper-V the
appliance can also be driven through a COM port named pipe (`hyperv/Serial-Console.ps1`, `hyperv/Read-SerialConsole.ps1`),
its screen captured with `hyperv/Get-VMScreenshot.ps1` and keystrokes sent with `hyperv/Send-VMKeys.ps1` (handy for
scripted installs and remote support). The installer prints its progress lines on the serial console too.

## Tested platforms

The installer ISO was run from start to end (installation from the medium, first start, enrollment at a Wazuh
manager, test events through the TLS receiver to the manager, a restart, a shutdown asked for by the hypervisor)
on these virtual machines:

| Hypervisor | Firmware | Disk | Network adapters | Guest tools the first start adds |
|---|---|---|---|---|
| Hyper-V, Generation 2 | UEFI with Secure Boot | SCSI | synthetic | `hyperv-daemons` |
| Hyper-V, Generation 1 | BIOS | IDE | synthetic | `hyperv-daemons` |
| Proxmox VE | UEFI (OVMF) | VirtIO SCSI | VirtIO | `qemu-guest-agent` |
| QEMU/KVM 10.0 (the hypervisor of Proxmox VE and libvirt) | SeaBIOS, i440fx | virtio-scsi | virtio | `qemu-guest-agent` |
| QEMU/KVM | OVMF with Secure Boot, q35 | virtio-scsi | virtio | `qemu-guest-agent` |
| QEMU/KVM | OVMF, q35 | virtio-blk (`vda`) | virtio | `qemu-guest-agent` |
| QEMU/KVM | OVMF, q35 | NVMe (`nvme0n1`) | e1000e | `qemu-guest-agent` |
| QEMU/KVM with the virtual hardware and the system vendor of VMware | SeaBIOS, i440fx | VMware Paravirtual SCSI | vmxnet3 | `open-vm-tools` |
| QEMU/KVM with the system vendor of VMware | OVMF, q35 | SATA (AHCI) | e1000e | `open-vm-tools` |
| QEMU/KVM with the virtual hardware and the system vendor of VirtualBox | SeaBIOS, i440fx | SATA (AHCI) | e1000 | none |

The build-host workflow (`build.sh`, seed ISO) was run on Hyper-V Generation 2 with `hyperv/Deploy-HyperV.ps1`.

Not tested: VMware ESXi and Workstation and VirtualBox themselves (the last three rows show that the drivers for
their virtual hardware are there, that the first start recognises VMware and adds `open-vm-tools`, whose service
runs on VMware only, and that a shutdown asked for by the hypervisor works without guest tools; they say nothing
about the firmware, the consoles and the media handling of those products); the build-host script
`proxmox/deploy-proxmox.sh`; the LSI Logic controllers VMware offers (QEMU's model of the SAS
controller shows no disk to Linux, so nothing could be learned from it); Xen, bhyve and physical machines.
