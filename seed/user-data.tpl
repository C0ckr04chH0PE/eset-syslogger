#cloud-config
# eset-syslogger - first boot (Debian 13 cloud image, cloud-init NoCloud). Build @@BUILD_ID@@
# before the package stage: the image's SSH server stays stopped and masked until the first boot has loaded the
# firewall (esetlog-ssh-setup unmasks it when administrative SSH is configured); the console stays readable: kernel
# errors only (the appliance's own setting, ahead of the payload), and systemd-ssh-generator, which warns at every
# systemd reload of the package stage, is masked
bootcmd:
  - [ systemctl, mask, --now, ssh.service, ssh.socket ]
  # a first start that a restart, a power cut or a shutdown ended (no marker of its own): FIRST BOOT FAILED from then on
  - [ sh, -c, "[ ! -e /var/log/esetlog/firstboot.log ] || [ -e /etc/esetlog/state/firstboot.done ] ||
      [ -e /etc/esetlog/state/firstboot.failed ] || { date -Iseconds > /etc/esetlog/state/firstboot.failed;
      date '+[firstboot %H:%M:%S] FAILED: a restart, a power cut or a shutdown ended the first start;
      sudo esetlog firstboot-retry' >> /var/log/esetlog/firstboot.log; /usr/local/sbin/esetlog-banner --no-redraw; }" ]
  - [ sh, -c, "dmesg -n 4; mkdir -p /etc/systemd/system-generators && ln -sfn /dev/null /etc/systemd/system-generators/systemd-ssh-generator" ]
hostname: @@HOSTNAME@@
fqdn: @@FQDN@@
prefer_fqdn_over_hostname: true
manage_etc_hosts: true
timezone: @@TIMEZONE@@
disable_root: true
ssh_pwauth: false
users:                                     # only the administrator (no default "debian" user); root stays locked
  - name: "@@ADMIN_USER@@"
    gecos: eset-syslogger administrator
    groups: [ sudo, adm ]
    shell: /bin/bash
    lock_passwd: false
    passwd: "@@ADMIN_PASSWORD_HASH@@"
chpasswd:
  expire: false
growpart: { mode: auto, devices: ["/"] }
resize_rootfs: true
apt:                                       # the configured mirror (APT_MIRRORS) for the package stage below as well
  generate_mirrorlists: true
  primary:
    - { arches: [ default ], uri: "@@APT_PRIMARY@@" }
  security:
    - { arches: [ default ], uri: "@@APT_SECURITY@@" }
package_update: true
package_upgrade: true
# the base packages (packages.sh); a stage that fails does not stop the first boot, which installs what is missing
packages: [ @@BASE_PACKAGES@@ ]
write_files:
  # the whole appliance payload (config, TLS material, tooling, systemd units) as one tar archive
  - path: /root/esetlog-rootfs.tar
    permissions: "0600"
    encoding: b64
    content: @@ROOTFS_TAR_B64@@
runcmd:
  - [ sh, -c, "mkdir -p /var/log/esetlog && tar -C / -xpf /root/esetlog-rootfs.tar && rm -f /root/esetlog-rootfs.tar && /usr/local/sbin/esetlog-firstboot 2>&1 | tee -a /var/log/esetlog/firstboot.log" ]
power_state:
  mode: reboot
  message: "eset-syslogger: first boot finished, rebooting"
  timeout: 30
  condition: test -f /etc/esetlog/state/firstboot.done
