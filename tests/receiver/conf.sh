# shellcheck shell=bash
# tests/receiver/conf.sh - the receiver's configuration (rootfs/etc/rsyslog.conf) prepared for a test, sourced by
# tests/receiver/run.sh and tests/fuzz/run.sh: its paths in a directory, root writes the files, the system's log
# socket off and the appliance's own socket (esetlog-tasks, esetlog replay) in the directory, the helper of the
# client tasks replaced by tee (its input is kept), another port; a test certificate the receiver presents
receiver_conf(){ # receiver_conf <source tree> <directory> <port>: <directory>/rsyslog.conf and tls/
  local src=$1 t=$2 port=$3
  mkdir -p "$t/tls" "$t/spool" "$t/eset" "$t/esetlog" || return 1
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$t/tls/server.key" -out "$t/tls/server.crt" -subj "/CN=receiver-test" -days 1 >/dev/null 2>&1 || return 1
  cp "$t/tls/server.crt" "$t/tls/ca.pem"
  sed -e "s|/etc/esetlog/tls/|$t/tls/|g" -e "s|/var/log/eset/|$t/eset/|g" -e "s|/var/log/esetlog/|$t/esetlog/|g" -e "s|/var/spool/rsyslog|$t/spool|" \
      -e 's|fileGroup="esetlog"|fileGroup="root"|g; s|dirGroup="esetlog"|dirGroup="root"|g; s|fileOwner="esetlog"|fileOwner="root"|g; s|dirOwner="esetlog"|dirOwner="root"|g' \
      -e "s|/etc/esetlog/rsyslog-tenant.conf|$t/tenant.conf|" -e '/imklog/d' \
      -e 's|module(load="imuxsock")|module(load="imuxsock" SysSock.Use="off")|' -e "s|/run/esetlog-inject/inject.sock|$t/inject.sock|" \
      -e "s|binary=\"/usr/local/sbin/esetlog-tasks\"|binary=\"/usr/bin/tee -a $t/tasks-in.txt\"|" -e "s|port=\"6514\"|port=\"$port\"|" \
      "$src/rootfs/etc/rsyslog.conf" > "$t/rsyslog.conf"
  grep -q "tee -a" "$t/rsyslog.conf" && grep -q "port=\"$port\"" "$t/rsyslog.conf" && grep -q "$t/inject.sock" "$t/rsyslog.conf"
}
