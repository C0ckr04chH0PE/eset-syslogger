#!/bin/sh
# pki.sh - PKI functions shared by the installer wizard and esetlog cert-* on the appliance
# layout on the appliance: /etc/esetlog/pki/ca.pem, ca.key.enc (AES-256, passphrase), serial
#                          /etc/esetlog/tls/ca.pem, server.crt (leaf and CA), server.key
# every function returns 1 when an openssl step fails and leaves nothing half-written
#   pki_new_ca <dir> <days> <passphrase>                          ca.pem, ca.key.enc and serial in <dir>
#   pki_issue <pkidir> <tlsdir> <fqdn> <days> <passphrase> [ip]   server.key, server.crt and ca.pem in <tlsdir>
#   pki_ca_check <pkidir> <passphrase>                            0 if the passphrase decrypts the CA key
#   pki_key_pub <keyfile> <passphrase>                            the public key of an encrypted key (PEM)
set -u

pki_new_ca() {
  dir="$1"; days="$2"; pass="$3"
  mkdir -p "$dir"; chmod 0700 "$dir"
  tmp="$(mktemp -d)"; chmod 0700 "$tmp"
  openssl genrsa -out "$tmp/ca.key" 4096 2>/dev/null || { rm -rf "$tmp"; return 1; }
  cat > "$tmp/ca.cnf" <<CNF
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no
[dn]
CN = eset-syslogger Private Root CA
O = eset-syslogger
[v3_ca]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
CNF
  openssl req -x509 -new -key "$tmp/ca.key" -sha256 -days "$days" -config "$tmp/ca.cnf" -out "$tmp/ca.pem" 2>/dev/null || { rm -rf "$tmp"; return 1; }
  # PKCS#8, AES-256, 600000 PBKDF2 iterations; the passphrase goes on fd 3, never on the command line
  openssl pkcs8 -topk8 -in "$tmp/ca.key" -v2 aes-256-cbc -iter 600000 -passout fd:3 -out "$tmp/ca.key.enc" 2>/dev/null 3<<PASS || { rm -rf "$tmp"; return 1; }
$pass
PASS
  cp "$tmp/ca.pem" "$dir/ca.pem" && cp "$tmp/ca.key.enc" "$dir/ca.key.enc" || { rm -rf "$tmp"; return 1; }
  echo 1000 > "$dir/serial"
  chmod 0600 "$dir/ca.key.enc" "$dir/serial"; chmod 0644 "$dir/ca.pem"
  rm -rf "$tmp"
  return 0
}

pki_ca_check() {
  openssl pkey -in "$1/ca.key.enc" -passin fd:3 -noout >/dev/null 2>&1 3<<PASS
$2
PASS
}

pki_key_pub() {
  openssl pkey -in "$1" -passin fd:3 -pubout 2>/dev/null 3<<PASS
$2
PASS
}

pki_issue() {
  pkidir="$1"; tlsdir="$2"; fqdn="$3"; days="$4"; pass="$5"; ip="${6:-}"
  # an existing directory keeps its owner and mode (on the appliance: root:esetlog 0750, read by the receiver)
  [ -d "$tlsdir" ] || { mkdir -p "$tlsdir" && chmod 0700 "$tlsdir"; } || return 1
  tmp="$(mktemp -d)"; chmod 0700 "$tmp"
  openssl pkey -in "$pkidir/ca.key.enc" -passin fd:3 -out "$tmp/ca.key" 2>/dev/null 3<<PASS || { rm -rf "$tmp"; return 1; }
$pass
PASS
  # the identity may be a bare public IPv4 (no DNS name): then the SAN holds only IP entries
  if echo "$fqdn" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$'; then
    san="IP:${fqdn}"; [ -n "$ip" ] && [ "$ip" != "$fqdn" ] && san="${san},IP:${ip}"
  else
    san="DNS:${fqdn}"; [ -n "$ip" ] && san="${san},IP:${ip}"
  fi
  # the identity is in the SAN; X.509 limits the CN to 64 characters, so a longer name gets a fixed CN
  cn="$fqdn"; [ ${#cn} -le 64 ] || cn="eset-syslogger"
  cat > "$tmp/server.cnf" <<CNF
[req]
distinguished_name = dn
req_extensions = v3_req
prompt = no
[dn]
CN = ${cn}
O = eset-syslogger
[v3_req]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = ${san}
[v3_server]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = ${san}
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
CNF
  openssl genrsa -out "$tmp/server.key" 3072 2>/dev/null || { rm -rf "$tmp"; return 1; }
  openssl req -new -key "$tmp/server.key" -config "$tmp/server.cnf" -out "$tmp/server.csr" 2>/dev/null || { rm -rf "$tmp"; return 1; }
  openssl x509 -req -in "$tmp/server.csr" -CA "$pkidir/ca.pem" -CAkey "$tmp/ca.key" -CAserial "$pkidir/serial" \
    -days "$days" -sha256 -extfile "$tmp/server.cnf" -extensions v3_server -out "$tmp/server-only.crt" 2>/dev/null || { rm -rf "$tmp"; return 1; }
  k1=$(openssl x509 -in "$tmp/server-only.crt" -noout -pubkey 2>/dev/null); k2=$(openssl pkey -in "$tmp/server.key" -pubout 2>/dev/null)
  [ -n "$k1" ] && [ "$k1" = "$k2" ] || { rm -rf "$tmp"; return 1; }
  cat "$tmp/server-only.crt" "$pkidir/ca.pem" > "$tmp/server.crt"
  cp "$tmp/server.key" "$tlsdir/server.key.new" && cp "$tmp/server.crt" "$tlsdir/server.crt.new" && cp "$pkidir/ca.pem" "$tlsdir/ca.pem.new" || { rm -rf "$tmp" "$tlsdir"/*.new; return 1; }
  chmod 0600 "$tlsdir/server.key.new"; chmod 0644 "$tlsdir/server.crt.new" "$tlsdir/ca.pem.new"
  mv -f "$tlsdir/server.key.new" "$tlsdir/server.key"; mv -f "$tlsdir/server.crt.new" "$tlsdir/server.crt"; mv -f "$tlsdir/ca.pem.new" "$tlsdir/ca.pem"
  rm -rf "$tmp"
  return 0
}
