#!/usr/bin/env bash
# make-ca.sh - private root CA (offline) and TLS server certificate for the ESET PROTECT syslog receiver
#   scripts/make-ca.sh <FQDN> [CA_DAYS] [CERT_DAYS] [IP_SAN]
# Output: pki/ca/ca.key (SECRET, never copied to the appliance), pki/ca/ca.pem (pasted into the ESET console),
#         pki/out/server.key, pki/out/server.crt (certificate and CA chain for rsyslog), pki/out/ca.pem
# ESET requires the whole chain in PEM with the root, a CA with X.509 v3 Basic Constraints and a server certificate
# whose SAN (DNS or IP) matches the configured destination (docs/ESET.md, "Certificate requirements").
set -euo pipefail
FQDN="${1:?FQDN}"; CA_DAYS="${2:-3650}"; CERT_DAYS="${3:-730}"; IP_SAN="${4:-}"
cd "$(dirname "$0")/../pki" 2>/dev/null || { mkdir -p "$(dirname "$0")/../pki" && cd "$(dirname "$0")/../pki"; }
mkdir -p ca out; chmod 700 ca
umask 077

if [[ ! -f ca/ca.key ]]; then
  echo "[pki] generating root CA (RSA-4096, $CA_DAYS days)"
  openssl genrsa -out ca/ca.key 4096
  cat > ca/ca.cnf <<CNF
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
  openssl req -x509 -new -key ca/ca.key -sha256 -days "$CA_DAYS" -config ca/ca.cnf -out ca/ca.pem
  echo 1000 > ca/serial
else
  echo "[pki] using the existing root CA (ca/ca.key)"
fi

echo "[pki] generating the server key and certificate for $FQDN"
# the new key replaces the old one only once its certificate exists (a failed signing step keeps the old pair)
rm -f out/server.key.new out/server-only.crt.new
openssl genrsa -out out/server.key.new 3072
if [[ "$FQDN" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then      # bare public IPv4 as the identity: IP SAN only
  SAN="IP:${FQDN}"; [[ -n "$IP_SAN" && "$IP_SAN" != "$FQDN" ]] && SAN="${SAN},IP:${IP_SAN}"
else
  SAN="DNS:${FQDN}"; [[ -n "$IP_SAN" ]] && SAN="${SAN},IP:${IP_SAN}"
fi
cat > out/server.cnf <<CNF
[req]
distinguished_name = dn
req_extensions = v3_req
prompt = no
[dn]
CN = $( [[ ${#FQDN} -le 64 ]] && echo "$FQDN" || echo "eset-syslogger" )
O = eset-syslogger
[v3_req]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = ${SAN}
[v3_server]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = ${SAN}
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
CNF
openssl req -new -key out/server.key.new -config out/server.cnf -out out/server.csr
openssl x509 -req -in out/server.csr -CA ca/ca.pem -CAkey ca/ca.key -CAserial ca/serial \
  -days "$CERT_DAYS" -sha256 -extfile out/server.cnf -extensions v3_server -out out/server-only.crt.new
[[ "$(openssl x509 -in out/server-only.crt.new -noout -pubkey)" == "$(openssl pkey -in out/server.key.new -pubout)" ]] || { echo "[pki] certificate does not match the key"; exit 1; }
mv -f out/server.key.new out/server.key; mv -f out/server-only.crt.new out/server-only.crt
cat out/server-only.crt ca/ca.pem > out/server.crt    # full chain presented by rsyslog
cp ca/ca.pem out/ca.pem
chmod 600 out/server.key
rm -f out/server.csr
echo "[pki] done:"
openssl x509 -in out/server-only.crt -noout -subject -issuer -dates -ext subjectAltName
