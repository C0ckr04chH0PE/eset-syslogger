# shellcheck shell=sh
# cli/certs.sh - esetlog: the TLS certificate of the receiver and the root CA key: show, renew, export, import, the seed
# Sourced by esetlog (rootfs/usr/local/sbin/esetlog), which sets CFG, TLS, PKI, LOGD, META, LIB, TASKD, TAUGHT
# and VERSION, reads the configuration and the libraries first and runs as root (POSIX sh).

tls_apply(){ # owner and modes of the TLS material as the first boot sets them, restart the receiver, then the
  # doctor's local handshake (the listener may need a moment after the restart)
  chown root:esetlog $TLS $TLS/server.key $TLS/server.crt $TLS/ca.pem && chmod 0750 $TLS && chmod 0640 $TLS/server.key $TLS/server.crt $TLS/ca.pem &&
    restart_receiver || { echo "ERROR: the receiver did not restart with the new TLS material (esetlog doctor)"; return 1; }
  for _i in 1 2 3 4 5; do
    # a completed handshake with a verified chain: "Verify return code: 0" alone is printed after a failed one too
    timeout 10 openssl s_client -connect 127.0.0.1:6514 -CAfile $TLS/ca.pem -verify_return_error </dev/null 2>&1 | grep -q '^New, TLS' && return 0; sleep 2
  done
  echo "ERROR: the local TLS handshake on 127.0.0.1:6514 fails with the new material (esetlog test-tls, $META/rsyslogd.log)"; return 1
}
ca_key_presented(){ # the root CA key on this appliance belongs to the root CA it presents ($TLS/ca.pem, which ESET
  # trusts): the certificate kept with the key ($PKI/ca.pem) has the same public key. Not so on a node that took the
  # pair's certificate from the other node and keeps the root CA of its own installation
  _ck=$(openssl x509 -in $PKI/ca.pem -noout -pubkey 2>/dev/null)
  [ -n "$_ck" ] && [ "$_ck" = "$(openssl x509 -in $TLS/ca.pem -noout -pubkey 2>/dev/null)" ]; }

cmd_show_ca(){ # esetlog show-ca
    c "Root CA certificate to paste into the ESET PROTECT console (certificate chain, PEM):"; cat $TLS/ca.pem; c "SHA-256 fingerprint:"; openssl x509 -in $TLS/ca.pem -noout -fingerprint -sha256 | cut -d= -f2
             c "ESET Cloud Office Security takes the chain with the server certificate: esetlog show-chain"
}

cmd_show_chain(){ # esetlog show-chain
    c "Certificate chain to paste into ESET Cloud Office Security (Syslogs, Use custom certificate): the server certificate, then the root CA (PEM):"; cat $TLS/server.crt
             c "The server certificate is valid until $(openssl x509 -in $TLS/server.crt -noout -enddate | cut -d= -f2): after esetlog cert-renew paste the new chain there."
}

cmd_show_cert(){ # esetlog show-cert
    openssl x509 -in $TLS/server.crt -noout -text | sed -n '1,/Signature Algorithm/p'
}

# --- certificates -------------------------------------------------------------------------------
cmd_cert_renew(){ # esetlog cert-renew
    [ -f $PKI/ca.key.enc ] || { echo "the root CA key is not on this appliance: renew with the build host (build.sh --seed-only + seed-apply) or import it with 'esetlog cert-import-ca'"; exit 1; }
    days="${2:-${CERT_DAYS:-730}}"
    case "$days" in ''|0*|*[!0-9]*) echo "usage: esetlog cert-renew [days]   (validity in whole days, e.g. 730)"; exit 1 ;; esac
    # the new certificate is issued under the root CA of the key here and replaces $TLS/ca.pem, on both nodes of a
    # pair: under another root CA than the one ESET trusts only when the administrator says so
    if ! ca_key_presented; then
      echo "the root CA key here belongs to another root CA than $TLS/ca.pem, which the ESET consoles trust: import"
      echo "that CA's key first (esetlog cert-import-ca), or renew under this appliance's own root CA and paste it"
      echo "into the ESET consoles at once (esetlog show-ca, show-chain): until then ESET cannot connect (to any node)"
      printf 'Renew under the other root CA? [yes/NO] '; read -r a; [ "$a" = yes ] || exit 1
    fi
    read_secret P "CA passphrase"
    pki_ca_check $PKI "$P" || { echo "wrong passphrase"; exit 1; }
    pki_issue $PKI $TLS "${FQDN:?}" "$days" "$P" "${CERT_IP_SAN:-}" || { echo "issuing failed"; exit 1; }
    unset P; tls_apply || exit 1
    c "new server certificate installed:"; openssl x509 -in $TLS/server.crt -noout -enddate -ext subjectAltName
    if command -v ha_enabled >/dev/null 2>&1 && ha_enabled && ha_paired; then
      if /usr/local/sbin/esetlog-ha push identity >/dev/null 2>&1; then c "the other node of the HA pair presents the new certificate too"
      else echo "note: the other node of the HA pair did not answer: it takes the new certificate when it answers again"; fi
    fi
    [ -z "${ECOS_SOURCES:-}" ] || c "ESET Cloud Office Security checks the server certificate itself: paste the new chain there (esetlog show-chain)"
}

cmd_cert_export_ca(){ # esetlog cert-export-ca
    [ -f $PKI/ca.key.enc ] || { echo "no CA key on this appliance"; exit 1; }
    c "Encrypted root CA key (PEM, AES-256 with your passphrase) and the CA certificate. Store both offline"; c "(password manager / vault); the key is useless without the passphrase. Then consider 'esetlog cert-forget-ca'."
    cat $PKI/ca.key.enc $PKI/ca.pem; echo "serial: $(cat $PKI/serial)"
}

cmd_cert_forget_ca(){ # esetlog cert-forget-ca
    [ -f $PKI/ca.key.enc ] || { echo "no CA key on this appliance"; exit 1; }
    printf 'Remove the encrypted CA key from this appliance? Renewals then require cert-import-ca. [yes/NO] '; read -r a
    [ "$a" = yes ] && { shred -u $PKI/ca.key.enc 2>/dev/null || rm -f $PKI/ca.key.enc; c "CA key removed"; }
}

cmd_cert_import_ca(){ # esetlog cert-import-ca
    c "Paste the encrypted CA key (PEM), finish with an empty line:"; mkdir -p $PKI; chmod 0700 $PKI
    : > $PKI/ca.key.enc.new; while IFS= read -r l; do [ -z "$l" ] && break; printf '%s\n' "$l" >> $PKI/ca.key.enc.new; done
    [ "$(head -n 1 $PKI/ca.key.enc.new)" = "-----BEGIN ENCRYPTED PRIVATE KEY-----" ] || { rm -f $PKI/ca.key.enc.new; echo "not an encrypted key (PKCS#8, BEGIN ENCRYPTED PRIVATE KEY): nothing imported"; exit 1; }
    read_secret P "CA passphrase"; pub=$(pki_key_pub $PKI/ca.key.enc.new "$P"); unset P
    [ -n "$pub" ] || { rm -f $PKI/ca.key.enc.new; echo "the key does not decrypt with this passphrase"; exit 1; }
    # the key must belong to the root CA this appliance presents ($TLS/ca.pem): renewals are issued under it
    [ "$pub" = "$(openssl x509 -in $TLS/ca.pem -noout -pubkey 2>/dev/null)" ] || { rm -f $PKI/ca.key.enc.new; echo "the key does not belong to the root CA of this appliance ($TLS/ca.pem): nothing imported"; exit 1; }
    mv $PKI/ca.key.enc.new $PKI/ca.key.enc; chmod 0600 $PKI/ca.key.enc; cp $TLS/ca.pem $PKI/ca.pem; [ -f $PKI/serial ] || echo 2000 > $PKI/serial; c "CA key imported"
}

cmd_seed_apply(){ # esetlog seed-apply
    M=/mnt/seed; mkdir -p $M; n=0
    until mount -o ro "$(blkid -L cidata 2>/dev/null || blkid -L CIDATA 2>/dev/null || echo /dev/sr0)" $M 2>/dev/null; do
      n=$((n+1)); [ $n -ge 15 ] && { echo "cannot mount the seed (is the ISO attached in the hypervisor?)"; exit 1; }; sleep 2
    done
    # only the identity (FQDN, CERT_IP_SAN, CERT_DAYS) and the TLS material come from the seed; its configuration
    # file is read without executing it, every other setting stays as it is
    seed_abort(){ rm -f $TLS/*.new; umount $M 2>/dev/null; echo "$*: nothing changed"; exit 1; }
    # sv <key>: the value of <key> in the seed's configuration, read as text (quoted or not), never run
    sv(){ sed -n "s/^$1=\(\"\([^\"]*\)\"\|'\([^']*\)'\|\([^\"' #]*\)\)\([[:space:]].*\)\{0,1\}\$/\2\3\4/p" $M/esetlog/config | tail -n 1; }
    for x in config tls/server.crt tls/server.key tls/ca.pem; do [ -f "$M/esetlog/$x" ] || seed_abort "the seed has no esetlog/$x (built by build.sh?)"; done
    openssl x509 -in $M/esetlog/tls/server.crt -noout -checkend 0 >/dev/null 2>&1 || seed_abort "the certificate in the seed is not valid"
    k=$(openssl x509 -in $M/esetlog/tls/server.crt -noout -pubkey 2>/dev/null)
    [ -n "$k" ] && [ "$k" = "$(openssl pkey -in $M/esetlog/tls/server.key -passin pass: -pubout 2>/dev/null)" ] || seed_abort "the key in the seed does not belong to its certificate"
    openssl verify -CAfile $M/esetlog/tls/ca.pem $M/esetlog/tls/server.crt >/dev/null 2>&1 || seed_abort "the certificate in the seed was not issued by the seed's ca.pem"
    # the root CA stays the one ESET trusts
    [ "$(openssl x509 -in $M/esetlog/tls/ca.pem -noout -pubkey 2>/dev/null)" = "$(openssl x509 -in $TLS/ca.pem -noout -pubkey 2>/dev/null)" ] ||
      seed_abort "the root CA in the seed is not the one of this appliance, which ESET trusts"
    fq=$(sv FQDN); ipsan=$(sv CERT_IP_SAN); days=$(sv CERT_DAYS)
    valid_ip "$fq" || valid_name "$fq" || seed_abort "FQDN in the seed is not a host name or an IPv4 address"
    [ -z "$ipsan" ] || valid_ip "$ipsan" || seed_abort "CERT_IP_SAN in the seed is not an IPv4 address"
    case "$days" in 0*|*[!0-9]*) seed_abort "CERT_DAYS in the seed is not a whole number of days" ;; esac  # empty: kept
    for x in server.crt server.key ca.pem; do install -m 0640 -o root -g esetlog "$M/esetlog/tls/$x" "$TLS/$x.new" || seed_abort "$x could not be copied"; done
    for x in server.crt server.key ca.pem; do cp -p "$TLS/$x" "$TLS/$x.old" 2>/dev/null || true; mv -f "$TLS/$x.new" "$TLS/$x"; done
    umount $M
    setcfg FQDN "$fq"; setcfg CERT_IP_SAN "$ipsan"; [ -z "$days" ] || setcfg CERT_DAYS "$days"
    # host name follows the identity (a bare IPv4 identity means the host is called eset-syslogger)
    if valid_ip "$fq"; then short=eset-syslogger; full=eset-syslogger; else short=${fq%%.*}; full=$fq; fi
    if [ "$(hostname -f 2>/dev/null)" != "$full" ]; then
      hostnamectl set-hostname "$short" 2>/dev/null || echo "$short" > /etc/hostname
      if grep -q '^127\.0\.1\.1' /etc/hosts; then sed -i "s/^127\.0\.1\.1.*/127.0.1.1 $full $short/" /etc/hosts; else echo "127.0.1.1 $full $short" >> /etc/hosts; fi
      c "host name set to $full"
    fi
    /usr/local/sbin/esetlog-banner --no-redraw 2>/dev/null
    c "taken over from the seed: FQDN=$fq, CERT_IP_SAN=${ipsan:-none}, CERT_DAYS=${days:-unchanged}, TLS material server.crt, server.key, ca.pem"
    echo "every other setting of this appliance is unchanged (network, ESET sources, Wazuh, SSH); detach the seed in the hypervisor"
    if ! tls_apply; then
      for x in server.crt server.key ca.pem; do [ ! -f "$TLS/$x.old" ] || mv -f "$TLS/$x.old" "$TLS/$x"; done
      tls_apply >/dev/null 2>&1 || true; undo "the receiver did not take the certificate of the seed: the previous one is back"
    fi
    rm -f "$TLS"/*.old; c "the receiver presents the new certificate"
}
