#!/bin/sh
# wazuh-pki (one-shot, runs in the wazuh-manager image because it carries openssl): a private CA and the certificates the Wazuh indexer's
# security plugin needs.
#   root-ca.pem        public CA certificate (trust anchor for everything that talks to the indexer)
#   indexer.pem/-key   server certificate for HTTPS on 9200 AND the transport layer; SAN DNS:wazuh-indexer, DNS:localhost, IP:127.0.0.1
#   admin.pem/-key     client certificate of the security admin (only securityadmin.sh uses it; mode 0400 root)
# Layout: /ca  (volume wazuh_pki_ca)       root-ca.pem + root-ca-key.pem: only THIS job ever sees the CA private key
#         /pki (volume wazuh_indexer_pki)  what the indexer and the securityadmin job mount read-only
#         /out (bind ./out/wazuh)          the PUBLIC CA only (indexer-ca.pem), for connectors and tooling; git-ignored
# Idempotent: a CA with more than 90 days left and leaf certificates that verify against it with more than 30 days left are kept.
# The DN strings are the ones deploy/prod/wazuh/indexer-security/indexer.yml lists in nodes_dn / admin_dn.
set -eu
CA=/ca; PKI=/pki; OUT=/out; W=/tmp/pki-work
umask 077
mkdir -p "$W"
DNBASE="/O=TriagePilot lab/OU=TriagePilot lab"

ca_ok() { [ -s "$CA/root-ca.pem" ] && [ -s "$CA/root-ca-key.pem" ] && openssl x509 -in "$CA/root-ca.pem" -noout -checkend $((90 * 86400)) >/dev/null 2>&1; }
leaf_ok() {  # name
  [ -s "$PKI/$1.pem" ] && [ -s "$PKI/$1-key.pem" ] && openssl verify -CAfile "$CA/root-ca.pem" "$PKI/$1.pem" >/dev/null 2>&1 \
    && openssl x509 -in "$PKI/$1.pem" -noout -checkend $((30 * 86400)) >/dev/null 2>&1
}
san_ok() { openssl x509 -in "$PKI/indexer.pem" -noout -ext subjectAltName 2>/dev/null | grep -q 'DNS:wazuh-indexer'; }

changed=0
if ! ca_ok; then
  echo "pki: creating the CA (5 years)"
  openssl req -x509 -newkey rsa:3072 -nodes -keyout "$CA/root-ca-key.pem" -out "$CA/root-ca.pem" -days 1825 -sha256 \
    -subj "$DNBASE/CN=TriagePilot lab Wazuh indexer CA" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1
  chmod 0400 "$CA/root-ca-key.pem"; chmod 0444 "$CA/root-ca.pem"
  changed=1
fi

mk_leaf() {  # name cn extfile-lines
  echo "pki: issuing $1 (825 days)"
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$W/$1-key.pem" >/dev/null 2>&1   # PKCS#8, which the security plugin requires
  openssl req -new -key "$W/$1-key.pem" -subj "$DNBASE/CN=$2" -out "$W/$1.csr"
  printf '%s\n' "$3" > "$W/$1.ext"
  openssl x509 -req -in "$W/$1.csr" -CA "$CA/root-ca.pem" -CAkey "$CA/root-ca-key.pem" -CAcreateserial -CAserial "$W/ca.srl" -days 825 -sha256 -extfile "$W/$1.ext" -out "$W/$1.pem" >/dev/null 2>&1
  openssl verify -CAfile "$CA/root-ca.pem" "$W/$1.pem" >/dev/null 2>&1 || { echo "pki: $1 does not verify against the CA" >&2; exit 1; }
}

if [ "$changed" = 1 ] || ! leaf_ok indexer || ! san_ok; then
  mk_leaf indexer wazuh-indexer 'basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth,clientAuth
subjectAltName=DNS:wazuh-indexer,DNS:localhost,IP:127.0.0.1'
  cp "$W/indexer.pem" "$PKI/indexer.pem"; cp "$W/indexer-key.pem" "$PKI/indexer-key.pem"
  chown 1000:1000 "$PKI/indexer.pem" "$PKI/indexer-key.pem"; chmod 0444 "$PKI/indexer.pem"; chmod 0400 "$PKI/indexer-key.pem"
fi
if [ "$changed" = 1 ] || ! leaf_ok admin; then
  mk_leaf admin admin 'basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=clientAuth'
  cp "$W/admin.pem" "$PKI/admin.pem"; cp "$W/admin-key.pem" "$PKI/admin-key.pem"
  chown 0:0 "$PKI/admin.pem" "$PKI/admin-key.pem"; chmod 0444 "$PKI/admin.pem"; chmod 0400 "$PKI/admin-key.pem"
fi
cp "$CA/root-ca.pem" "$PKI/root-ca.pem"; chown 1000:1000 "$PKI/root-ca.pem"; chmod 0444 "$PKI/root-ca.pem"
cp "$CA/root-ca.pem" "$OUT/indexer-ca.pem"; chmod 0644 "$OUT/indexer-ca.pem"

# the proof the next jobs rely on: verify with the exported public CA, host name wazuh-indexer, and refuse a stranger
openssl verify -CAfile "$OUT/indexer-ca.pem" -verify_hostname wazuh-indexer "$PKI/indexer.pem" >/dev/null 2>&1 || { echo "pki: indexer certificate fails host name verification" >&2; exit 1; }
echo "pki: OK  CA $(openssl x509 -in "$OUT/indexer-ca.pem" -noout -fingerprint -sha256 | sed 's/.*=//')  indexer cert expires $(openssl x509 -in "$PKI/indexer.pem" -noout -enddate | sed 's/.*=//')"
