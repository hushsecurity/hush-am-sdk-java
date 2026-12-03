#!/bin/bash
# Regenerates the test certificates in this directory. They are fixtures for
# the tests only, valid for 100 years so that the tests never expire.
set -euo pipefail
cd "$(dirname "$0")"
DAYS=36500

key() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1.key"; }

ca() {
  key "$1"
  openssl req -x509 -new -key "$1.key" -days $DAYS -subj "/CN=$2" -out "$1.crt" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign"
}

leaf() {
  key "$1"
  openssl req -new -key "$1.key" -subj "/CN=$1" -out "$1.csr"
  openssl x509 -req -in "$1.csr" -CA "$2.crt" -CAkey "$2.key" -CAcreateserial \
    -days $DAYS -out "$1.crt" -extfile <(printf '%s\n' \
      "basicConstraints=critical,CA:FALSE" \
      "keyUsage=critical,digitalSignature" \
      "extendedKeyUsage=serverAuth,clientAuth" \
      "subjectAltName=$3")
  rm -f "$1.csr" "$2.srl"
}

# SPIFFE: the trust domain example.org, simba's SVID, another workload's SVID
# presented as a server, and the calling workload's SVID.
ca spiffe-ca "example.org SPIFFE CA"
leaf simba-server spiffe-ca "URI:spiffe://example.org/hush/simba/server"
leaf impostor-server spiffe-ca "URI:spiffe://example.org/other"
leaf workload spiffe-ca "URI:spiffe://example.org/workload"

# JWT: a server certificate as an ALB would present, from a CA a client must
# be told to trust.
ca tls-ca "Test TLS CA"
leaf tls-server tls-ca "DNS:localhost,IP:127.0.0.1"
