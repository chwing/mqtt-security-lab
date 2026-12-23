#!/usr/bin/env bash
# ============================================================
# Generate a throwaway CA + server cert + one client cert for mTLS.
# NON-SECRET, lab-only material. Never commit the .key files.
# Run from repo root:  bash broker/certs/gen_certs.sh
# ============================================================
set -euo pipefail
cd "$(dirname "$0")"

DAYS=825
SUBJ_CA="/C=TN/O=MQTT-Lab/CN=MQTT-Lab-CA"
SUBJ_SRV="/C=TN/O=MQTT-Lab/CN=broker"       # CN must match the host clients use
SUBJ_CLI="/C=TN/O=MQTT-Lab/CN=lab-client"

echo "[*] CA"
openssl genrsa -out ca.key 2048
openssl req -new -x509 -days $DAYS -key ca.key -out ca.crt -subj "$SUBJ_CA"

echo "[*] Server"
openssl genrsa -out server.key 2048
openssl req -new -key server.key -out server.csr -subj "$SUBJ_SRV"
openssl x509 -req -days $DAYS -in server.csr -CA ca.crt -CAkey ca.key \
        -CAcreateserial -out server.crt

echo "[*] Client (for mTLS)"
openssl genrsa -out client.key 2048
openssl req -new -key client.key -out client.csr -subj "$SUBJ_CLI"
openssl x509 -req -days $DAYS -in client.csr -CA ca.crt -CAkey ca.key \
        -CAcreateserial -out client.crt

rm -f server.csr client.csr
echo "[+] Done. Files: ca.crt server.crt server.key client.crt client.key"
