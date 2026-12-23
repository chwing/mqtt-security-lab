#!/usr/bin/env bash
# Convert the plaintext password list into a hashed mosquitto password_file.
# Requires mosquitto-clients (mosquitto_passwd). Run from repo root.
set -euo pipefail
SRC=broker/config/c1_auth/passwordfile.plain
OUT=broker/config/c1_auth/passwordfile
: > "$OUT"
while IFS=: read -r user pass; do
  [ -z "$user" ] && continue
  mosquitto_passwd -b "$OUT" "$user" "$pass"
done < "$SRC"
# the same hashed file is used by c2/c3 (symlink or copy)
cp "$OUT" broker/config/c2_tls/passwordfile 2>/dev/null || true
cp "$OUT" broker/config/c3_hardened/passwordfile 2>/dev/null || true
echo "[+] wrote hashed $OUT (+ copies for c2/c3)"
