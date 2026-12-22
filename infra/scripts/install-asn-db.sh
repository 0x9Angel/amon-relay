#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Gotham-Commercial
# Copyright (C) 2026 0x9Angel.
set -euo pipefail

USER_AT="${GOTHAM_SSH_USER:-ubuntu}"
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=10)
if [[ -n "${GOTHAM_SSH_KEY:-}" ]]; then
  SSH_OPTS=(-i "$GOTHAM_SSH_KEY" "${SSH_OPTS[@]}")
fi
UNIT="${GOTHAM_AUTHORITY_UNIT:-gotham-directory-authority}"
DEST="${GOTHAM_ASN_DEST:-/etc/gotham/ip2asn-combined.tsv}"
URL="https://iptoasn.com/data/ip2asn-combined.tsv.gz"

source "$(dirname "$0")/fleet-inventory.sh"
load_fleet_inventory || exit 2
if [[ ${#AUTHORITY_HOSTS[@]} -eq 0 ]]; then
  echo "[!] $GOTHAM_FLEET_FILE lists no authority: nowhere to install the table." >&2
  exit 2
fi
HOSTS=("${AUTHORITY_HOSTS[@]}")

ssh_() { ssh "${SSH_OPTS[@]}" "$USER_AT@$1" "${@:2}"; }

TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

if [[ -n "${GOTHAM_ASN_TSV:-}" ]]; then
  echo "[1/3] Using $GOTHAM_ASN_TSV"
  cp "$GOTHAM_ASN_TSV" "$TMP/ip2asn.tsv"
else
  echo "[1/3] Downloading $URL"
  curl -fsSL --proto '=https' --tlsv1.2 -o "$TMP/ip2asn.tsv.gz" "$URL"
  gunzip "$TMP/ip2asn.tsv.gz"
fi

LINES="$(wc -l < "$TMP/ip2asn.tsv")"
if (( LINES < 100000 )); then
  echo "[!] only $LINES lines — truncated download? (a full table is ~500k)" >&2
  exit 1
fi
awk -F'\t' 'NF < 3 { bad = NR; exit } END { if (bad) { print "[!] line " bad " has fewer than 3 columns" > "/dev/stderr"; exit 1 } }' "$TMP/ip2asn.tsv"
SUM="$(sha256sum "$TMP/ip2asn.tsv" | cut -d' ' -f1)"
echo "    $LINES ranges, sha256 ${SUM:0:16}…"

echo "[2/3] Copying the same file to every authority…"
for host in "${HOSTS[@]}"; do
  printf '    %-16s ' "$host"
  scp "${SSH_OPTS[@]}" -q "$TMP/ip2asn.tsv" "$USER_AT@$host:/tmp/ip2asn.tsv"
  ssh_ "$host" "set -e
    got=\$(sha256sum /tmp/ip2asn.tsv | cut -d' ' -f1)
    [ \"\$got\" = '$SUM' ] || { echo 'transfer corrupted — aborting'; exit 1; }
    sudo install -D -m 0644 /tmp/ip2asn.tsv '$DEST'
    rm -f /tmp/ip2asn.tsv
    D=/etc/systemd/system/$UNIT.service.d
    W=\$(ls \"\$D\" 2>/dev/null | grep '\\.conf\$' | sort | tail -1)
    if [ -n \"\$W\" ] && sudo grep -q -- '--asn-db' \"\$D/\$W\"; then
      echo \"installed; --asn-db already in \$W\"
    else
      echo \"installed; --asn-db NOT in \${W:-<no drop-in>} yet\"
    fi"
done

echo "[3/3] Next, by hand, on each host where the flag is missing:"
echo
echo "    add   --asn-db $DEST   to the ExecStart of the WINNING drop-in,"
echo "    then  sudo systemctl daemon-reload && sudo systemctl restart $UNIT"
echo
echo "Restart one authority at a time (2-of-3 tolerates one down). Each logs"
echo "\"ASN table loaded\" with a blake3 digest: the three must print the SAME"
echo "value. A host where the flag is present picks up a refreshed file only"
echo "on restart."
