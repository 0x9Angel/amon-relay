#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Gotham-Commercial
# Copyright (C) 2026 0x9Angel.

set -euo pipefail

if [[ $# -eq 0 ]]; then
  echo "usage: $0 <authority-url>..." >&2
  exit 2
fi

PROBE='{"version":1,"kem_pubkey_hex":"00","addr":"192.0.2.1:9","tier":"mix","seq":0}'
behind=0
for url in "$@"; do
  answer="$(curl -sS -m 10 -H 'content-type: application/json' \
    -H 'Authorization: Gotham-Enroll-MAC -' -d "${PROBE}" "${url%/}/enroll" 2>&1 || true)"
  if [[ "${answer}" == "malformed enrollment proof" ]]; then
    printf '    %-34s checks the token proof that relays after v0.12.2 send\n' "${url}"
  else
    printf '    %-34s does NOT check it (answered: %.60s)\n' "${url}" "${answer}"
    behind=1
  fi
done

if [[ "${behind}" -ne 0 ]]; then
  cat >&2 <<'MSG'
[!] Update the authorities above first (upgrade-authority.sh). A relay
    released after v0.12.2 proves its enrollment token instead of sending
    it, an older authority refuses every such relay, and a relay that cannot
    re-enroll drops out of the directory within 30 minutes.
MSG
  exit 1
fi
