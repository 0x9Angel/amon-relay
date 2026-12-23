#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Gotham-Commercial
# Copyright (C) 2026 0x9Angel.

set -euo pipefail

if [[ $# -eq 0 ]]; then
  echo "usage: $0 <authority-url[@public-key]>..." >&2
  exit 2
fi

PROBE='{"version":1,"kem_pubkey_hex":"00","addr":"192.0.2.1:9","tier":"mix","seq":0}'
HTTPS_PORT="${GOTHAM_HTTPS_PORT:-443}"

same_directory() {
  python3 -I -c '
import json, sys
pinned = sys.argv[1].lower()
plain, secure = (json.loads(a) for a in sys.argv[2:4])
def said(d):
    return (d["authority_pubkey_hex"].lower(), sorted((r["addr"], r.get("kem_pubkey_hex", "")) for r in d["doc"]["relays"]))
sys.exit(0 if said(plain) == said(secure) and said(secure)[0] == pinned else 1)
' "$@"
}

check_https() {
  local url="$1" key="$2" host spki pin base secure plain status try
  host="${url#*://}"
  host="${host%%/*}"
  if [[ "$host" == \[* ]]; then
    host="${host%%]*}]"
  else
    host="${host%%:*}"
  fi
  base="https://$host:$HTTPS_PORT"
  spki="302a300506032b6570032100$key"
  pin="$(python3 -I -c 'import base64, hashlib, sys; print(base64.b64encode(hashlib.sha256(bytes.fromhex(sys.argv[1])).digest()).decode())' "$spki")"
  for try in 1 2; do
    status=0
    secure="$(curl -sS -f -k --noproxy '*' --tlsv1.3 --pinnedpubkey "sha256//$pin" -m 10 "$base/directory" 2>/dev/null)" || status=$?
    case "$status" in
      0) ;;
      7 | 28)
        printf '    %-34s HTTPS does not answer\n' "$base"
        cat <<MSG
      If the authority itself has HTTPS on (upgrade-authority.sh says so), the likely reason is the
      firewall of the provider. Oracle: Networking > Virtual cloud networks > your network >
      Security lists (or Network security groups) > Add ingress rule: source 0.0.0.0/0,
      protocol TCP, destination port $HTTPS_PORT.
MSG
        return 1
        ;;
      90)
        printf '    %-34s HTTPS answers with ANOTHER KEY than the one given\n' "$base"
        return 1
        ;;
      *)
        printf '    %-34s HTTPS failed (curl exit %s)\n' "$base" "$status"
        return 1
        ;;
    esac
    plain="$(curl -sS -f -m 10 "${url%/}/directory" 2>/dev/null || true)"
    if same_directory "$key" "$plain" "$secure" 2>/dev/null; then
      printf '    %-34s HTTPS answers with the pinned key and says the same directory as HTTP\n' "$base"
      return 0
    fi
    [[ "$try" == 2 ]] || sleep 2
  done
  printf '    %-34s HTTPS and HTTP do not say the same directory, or not for this key\n' "$base"
  return 1
}

behind=0
unreached=0
for url in "$@"; do
  key=""
  if [[ "$url" =~ ^(.+)@([0-9a-fA-F]{64})$ ]]; then
    url="${BASH_REMATCH[1]}"
    key="${BASH_REMATCH[2]}"
  fi
  answer="$(curl -sS -m 10 -H 'content-type: application/json' \
    -H 'Authorization: Gotham-Enroll-MAC -' -d "${PROBE}" "${url%/}/enroll" 2>&1 || true)"
  if [[ "${answer}" == "malformed enrollment proof" ]]; then
    printf '    %-34s checks the token proof that relays after v0.12.2 send\n' "${url}"
  else
    printf '    %-34s does NOT check it (answered: %.60s)\n' "${url}" "${answer}"
    behind=1
  fi
  if [[ -n "$key" ]]; then
    check_https "$url" "$key" || unreached=1
  else
    printf '    %-34s HTTPS not checked: add @<its public key> to the address\n' "${url}"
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
if [[ "${unreached}" -ne 0 ]]; then
  echo "[!] HTTPS is not ready on every authority (see above). Plain HTTP and the apps in use are not concerned." >&2
  exit 1
fi
