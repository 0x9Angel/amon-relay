#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Gotham-Commercial
# Copyright (C) 2026 0x9Angel.

set -euo pipefail

show_help() {
    cat <<'EOF'
sign-directory.sh — Build a signed Amon network directory from your relay set.

Run this LOCALLY (not on the VPS) after `install-relay.sh` has produced
a public key on each of your 3 relays.

Usage:
  bash infra/scripts/sign-directory.sh \
      --relay-a "<HEX_PUBKEY_A>:<IP_A>:443" \
      --relay-b "<HEX_PUBKEY_B>:<IP_B>:443" \
      --relay-c "<HEX_PUBKEY_C>:<IP_C>:443" \
      --operator your-name \
      --output  gotham-bootstrap.json

--operator is REQUIRED, not cosmetic. Path selection (`pair_diverse`,
crypto-gotham/src/directory.rs) refuses to route through any two relays
whose operator label it cannot prove differs — an UNLABELLED relay counts
as the same operator as everything else, never as different. A directory
built without --operator therefore signs a roster that can never form a
path: every client that loads it falls back to the direct mailbox and
never routes, silently. This is not hypothetical — it shipped that way
for a while. The label only partly solves the deeper problem: it is still
self-declared, not attested.

All relays passed to one invocation get the SAME operator: this script is
for a single person standing up their own set, exactly the case
`infra/scripts/install-relay.sh` documents as "use the same value on every
relay you run". A directory mixing relays from different real operators
needs one signing pass per operator's honest label, which this script does
not attempt.

Be clear about what that means: a roster with ONE operator does not route
either. Every pair of hops must show distinct operators AND distinct
autonomous systems stamped by an authority's IP→ASN table — which
this script has no way to provide. What it signs is enough to test loading,
signature checks and the mailbox fallback; a routable network comes from
authorities (`crypto-gotham-authority --asn-db`) and independent operators.

Output: a JSON file Amon Messenger falls back to when it cannot reach the
authorities. On a test machine, copy it to `<data_dir>/gotham/directory.json`
and the raw 32 bytes of the key that signed it to
`<data_dir>/gotham/authority.ed25519`, for example with
`xxd -r -p ~/.gotham-authority.key > authority.ed25519` (the app checks the
directory against that key — `load_or_create_local_directory`,
crypto-tauri/src-tauri/src/gotham.rs). That file is the SECRET signing key:
never copy it to a machine you do not control.
  - Linux and macOS: ~/.crypto/gotham/
  - Windows:         %LOCALAPPDATA%\Crypto\gotham\
Alternatively, point a running app at it without copying files: set the
GOTHAM_AUTHORITY_SET environment variable to
"http://<host>:8443@<authority-pubkey-hex>" (see infra/README-DEPLOY.md
Step 6a). There is no `DEFAULT_AUTHORITY_PUBKEY` constant to hardcode —
that name only ever existed in a stale comment.

Signature: the directory is signed by an Ed25519 authority key that
the app already trusts (your release-signing key, or — for personal
testnets — a key you generate once and ship in the source tree).

For Option B (self-operated testnet) the authority IS you; generate it once:
  cargo run -p crypto-gotham-relay --bin gotham-relay -- keygen --key-file ~/.gotham-authority.key
EOF
    exit 0
}

[[ $# -eq 0 ]] && show_help

OUTPUT=gotham-bootstrap.json
VALID_SECS=2592000
declare -a ENTRIES
AUTHORITY_KEY="${HOME}/.gotham-authority.key"
OPERATOR=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --relay-a|--relay-b|--relay-c)
            ENTRIES+=("$2")
            shift 2
            ;;
        --operator)
            OPERATOR="$2"
            shift 2
            ;;
        --output)
            OUTPUT="$2"
            shift 2
            ;;
        --authority-key)
            AUTHORITY_KEY="$2"
            shift 2
            ;;
        --valid-secs)
            VALID_SECS="$2"
            shift 2
            ;;
        --help|-h)
            show_help
            ;;
        *)
            echo "Unknown argument: $1" >&2
            exit 1
            ;;
    esac
done

[[ ${#ENTRIES[@]} -ge 3 ]] || {
    echo "Error: need at least 3 --relay-X entries for a working mixnet" >&2
    exit 1
}

[[ -n "$OPERATOR" ]] || {
    echo "Error: --operator is required." >&2
    echo "A directory signed without it can never route: path selection" >&2
    echo "treats every unlabelled relay as indistinguishable from every" >&2
    echo "other one, so no two-hop pair is ever provably diverse." >&2
    exit 1
}

[[ -f "$AUTHORITY_KEY" ]] || {
    echo "Error: authority key not found at $AUTHORITY_KEY" >&2
    echo "Generate with:" >&2
    echo "  cargo run -p crypto-gotham-relay --bin gotham-relay -- keygen --key-file $AUTHORITY_KEY" >&2
    exit 1
}

[[ "$OPERATOR" =~ ^[a-zA-Z0-9._-]+$ ]] || {
    echo "Error: --operator must match [a-zA-Z0-9._-]+ (got: $OPERATOR)" >&2
    exit 1
}

RELAYS_JSON=$(mktemp)
{
    echo "["
    for i in "${!ENTRIES[@]}"; do
        IFS=':' read -r PUBKEY IP PORT <<< "${ENTRIES[$i]}"
        [[ ${#PUBKEY} -eq 64 ]] || { echo "Bad pubkey length (need 64 hex chars): $PUBKEY" >&2; exit 1; }
        [[ "$IP" =~ ^[0-9.:a-f]+$ ]] || { echo "Bad IP: $IP" >&2; exit 1; }
        [[ "$PORT" =~ ^[0-9]+$ ]] || { echo "Bad port: $PORT" >&2; exit 1; }
        printf '  { "node_id_hex": "%s", "addr": "%s:%s", "capabilities": "all", "operator": "%s" }' \
            "$PUBKEY" "$IP" "$PORT" "$OPERATOR"
        [[ $i -lt $((${#ENTRIES[@]} - 1)) ]] && printf ',\n' || printf '\n'
    done
    echo "]"
} > "$RELAYS_JSON"

cargo run --quiet --package crypto-gotham-relay --bin gotham-relay -- \
    sign-directory \
    --authority-key "$AUTHORITY_KEY" \
    --relays "$RELAYS_JSON" \
    --output "$OUTPUT" \
    --valid-secs "$VALID_SECS"

rm -f "$RELAYS_JSON"

echo "Signed directory written to: $OUTPUT (operator: $OPERATOR, valid ${VALID_SECS}s)"
echo
echo "On a test machine, copy it to <data_dir>/gotham/directory.json, and the raw"
echo "bytes of the key that signed it (the SECRET key: test machines only) to"
echo "<data_dir>/gotham/authority.ed25519, with xxd -r -p $AUTHORITY_KEY:"
echo "  Linux and macOS: ~/.crypto/gotham/"
echo "  Windows:         %LOCALAPPDATA%\\Crypto\\gotham\\"
echo
echo "Or set GOTHAM_AUTHORITY_SET=\"http://<host>:8443@<authority-pubkey-hex>\""
echo "on a running app instead of copying files (infra/README-DEPLOY.md, Step 6a)."
