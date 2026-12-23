#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Gotham-Commercial
# Copyright (C) 2026 0x9Angel.

set -euo pipefail

USER_AT="${GOTHAM_SSH_USER:-ubuntu}"
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=10)
if [[ -n "${GOTHAM_SSH_KEY:-}" ]]; then
  SSH_OPTS=(-i "$GOTHAM_SSH_KEY" "${SSH_OPTS[@]}")
fi
TAG="${GOTHAM_RELAY_TAG:-}"
LOCAL_BINARY="${GOTHAM_RELAY_BINARY:-}"
BAK="/usr/local/bin/gotham-relay.bak-before-$TAG"
ASSET="gotham-relay-linux-x86_64"
BASE="https://github.com/0x9Angel/amon-relay/releases/download/$TAG"
ROLLBACK="${ROLLBACK:-0}"

if [[ -z "$TAG" ]]; then
  echo "[!] GOTHAM_RELAY_TAG is required: name the signed release to deploy, for example GOTHAM_RELAY_TAG=v0.13.0. It has no default, because a default is a release that carries no signed SHA256SUMS the day a newer one is published." >&2
  exit 2
fi
if [[ ! "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]]; then
  echo "[!] GOTHAM_RELAY_TAG must look like v0.13.0 (got '$TAG')." >&2
  exit 2
fi

GOTHAM_RELEASE_SIGNER="gotham-release ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIO+EQdrc7Su5fnfV9OlVw7O8Tphx5G1nXeTan0zBp4Hz"
GOTHAM_MIN_RELEASE_TAG="v0.12.3"
GOTHAM_ENROLL_MAC_FROM_TAG="v0.12.4"

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

tag_is_below() {
  local tag="$1" floor="$2" t f i
  local re='^v([0-9]+)\.([0-9]+)\.([0-9]+)([.-][0-9A-Za-z.-]+)?$'
  [[ "$tag" =~ $re ]] || return 0
  t=("${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}")
  local tag_suffix="${BASH_REMATCH[4]}"
  [[ "$floor" =~ $re ]] || return 0
  f=("${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}")
  local floor_suffix="${BASH_REMATCH[4]}"
  for i in 0 1 2; do
    (( 10#${t[i]} < 10#${f[i]} )) && return 0
    (( 10#${t[i]} > 10#${f[i]} )) && return 1
  done
  [[ -n "$tag_suffix" && -z "$floor_suffix" ]]
}

ssh_keygen_gap() {
  local signer="$1" version need
  version="$(ssh -V 2>&1 | sed -n 's/^OpenSSH[A-Za-z_]*_\([0-9][0-9]*\)\.\([0-9][0-9]*\).*/\1.\2/p' | head -1)"
  [[ -n "$version" ]] || return 1
  need="8.1"
  case "$signer" in *" sk-ssh-ed25519@openssh.com "*) need="8.2" ;; esac
  if (( 10#${version%%.*} < 10#${need%%.*} || ( 10#${version%%.*} == 10#${need%%.*} && 10#${version##*.} < 10#${need##*.} ) )); then
    echo "this host has OpenSSH $version and the pinned release key needs OpenSSH $need or later"
    return 0
  fi
  return 1
}

verify_release() {
  local dir="$1" asset="$2" want_tag="${3:-}" tag expected gap
  if [[ -z "$GOTHAM_RELEASE_SIGNER" ]]; then
    echo "[!] This script pins no release signing key yet, so it cannot tell the published $asset from a substituted one: refusing to install it." >&2
    return 1
  fi
  if ! command -v ssh-keygen >/dev/null 2>&1; then
    echo "[!] ssh-keygen (OpenSSH 8.1 or later) checks the release signature and is missing: refusing to install $asset." >&2
    return 1
  fi
  printf '%s\n' "$GOTHAM_RELEASE_SIGNER" > "$dir/release-signers"
  if ! ssh-keygen -Y verify -f "$dir/release-signers" -I gotham-release -n gotham-release \
      -s "$dir/SHA256SUMS.sig" < "$dir/SHA256SUMS" >/dev/null 2>&1; then
    if gap="$(ssh_keygen_gap "$GOTHAM_RELEASE_SIGNER")"; then
      echo "[!] The release signature cannot be checked here: $gap. Install a newer OpenSSH, then run this again: refusing to install $asset." >&2
    else
      echo "[!] SHA256SUMS is not signed by the release key this script pins: refusing to install $asset." >&2
    fi
    return 1
  fi
  tag="$(awk '$1 == "release" && NF == 2 { print $2; exit }' "$dir/SHA256SUMS")"
  if [[ -z "$tag" || ( -n "$want_tag" && "$tag" != "$want_tag" ) ]]; then
    echo "[!] The signed SHA256SUMS is for release '${tag:-?}', not '$want_tag': refusing to install $asset." >&2
    return 1
  fi
  if tag_is_below "$tag" "$GOTHAM_MIN_RELEASE_TAG"; then
    echo "[!] The signed SHA256SUMS is for release '$tag', which is not $GOTHAM_MIN_RELEASE_TAG or later, the oldest this script accepts: refusing to install $asset." >&2
    return 1
  fi
  expected="$(awk -v a="$asset" '$2 == a && NF == 2 { print $1 }' "$dir/SHA256SUMS")"
  if [[ ! "$expected" =~ ^[0-9a-f]{64}$ || "$(sha256_of "$dir/$asset")" != "$expected" ]]; then
    echo "[!] $asset is not the one the signed SHA256SUMS of $tag lists: refusing to install it." >&2
    return 1
  fi
  RELEASE_TAG="$tag"
}

source "$(dirname "$0")/fleet-inventory.sh"
JOURNAL="$(dirname "$0")/journal-memory.sh"
LIMITS="$(dirname "$0")/unit-limits.sh"
load_fleet_inventory || exit 2
if [[ ${#FLEET[@]} -eq 0 ]]; then
  echo "[!] $GOTHAM_FLEET_FILE lists no relay: nothing to upgrade." >&2
  exit 2
fi
AUTHORITIES=()
for host in "${AUTHORITY_HOSTS[@]}"; do
  AUTHORITIES+=("http://$host:8443")
done

ssh_() { ssh "${SSH_OPTS[@]}" "$USER_AT@$1" "${@:2}"; }

TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

if [[ "$ROLLBACK" == "1" ]]; then
  echo "[1/2] ROLLBACK: restoring the binaries and drop-ins that ran before $TAG from the copies each host kept (nothing is downloaded and no release key is needed)…"
  for entry in "${FLEET[@]}"; do
    IFS=: read -r host unit dropin dir <<<"$entry"
    echo "    $host / $unit"
    ssh_ "$host" "sudo test -f $BAK && sudo install -m 0755 $BAK /usr/local/bin/gotham-relay || echo '      no backup for $TAG here, binary left as is'
      D=/etc/systemd/system/$unit.service.d/$dropin
      sudo test -f \$D.bak-before-$TAG && sudo cp \$D.bak-before-$TAG \$D || true
      /usr/local/bin/gotham-relay run --help | grep -q -- '--mailbox-max-bytes' || sudo sed -i -E 's/[[:space:]]*--mailbox-max-bytes[= ][0-9]+//' \$D"
    ssh_ "$host" "sudo bash -s -- revert $TAG $unit" < "$JOURNAL"
    ssh_ "$host" "sudo bash -s -- revert $TAG $unit" < "$LIMITS"
    ssh_ "$host" "sudo systemctl daemon-reload && sudo systemctl restart $unit"
  done
  echo "[2/2] Verifying the fleet against the backups of $TAG…"
  for entry in "${FLEET[@]}"; do
    IFS=: read -r host unit dropin dir <<<"$entry"
    printf '    %-16s %-24s ' "$host" "$unit"
    ssh_ "$host" "systemctl is-active $unit | tr -d '\n'; printf ' | '; /usr/local/bin/gotham-relay --version | tr -d '\n'; printf ' | '
      if sudo test -f $BAK; then
        [ \"\$(sha256sum /usr/local/bin/gotham-relay | cut -d' ' -f1)\" = \"\$(sudo sha256sum $BAK | cut -d' ' -f1)\" ] && echo 'binary is the backup of $TAG' || echo 'BINARY IS NOT THE BACKUP OF $TAG'
      else
        echo 'no backup of $TAG on this host'
      fi"
  done
  exit 0
fi

if [[ -n "$LOCAL_BINARY" ]]; then
  echo "[1/4] Using the local binary $LOCAL_BINARY (no published checksum to check)…"
  [[ -f "$LOCAL_BINARY" ]] || { echo "[!] not found: $LOCAL_BINARY"; exit 1; }
  cp "$LOCAL_BINARY" "$TMP/$ASSET"
  ( cd "$TMP" && sha256sum "$ASSET" > "$ASSET.sha256" )
else
  echo "[1/4] Fetching $TAG and checking it against the signed SHA256SUMS of the release…"
  curl -fsSL "$BASE/$ASSET" -o "$TMP/$ASSET" || {
    echo "[!] $BASE/$ASSET could not be downloaded: is $TAG a published release? Nothing has been copied or run." >&2
    exit 1; }
  for f in SHA256SUMS SHA256SUMS.sig; do
    curl -fsSL "$BASE/$f" -o "$TMP/$f" || {
      echo "[!] Release $TAG carries no signed SHA256SUMS ($BASE/$f could not be downloaded): only a release signed with sign-release.sh can be deployed. Nothing has been copied or run." >&2
      exit 1; }
  done
  verify_release "$TMP" "$ASSET" "$TAG" || {
    echo "[!] Refusing to touch the fleet: nothing has been copied or run."; exit 1; }
  ( cd "$TMP" && sha256sum "$ASSET" > "$ASSET.sha256" )
fi
SUM="$(cut -d' ' -f1 < "$TMP/$ASSET.sha256")"
echo "    ok: ${SUM:0:16}…"

NEED="$(objdump -T "$TMP/$ASSET" 2>/dev/null | grep -oE 'GLIBC_[0-9]+\.[0-9]+' | sort -uV | tail -1 || true)"
echo "    highest glibc symbol required: ${NEED:-unknown} (targets have 2.35)"

echo "[2/4] Reachability + preflight…"
for entry in "${FLEET[@]}"; do
  IFS=: read -r host unit dropin dir <<<"$entry"
  printf '    %-16s %-24s ' "$host" "$unit"
  ssh_ "$host" "test -f /etc/systemd/system/$unit.service.d/$dropin" \
    && echo "drop-in ok" \
    || { if (($? == 255)); then echo "host UNREACHABLE (ssh failed) — aborting, nothing installed"
         else echo "MISSING drop-in $dropin — aborting"; fi; exit 1; }
  ssh_ "$host" "D=/etc/systemd/system/$unit.service.d/$dropin
    if sudo grep -qE -- '--mailbox([[:space:]]|$)' \$D; then
      sudo grep -q -- '--mailbox-store' \$D \
        && echo '      mailbox host, store on disk: pending mail survives the restart' \
        || echo '      mailbox host, store IN MEMORY: pending mail is lost at the restart'
    fi
    sudo grep -q -- '--allow-unauthenticated-mailbox-fetch' \$D \
      && echo '      --allow-unauthenticated-mailbox-fetch is set: it will be REMOVED (anyone with a public key could drain that mailbox)' || true"
  tag_is_below "$TAG" v0.12.4 && continue
  ssh_ "$host" "sudo bash -s -- $unit ${MAILBOX_CUT_OK:-0}" <<'REMOTE' || { echo "[!] $host / $unit: see above. Nothing has been installed on any host." >&2; exit 1; }
set -eu
argv=$(systemctl show -p ExecStart --value "$1" | sed -n 's/.*argv\[\]=\([^;]*\);.*/\1/p')
read -ra words <<<"$argv"
mailbox=0
store=""
ceiling=""
for ((i = 0; i < ${#words[@]}; i++)); do
  case "${words[i]}" in
    --mailbox) mailbox=1 ;;
    --mailbox-store) store="${words[i + 1]:-}" ;;
    --mailbox-store=*) store="${words[i]#*=}" ;;
    --mailbox-max-bytes) ceiling="${words[i + 1]:-}" ;;
    --mailbox-max-bytes=*) ceiling="${words[i]#*=}" ;;
  esac
done
((mailbox)) || exit 0
if [ -z "$ceiling" ]; then
  ceiling=$(awk '/^MemTotal:/ { printf "%.0f", int($2 * 1024 / 8) }' /proc/meminfo)
  ((ceiling >= 33554432)) || ceiling=33554432
  ((ceiling <= 536870912)) || ceiling=536870912
fi
size=0
if [ -n "$store" ] && [ -f "$store" ]; then
  size=$(stat -c %s "$store")
fi
echo "      mailbox: $size bytes on disk, $ceiling allowed from the restart on; waiting mail is kept 7 days at most from then (30 before)"
if ((size > ceiling)) && [ "$2" != 1 ]; then
  echo "      the new relay would DROP the waiting mail soonest to expire. Add --mailbox-max-bytes to the drop-in (the previous relay does not know it: ROLLBACK=1 takes it out), run systemctl daemon-reload without restarting, and start again; or accept the loss with MAILBOX_CUT_OK=1"
  exit 1
fi
REMOTE
done

if [[ "${SKIP_AUTHORITY_CHECK:-0}" != "1" ]]; then
  if tag_is_below "$TAG" "$GOTHAM_ENROLL_MAC_FROM_TAG"; then
    echo "    $TAG sends its enrollment token as it always did, which every authority accepts: nothing to check."
  else
    echo "    Every authority must check the token proof before a relay sends it:"
    if [[ ${#AUTHORITIES[@]} -eq 0 ]]; then
      echo "[!] $GOTHAM_FLEET_FILE lists no authority to check, and $TAG proves its token: refusing to touch the fleet." >&2
      exit 1
    fi
    bash "$(dirname "$0")/check-authorities.sh" "${AUTHORITIES[@]}" || exit 1
  fi
fi

echo "[3/4] Upgrading, one relay at a time…"
for entry in "${FLEET[@]}"; do
  IFS=: read -r host unit dropin dir <<<"$entry"
  echo "    ── $host / $unit"
  units=$(printf '%s\n' "${FLEET[@]}" | grep -c "^$host:")
  scp "${SSH_OPTS[@]}" -q "$TMP/$ASSET" "$USER_AT@$host:/tmp/gotham-relay-new"
  ssh_ "$host" "sudo bash -s -- apply $TAG $unit" < "$JOURNAL"
  ssh_ "$host" "sudo bash -s -- apply $TAG $unit" < "$LIMITS"
  ssh_ "$host" "set -e
    got=\$(sha256sum /tmp/gotham-relay-new | cut -d' ' -f1)
    [ \"\$got\" = '$SUM' ] || { echo '      transfer corrupted — aborting'; exit 1; }
    chmod +x /tmp/gotham-relay-new
    /tmp/gotham-relay-new run --help >/dev/null 2>&1 || { echo '      binary will not run here — aborting'; exit 1; }

    sudo cp -n /usr/local/bin/gotham-relay $BAK 2>/dev/null || true
    sudo install -m 0755 /tmp/gotham-relay-new /usr/local/bin/gotham-relay
    rm -f /tmp/gotham-relay-new

    D=/etc/systemd/system/$unit.service.d/$dropin
    sudo cp -n \$D \$D.bak-before-$TAG 2>/dev/null || true
    if ! sudo grep -q -- '--replay-cache-path' \$D; then
      sudo sed -i 's|gotham-relay run |gotham-relay run --replay-cache-path $dir/replay.bin |' \$D
      sudo grep -q -- '--replay-cache-path' \$D || { echo '      could not add the flag — aborting'; exit 1; }
      [ \"\$(sudo grep -c -- '--replay-cache-path' \$D)\" = '1' ] || { echo '      flag added more than once — aborting'; exit 1; }
    fi
    sudo sed -i -E 's/--replay-ttl-secs([= ])300([^0-9]|\$)/--replay-ttl-secs\\186400\\2/' \$D
    kb=\$(awk '/^MemTotal:/ { print \$2 }' \${MEMINFO:-/proc/meminfo})
    size=250000
    if [ \$kb -ge 1835008 ]; then size=500000; fi
    if [ \$kb -ge 3670016 ]; then size=1000000; fi
    size=\$((size / $units))
    if sudo grep -q -- '--replay-size' \$D; then
      sudo sed -i -E \"s/--replay-size([= ])[0-9]+/--replay-size\\\\1\$size/\" \$D
    else
      sudo sed -i \"s|gotham-relay run |gotham-relay run --replay-size \$size |\" \$D
    fi
    sudo grep -q -E -- \"--replay-size[= ]\$size\" \$D || { echo '      could not set --replay-size — aborting'; exit 1; }
    echo \"      remembers the last \$size packets (\$((kb / 1024)) MB of memory, $units relay(s) on this machine)\"
    if ! sudo grep -q -- '--strict-header-v3' \$D; then
      sudo sed -i 's|gotham-relay run |gotham-relay run --strict-header-v3 |' \$D
      sudo grep -q -- '--strict-header-v3' \$D || { echo '      could not add --strict-header-v3 — aborting'; exit 1; }
    fi
    if sudo grep -q -- '--allow-unauthenticated-mailbox-fetch' \$D; then
      sudo sed -i 's/[[:space:]]*--allow-unauthenticated-mailbox-fetch//' \$D
      sudo grep -q -- '--allow-unauthenticated-mailbox-fetch' \$D && { echo '      could not remove --allow-unauthenticated-mailbox-fetch — aborting'; exit 1; }
      echo '      removed --allow-unauthenticated-mailbox-fetch'
    fi

    sudo systemctl daemon-reload
    sudo systemctl restart $unit
    sleep 3
    systemctl is-active --quiet $unit && echo '      active' || { echo '      FAILED TO START:'; sudo journalctl --namespace='*' -u $unit -n 15 --no-pager; exit 1; }
    sudo journalctl --namespace='*' -u $unit -n 40 --no-pager | grep -iE 'replay cache|starting' | tail -2 | sed 's/^/      /'"
done

echo "[4/4] Verifying the fleet…"
for entry in "${FLEET[@]}"; do
  IFS=: read -r host unit dropin dir <<<"$entry"
  printf '    %-16s %-24s ' "$host" "$unit"
  ssh_ "$host" "systemctl is-active $unit | tr -d '\n'; printf ' | '; /usr/local/bin/gotham-relay --version | tr -d '\n'; printf ' | '
    [ \"\$(sha256sum /usr/local/bin/gotham-relay | cut -d' ' -f1)\" = '$SUM' ] && echo 'binary matches' || echo 'BINARY DIFFERS FROM THE ONE CHECKED IN STEP 1'"
done

echo
echo "Now check the signed directory actually lists them, and that their"
echo "descriptors carry the operator label (an unlabelled relay is never routed):"
echo "  curl -s http://${AUTHORITY_HOSTS[0]:-<authority>}:8443/directory | python3 -m json.tool | grep -E 'addr|operator|tier'"
