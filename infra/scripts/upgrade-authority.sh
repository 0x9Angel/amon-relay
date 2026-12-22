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
BINARY_NAME="gotham-directory-authority"
INSTALL_PATH="${GOTHAM_AUTHORITY_INSTALL_PATH:-/usr/local/bin/$BINARY_NAME}"
TAG="${GOTHAM_RELAY_TAG:-}"
BAK="$INSTALL_PATH.bak-before-$TAG"
ASSET="$BINARY_NAME-linux-x86_64"
BASE="https://github.com/0x9Angel/amon-relay/releases/download/$TAG"
ROLLBACK="${ROLLBACK:-0}"
PREFLIGHT_ONLY="${PREFLIGHT_ONLY:-0}"

if [[ -z "$TAG" ]]; then
  echo "[!] GOTHAM_RELAY_TAG is required: name the signed release to deploy, for example GOTHAM_RELAY_TAG=v0.13.0. It has no default, because a default is a release that carries no signed SHA256SUMS the day a newer one is published." >&2
  exit 2
fi
if [[ ! "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]]; then
  echo "[!] GOTHAM_RELAY_TAG must look like v0.13.0 (got '$TAG')." >&2
  exit 2
fi

GOTHAM_RELEASE_SIGNER=""
GOTHAM_MIN_RELEASE_TAG="v0.12.3"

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
load_fleet_inventory || exit 2
if [[ ${#AUTHORITY_HOSTS[@]} -eq 0 ]]; then
  echo "[!] $GOTHAM_FLEET_FILE lists no authority: nothing to upgrade." >&2
  exit 2
fi
HOSTS=("${AUTHORITY_HOSTS[@]}")

ssh_() { ssh "${SSH_OPTS[@]}" "$USER_AT@$1" "${@:2}"; }

TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

if [[ "$ROLLBACK" == "1" ]]; then
  echo "[1/1] ROLLBACK: restoring the binary that ran before $TAG, one host at a time…"
  echo "      An authority up to v0.12.3 does not check the token proof of a relay from v0.12.4 on: roll the relays back first. It reads no registry.json, so it lists each relay again only at its next heartbeat: one host at a time, five minutes apart."
  for host in "${HOSTS[@]}"; do
    echo "    $host"
    ssh_ "$host" "sudo test -f '$BAK' || { echo '      no $BAK here, nothing to roll back to'; exit 1; }
      sudo install -m 0755 '$BAK' '$INSTALL_PATH'
      sudo systemctl restart $UNIT
      sleep 3
      systemctl is-active --quiet $UNIT && echo '      active' || { echo '      FAILED TO START:'; sudo journalctl -u $UNIT -n 15 --no-pager; exit 1; }"
    sleep 5
  done
  exit 0
fi

if [[ -n "${GOTHAM_AUTHORITY_BINARY:-}" ]]; then
  echo "[1/4] Using the local binary $GOTHAM_AUTHORITY_BINARY (no published checksum to check)…"
  [[ -f "$GOTHAM_AUTHORITY_BINARY" ]] || { echo "[!] not found: $GOTHAM_AUTHORITY_BINARY" >&2; exit 1; }
  cp "$GOTHAM_AUTHORITY_BINARY" "$TMP/$ASSET"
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
    echo "[!] Refusing to touch the authorities: nothing has been copied or run."; exit 1; }
  ( cd "$TMP" && sha256sum "$ASSET" > "$ASSET.sha256" )
fi
SUM="$(cut -d' ' -f1 < "$TMP/$ASSET.sha256")"
echo "    ok: ${SUM:0:16}…"

echo "[2/4] Preflight: the new binary is copied to /tmp on each host and checked against the running command line; nothing is installed…"
for host in "${HOSTS[@]}"; do
  echo "    ── $host"
  scp "${SSH_OPTS[@]}" -q "$TMP/$ASSET" "$USER_AT@$host:/tmp/$BINARY_NAME-new"
  ssh_ "$host" "set -e
    [ \"\$(sha256sum /tmp/$BINARY_NAME-new | cut -d' ' -f1)\" = '$SUM' ] || { echo '      transfer corrupted, aborting'; exit 1; }
    chmod +x /tmp/$BINARY_NAME-new
    NEW=\$(/tmp/$BINARY_NAME-new --version 2>/dev/null) || { echo '      the new binary will not run here, aborting'; exit 1; }
    echo \"      running: \$($INSTALL_PATH --version 2>/dev/null || echo unknown) | new: \$NEW\"
    systemctl is-active --quiet $UNIT || { echo '      $UNIT is not active here, aborting'; exit 1; }
    ARGV=\$(systemctl show -p ExecStart --value $UNIT | sed -n 's/.*argv\[\]=\([^;]*\);.*/\1/p')
    [ -n \"\$ARGV\" ] || { echo '      could not read the command line of $UNIT, aborting'; exit 1; }
    KNOWN=\$(/tmp/$BINARY_NAME-new --help | grep -oE -- '--[a-z][a-z0-9-]*' | sort -u)
    USED=\$(echo \"\$ARGV\" | grep -oE -- '--[a-z][a-z0-9-]*' | sort -u)
    for f in \$USED; do
      echo \"\$KNOWN\" | grep -qx -- \"\$f\" || { echo \"      the running command line uses \$f, which the new binary does not know, aborting\"; exit 1; }
    done
    echo \"      flags in use, all known to the new binary: \$(echo \$USED)\""
  ssh_ "$host" "sudo bash -s -- $UNIT /tmp/$BINARY_NAME-new" <<'REMOTE' || { echo "[!] The new authority would not run as the one of $host does (see above): nothing has been installed on any host." >&2; exit 1; }
set -eu
pid=$(systemctl show -p MainPID --value "$1")
runas=$(systemctl show -p User --value "$1")
argv=$(systemctl show -p ExecStart --value "$1" | sed -n 's/.*argv\[\]=\([^;]*\);.*/\1/p')
read -ra words <<<"$argv"
if ! "$2" --help | grep -q -- '--check-config'; then
  echo "      this binary has no --check-config: its start is not checked here"
  exit 0
fi
while IFS= read -r -d '' pair; do
  export "${pair?}"
done < "/proc/$pid/environ"
if ! said=$(runuser -u "${runas:-root}" -- "$2" "${words[@]:1}" --check-config 2>&1); then
  printf '%s\n' "$said" | sed 's/^/      /'
  exit 1
fi
printf '%s\n' "$said" | sed 's/^/      /'
if [ "$(systemctl show -p ProtectSystem --value "$1")" = strict ]; then
  echo "      WARNING if registry.json is outside these: the unit may write only $(systemctl show -p ReadWritePaths --value "$1") $(systemctl show -p StateDirectory --value "$1")"
fi
REMOTE
done
if [[ "$PREFLIGHT_ONLY" == "1" ]]; then
  echo "PREFLIGHT_ONLY=1: stopping here, nothing was installed."
  exit 0
fi

relay_count() {
  curl -fsS -m 10 "http://$1:8443/directory" 2>/dev/null \
    | python3 -c 'import json, sys; print(len(json.load(sys.stdin)["doc"]["relays"]))' 2>/dev/null || echo 0
}

echo "[3/4] Installing, one authority at a time, each one back to its full relay list before the next…"
for host in "${HOSTS[@]}"; do
  echo "    ── $host"
  if [[ "$(ssh_ "$host" "sha256sum $INSTALL_PATH | cut -d' ' -f1")" == "$SUM" ]]; then
    echo "      already on $TAG, skipped"
    continue
  fi
  before="$(relay_count "$host")"
  echo "      lists $before relays before the restart"
  ssh_ "$host" "set -e
    [ \"\$(sha256sum /tmp/$BINARY_NAME-new | cut -d' ' -f1)\" = '$SUM' ] || { echo '      the copy in /tmp changed, aborting'; exit 1; }
    sudo cp -n '$INSTALL_PATH' '$BAK' 2>/dev/null || true
    sudo install -m 0755 /tmp/$BINARY_NAME-new '$INSTALL_PATH'
    rm -f /tmp/$BINARY_NAME-new
    sudo systemctl restart $UNIT
    sleep 3
    systemctl is-active --quiet $UNIT && echo '      active' || { echo '      FAILED TO START, roll back with ROLLBACK=1:'; sudo journalctl -u $UNIT -n 15 --no-pager; exit 1; }
    curl -fsS -m 5 http://127.0.0.1:8443/health >/dev/null 2>&1 && echo '      /health ok' || echo '      /health did not answer on 127.0.0.1:8443'"
  waited=0
  now="$(relay_count "$host")"
  while (( now < before && waited < 330 )); do
    sleep 10
    waited=$((waited + 10))
    now="$(relay_count "$host")"
  done
  if (( now < before )); then
    echo "      only $now of $before relays have announced themselves again after ${waited} s."
    echo "      Stopping here so that two authorities never miss the same relay at once."
    echo "      Run the script again once it has recovered; hosts already on $TAG are skipped."
    exit 1
  fi
  echo "      back to $now relays after ${waited} s"
done

echo "[4/4] Verifying…"
for host in "${HOSTS[@]}"; do
  printf '    %-16s ' "$host"
  ssh_ "$host" "systemctl is-active $UNIT | tr -d '\n'; printf ' | '; $INSTALL_PATH --version | tr -d '\n'; printf ' | '
    [ \"\$(sha256sum $INSTALL_PATH | cut -d' ' -f1)\" = '$SUM' ] && echo 'binary matches' || echo 'BINARY DIFFERS FROM THE ONE CHECKED IN STEP 1'"
done
echo
echo "Each authority must still sign with its own key and list the relays:"
for host in "${HOSTS[@]}"; do
  printf '    %-16s ' "$host"
  curl -fsS -m 10 "http://$host:8443/directory" \
    | python3 -c 'import json, sys; d = json.load(sys.stdin); print(d["authority_pubkey_hex"][:16] + "…", len(d["doc"]["relays"]), "relays")' \
    || echo "no directory"
done
echo
echo "An authority up to v0.12.2 keeps its relay list in memory: after a restart it lists"
echo "only the relays that have announced themselves since, which takes up to the relays'"
echo "heartbeat (300 s by default). A later one writes the relays it lists to registry.json"
echo "(--registry-file) and takes back those seen in the last 30 minutes, so the first"
echo "restart onto it is the last to forget them. The app admits a relay that two of three"
echo "authorities list, so the loop above waits for each host to recover before"
echo "restarting the next one."
