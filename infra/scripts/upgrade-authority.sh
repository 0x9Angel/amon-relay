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
WANT_HTTPS="${GOTHAM_AUTHORITY_HTTPS:-1}"
HTTPS_HOSTS=""
read -ra TURN_DTLS_WORDS <<<"${GOTHAM_TURN_DTLS:-}"
TURN_DTLS="$(IFS=,; echo "${TURN_DTLS_WORDS[*]}")"
MATCHED_DTLS=""
declare -A HOST_DTLS=()

if [[ -z "$TAG" ]]; then
  echo "[!] GOTHAM_RELAY_TAG is required: name the signed release to deploy, for example GOTHAM_RELAY_TAG=v0.13.0. It has no default, because a default is a release that carries no signed SHA256SUMS the day a newer one is published." >&2
  exit 2
fi
if [[ ! "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]]; then
  echo "[!] GOTHAM_RELAY_TAG must look like v0.13.0 (got '$TAG')." >&2
  exit 2
fi

DTLS_OFFER='(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9.-]+):[0-9]{1,5}=[0-9A-Fa-f]{64}'
if [[ -n "$TURN_DTLS" && "$TURN_DTLS" != off && ! "$TURN_DTLS" =~ ^$DTLS_OFFER(,$DTLS_OFFER)*$ ]]; then
  echo "[!] GOTHAM_TURN_DTLS must be off, or HOST:PORT=SHA256 for each call server, separated by one space, as install-turn.sh prints it." >&2
  exit 2
fi

GOTHAM_RELEASE_SIGNER="gotham-release ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIO+EQdrc7Su5fnfV9OlVw7O8Tphx5G1nXeTan0zBp4Hz"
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
JOURNAL="$(dirname "$0")/journal-memory.sh"
LIMITS="$(dirname "$0")/unit-limits.sh"
load_fleet_inventory || exit 2
if [[ ${#AUTHORITY_HOSTS[@]} -eq 0 ]]; then
  echo "[!] $GOTHAM_FLEET_FILE lists no authority: nothing to upgrade." >&2
  exit 2
fi
HOSTS=("${AUTHORITY_HOSTS[@]}")

ssh_() { ssh "${SSH_OPTS[@]}" "$USER_AT@$1" "${@:2}"; }

https_() {
  ssh_ "$1" "sudo bash -s -- $2 $UNIT" <<'HTTPS'
set -eu
action="$1"
unit="$2"
conf="/etc/systemd/system/$unit.service.d/https.conf"
state=/etc/amon-https-firewall
rules=/etc/iptables/rules.v4
rule=(-p tcp -m tcp --dport 443 -m comment --comment amon-https -j ACCEPT)

record() { grep -qx -- "$1" "$state" 2>/dev/null || echo "$1" >> "$state"; }
recorded() { grep -qx -- "$1" "$state" 2>/dev/null; }
listening() { ss -Hltnp 'sport = :443'; }

open_firewall() {
  if command -v ufw >/dev/null 2>&1 && grep -q '^Status: active' <<<"$(ufw status)"; then
    if grep -qE '^443(/tcp)?[[:space:]]+ALLOW' <<<"$(ufw status)"; then
      echo "      ufw already lets TCP 443 in"
    else
      ufw allow 443/tcp comment amon-https >/dev/null
      record ufw
      echo "      ufw: TCP 443 opened"
    fi
  elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    if ! firewall-cmd -q --query-port=443/tcp; then
      firewall-cmd -q --add-port=443/tcp
      record firewalld-now
    fi
    if ! firewall-cmd -q --permanent --query-port=443/tcp; then
      firewall-cmd -q --permanent --add-port=443/tcp
      record firewalld-saved
    fi
    echo "      firewalld: TCP 443 open"
  elif command -v iptables >/dev/null 2>&1; then
    if ! iptables -C INPUT "${rule[@]}" 2>/dev/null; then
      iptables -I INPUT "${rule[@]}"
      record iptables
    fi
    if [ -f "$rules" ]; then
      if ! grep -q amon-https "$rules"; then
        new=$(mktemp)
        awk -v add="-A INPUT ${rule[*]}" '
          /^\*/ { filter = ($0 == "*filter") }
          filter && !done && (/^-A INPUT .*-j (REJECT|DROP)/ || /^COMMIT/) { print add; done = 1 }
          { print }' "$rules" > "$new"
        cat "$new" > "$rules"
        rm -f "$new"
        record iptables
      fi
      echo "      iptables: TCP 443 opened, and written in $rules"
    else
      echo "      iptables: TCP 443 opened until the next reboot (no $rules here: save the rule your way)"
    fi
  else
    echo "      no ufw, firewalld or iptables here: nothing to open on this machine"
  fi
}

close_firewall() {
  if recorded ufw; then ufw delete allow 443/tcp >/dev/null || true; fi
  if recorded firewalld-now; then firewall-cmd -q --remove-port=443/tcp || true; fi
  if recorded firewalld-saved; then firewall-cmd -q --permanent --remove-port=443/tcp || true; fi
  if recorded iptables; then
    iptables -D INPUT "${rule[@]}" 2>/dev/null || true
    if [ -f "$rules" ] && grep -q amon-https "$rules"; then
      new=$(mktemp)
      grep -v amon-https "$rules" > "$new" || true
      cat "$new" > "$rules"
      rm -f "$new"
    fi
  fi
  rm -f "$state"
}

case "$action" in
  free)
    [ -f "$conf" ] && exit 0
    command -v ss >/dev/null 2>&1 || { echo "      ss is missing: cannot tell whether TCP 443 is free"; exit 1; }
    used=$(listening)
    [ -z "$used" ] || { echo "      something already listens on TCP 443:"; printf '%s\n' "$used" | sed 's/^/        /'; exit 1; }
    ;;
  has)
    if [ -f "$conf" ]; then echo yes; else echo no; fi
    ;;
  on)
    runas=$(systemctl show -p User --value "$unit")
    pid=$(systemctl show -p MainPID --value "$unit")
    at=$(ss -Hltnp | awk -v p="pid=$pid," 'index($0, p) && $4 !~ /:443$/ { print $4; exit }')
    at=${at%:*}
    [ "$at" != '*' ] || at='[::]'
    [ -n "$at" ] || { echo "      cannot tell which address $unit listens on"; exit 1; }
    mkdir -p "${conf%/*}"
    {
      echo '[Service]'
      echo "Environment=GOTHAM_HTTPS_BIND=$at:443"
      if [ -n "$runas" ] && [ "$runas" != root ]; then
        echo 'AmbientCapabilities=CAP_NET_BIND_SERVICE'
        echo 'CapabilityBoundingSet=CAP_NET_BIND_SERVICE'
      fi
    } > "$conf"
    chmod 0644 "$conf"
    open_firewall
    systemctl daemon-reload
    ;;
  up)
    pid=$(systemctl show -p MainPID --value "$unit")
    for _ in 1 2 3 4 5 6 7 8 9 10; do
      if grep -q "pid=$pid," <<<"$(listening)"; then
        echo "      HTTPS listens on TCP 443"
        exit 0
      fi
      sleep 1
    done
    echo "      the authority does not listen on TCP 443:"
    journalctl --namespace='*' -u "$unit" -n 30 --no-pager | grep -i https | tail -3 | sed 's/^/        /' || true
    exit 1
    ;;
  off)
    if [ -f "$conf" ] || [ -f "$state" ]; then
      close_firewall
      rm -f "$conf"
      systemctl daemon-reload
      echo "      HTTPS taken back"
    fi
    ;;
  *)
    exit 2
    ;;
esac
HTTPS
}

dtls_() {
  ssh_ "$1" "sudo bash -s -- $2 $UNIT '${HOST_DTLS[$1]:-}'" <<'DTLS'
set -eu
action="$1"
conf="/etc/systemd/system/$2.service.d/turn-dtls.conf"
offers="${3:-}"
text() { printf '[Service]\nEnvironment=GOTHAM_TURN_DTLS=%s\n' "$offers"; }
drop() {
  if [ -f "$conf" ]; then
    rm -f "$conf"
    systemctl daemon-reload
    echo "      calls: the authority no longer asks apps to reach the call servers over DTLS"
  fi
}
case "$action" in
  check)
    case "$offers" in
      "") ;;
      off) [ ! -f "$conf" ] ;;
      *) text | cmp -s - "$conf" ;;
    esac
    ;;
  on)
    case "$offers" in
      "") ;;
      off) drop ;;
      *)
        mkdir -p "${conf%/*}"
        text > "$conf"
        chmod 0644 "$conf"
        systemctl daemon-reload
        echo "      calls: apps from 2.6 on will reach the call servers over DTLS"
        ;;
    esac
    ;;
  off)
    drop
    ;;
  *)
    exit 2
    ;;
esac
DTLS
}

offers_for() {
  local argv offer name kept="" all
  if [[ -z "$TURN_DTLS" || "$TURN_DTLS" == off ]]; then
    printf '%s' "$TURN_DTLS"
    return 0
  fi
  argv="$(ssh_ "$1" "systemctl show -p ExecStart --value $UNIT" | sed -n 's/.*argv\[\]=\([^;]*\);.*/\1/p') "
  IFS=, read -ra all <<<"$TURN_DTLS"
  for offer in "${all[@]}"; do
    name="${offer%=*}"
    name="${name%:*}"
    case "$argv" in
      *"turn:$name:"* | *"turn:$name "* | *"turn:$name?"* | *"turns:$name:"* | *"turns:$name "* | *"turns:$name?"*)
        kept+="${kept:+,}$offer" ;;
    esac
  done
  printf '%s' "$kept"
}

call_server_key() {
  { timeout 15 openssl s_client -dtls -connect "$1" </dev/null 2>/dev/null || true; } \
    | openssl x509 -pubkey -noout 2>/dev/null \
    | openssl pkey -pubin -outform DER 2>/dev/null \
    | sha256sum | cut -d' ' -f1
}

restart_authority() {
  ssh_ "$1" "sudo systemctl restart $UNIT; sleep 3
    systemctl is-active --quiet $UNIT && echo '      active' || { echo '      FAILED TO START:'; sudo journalctl --namespace='*' -u $UNIT -n 15 --no-pager; exit 1; }"
}

relay_count() {
  local listed attested
  listed="$(curl -fsS -m 10 "http://$1:8443/directory" 2>/dev/null \
    | python3 -c 'import json, sys; print(len(json.load(sys.stdin)["doc"]["relays"]))' 2>/dev/null || echo 0)"
  attested="$(curl -fsS -m 10 "http://$1:8443/admissions" 2>/dev/null \
    | python3 -c 'import json, sys; print(len(json.load(sys.stdin)))' 2>/dev/null || echo 0)"
  echo "$(( listed < attested ? listed : attested ))"
}

most_relays() {
  local host count most=0
  for host in "$@"; do
    count="$(relay_count "$host")"
    (( count <= most )) || most="$count"
  done
  echo "$most"
}

wait_for_relays() {
  waited=0
  now="$(relay_count "$1")"
  while (( now < $2 && waited < 330 )); do
    sleep 10
    waited=$((waited + 10))
    now="$(relay_count "$1")"
  done
  (( now >= $2 ))
}

TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

if [[ "$ROLLBACK" == "1" ]]; then
  echo "[1/1] ROLLBACK: restoring the binary that ran before $TAG, one host at a time…"
  echo "      An authority up to v0.12.3 does not check the token proof of a relay from v0.12.4 on: roll the relays back first. It reads no registry.json, so it lists each relay again only at its next heartbeat: one host at a time, five minutes apart."
  for host in "${HOSTS[@]}"; do
    echo "    $host"
    taken="$(https_ "$host" off)"
    [[ -z "$taken" ]] || echo "$taken"
    dtls="$(dtls_ "$host" off)"
    [[ -z "$dtls" ]] || echo "$dtls"
    logs="$(ssh_ "$host" "sudo bash -s -- revert $TAG $UNIT" < "$JOURNAL")"
    [[ -z "$logs" ]] || echo "$logs"
    limits="$(ssh_ "$host" "sudo bash -s -- revert $TAG $UNIT" < "$LIMITS")"
    [[ -z "$limits" ]] || echo "$limits"
    if ! ssh_ "$host" "sudo test -f '$BAK'"; then
      [[ -z "$taken$dtls$logs$limits" ]] || restart_authority "$host"
      echo "      no $BAK here, no binary to roll back to"
      exit 1
    fi
    ssh_ "$host" "set -e
      sudo install -m 0755 '$BAK' '$INSTALL_PATH'
      sudo systemctl restart $UNIT
      sleep 3
      systemctl is-active --quiet $UNIT && echo '      active' || { echo '      FAILED TO START:'; sudo journalctl --namespace='*' -u $UNIT -n 15 --no-pager; exit 1; }"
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

if [[ -n "$TURN_DTLS" && "$TURN_DTLS" != off ]]; then
  echo "    The call servers must already answer over DTLS with the key named: apps from 2.6 on never fall back to clear TURN."
  IFS=, read -ra offers <<<"$TURN_DTLS"
  for offer in "${offers[@]}"; do
    named="${offer#*=}"
    if [[ "$(call_server_key "${offer%=*}")" != "${named,,}" ]]; then
      echo "[!] ${offer%=*} does not answer over DTLS with that key from here (install-turn.sh not run there, UDP port closed in the cloud firewall or on the machine, or the fingerprint copied wrong): nothing has been copied or run." >&2
      exit 1
    fi
    echo "      ${offer%=*}: answers over DTLS with that key"
  done
fi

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
  HOST_DTLS[$host]="$(offers_for "$host")"
  if [[ -n "${HOST_DTLS[$host]}" && "${HOST_DTLS[$host]}" != off ]]; then
    MATCHED_DTLS+=",${HOST_DTLS[$host]}"
    ssh_ "$host" "/tmp/$BINARY_NAME-new --help | grep -q -- '--turn-dtls'" \
      || { echo "[!] the binary of $TAG has no --turn-dtls: run this again without GOTHAM_TURN_DTLS. Nothing has been installed on any host." >&2; exit 1; }
  fi
  if [[ -z "$TURN_DTLS" ]] && ssh_ "$host" "/tmp/$BINARY_NAME-new --help | grep -q -- '--turn-dtls' \
    && systemctl show -p ExecStart --value $UNIT | grep -q -- '--turn-url' \
    && [ ! -f /etc/systemd/system/$UNIT.service.d/turn-dtls.conf ]"; then
    echo "      WARNING: GOTHAM_TURN_DTLS is empty and this authority gives calls: apps from 2.6 on will not reach its call servers over DTLS."
  fi
  ssh_ "$host" "sudo bash -s -- $UNIT /tmp/$BINARY_NAME-new '${HOST_DTLS[$host]}'" <<'REMOTE' || { echo "[!] The new authority would not run as the one of $host does (see above): nothing has been installed on any host." >&2; exit 1; }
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
case "${3:-}" in
  "") ;;
  off) unset GOTHAM_TURN_DTLS ;;
  *) export GOTHAM_TURN_DTLS="$3" ;;
esac
if ! said=$(runuser -u "${runas:-root}" -- "$2" "${words[@]:1}" --check-config 2>&1); then
  printf '%s\n' "$said" | sed 's/^/      /'
  exit 1
fi
printf '%s\n' "$said" | sed 's/^/      /'
if [ "$(systemctl show -p ProtectSystem --value "$1")" = strict ]; then
  echo "      registry.json must be inside what the unit may write: $(systemctl show -p ReadWritePaths --value "$1") $(systemctl show -p StateDirectory --value "$1")"
fi
REMOTE
  if [[ "$WANT_HTTPS" == "1" ]]; then
    if ! ssh_ "$host" "/tmp/$BINARY_NAME-new --help | grep -q -- '--https-bind'"; then
      echo "      HTTPS: this binary does not have it, left off"
    elif https_ "$host" free; then
      HTTPS_HOSTS="$HTTPS_HOSTS $host"
      echo "      HTTPS: will be turned on, on TCP 443"
    else
      echo "      HTTPS stays OFF on this host until TCP 443 is free; plain HTTP is not concerned."
    fi
  fi
done
if [[ -n "$TURN_DTLS" && "$TURN_DTLS" != off ]]; then
  IFS=, read -ra offers <<<"$TURN_DTLS"
  for offer in "${offers[@]}"; do
    if [[ "$MATCHED_DTLS," != *",$offer,"* ]]; then
      echo "[!] GOTHAM_TURN_DTLS names ${offer%=*}, which the --turn-url of no authority names: nothing has been installed on any host." >&2
      exit 1
    fi
  done
fi
if [[ "$PREFLIGHT_ONLY" == "1" ]]; then
  echo "PREFLIGHT_ONLY=1: stopping here, nothing was installed."
  exit 0
fi

too_few() {
  echo "      only $now of $1 relays have announced themselves again after ${waited} s."
  echo "      Stopping here so that two authorities never miss the same relay at once."
  echo "      Run the script again once it has recovered; hosts already on $TAG are skipped."
  exit 1
}

echo "[3/4] Installing, one authority at a time, each one back to its full relay list before the next…"
full="$(most_relays "${HOSTS[@]}")"
for host in "${HOSTS[@]}"; do
  echo "    ── $host"
  turn_on=0
  case " $HTTPS_HOSTS " in
    *" $host "*) [[ "$(https_ "$host" has)" == yes ]] || turn_on=1 ;;
  esac
  same=0
  [[ "$(ssh_ "$host" "sha256sum $INSTALL_PATH | cut -d' ' -f1")" != "$SUM" ]] || same=1
  if (( same && ! turn_on )) \
    && ssh_ "$host" "test -f /etc/systemd/system/$UNIT.service.d/50-amon-journal.conf" \
    && ssh_ "$host" "sudo bash -s -- check $TAG $UNIT" < "$LIMITS" \
    && dtls_ "$host" check; then
    echo "      already on $TAG, skipped"
    wait_for_relays "$host" "$full" || too_few "$full"
    continue
  fi
  before="$(relay_count "$host")"
  echo "      lists $before relays before the restart"
  if (( ! same )); then
    ssh_ "$host" "set -e
      [ \"\$(sha256sum /tmp/$BINARY_NAME-new | cut -d' ' -f1)\" = '$SUM' ] || { echo '      the copy in /tmp changed, aborting'; exit 1; }
      sudo cp -n '$INSTALL_PATH' '$BAK' 2>/dev/null || true
      sudo install -m 0755 /tmp/$BINARY_NAME-new '$INSTALL_PATH'"
  fi
  ssh_ "$host" "rm -f /tmp/$BINARY_NAME-new"
  ssh_ "$host" "sudo bash -s -- apply $TAG $UNIT" < "$JOURNAL"
  ssh_ "$host" "sudo bash -s -- apply $TAG $UNIT" < "$LIMITS"
  dtls_ "$host" on
  if (( turn_on )) && ! https_ "$host" on; then
    echo "      HTTPS could not be set up here, plain HTTP is not concerned."
    https_ "$host" off
    turn_on=0
  fi
  if ! restart_authority "$host"; then
    if (( turn_on )); then
      https_ "$host" off
      restart_authority "$host" || { echo "      roll back with ROLLBACK=1"; exit 1; }
      turn_on=0
    else
      echo "      roll back with ROLLBACK=1"
      exit 1
    fi
  fi
  if (( turn_on )) && ! https_ "$host" up; then
    https_ "$host" off
    restart_authority "$host" || { echo "      roll back with ROLLBACK=1"; exit 1; }
  fi
  ssh_ "$host" "curl -fsS -m 5 http://127.0.0.1:8443/health >/dev/null 2>&1 && echo '      /health ok' || echo '      /health did not answer on 127.0.0.1:8443'"
  wait_for_relays "$host" "$before" || too_few "$before"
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
if [[ "$WANT_HTTPS" == "1" ]]; then
  echo
  echo "HTTPS is checked from your computer, with each public key the app pins:"
  echo "  infra/scripts/check-authorities.sh http://<host>:8443@<public key> …"
  echo "The firewall of the provider (Oracle: network security list, TCP 443) is yours to open."
fi
echo
echo "An authority up to v0.12.2 keeps its relay list in memory: after a restart it lists"
echo "only the relays that have announced themselves since, which takes up to the relays'"
echo "heartbeat (300 s by default). A later one writes the relays it lists to registry.json"
echo "(--registry-file) and takes back those seen in the last 30 minutes, so the first"
echo "restart onto it is the last to forget them. The app admits a relay that two of three"
echo "authorities list, so the loop above waits for each host to recover before"
echo "restarting the next one."
