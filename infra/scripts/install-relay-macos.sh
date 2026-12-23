#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Gotham-Commercial
# Copyright (C) 2026 0x9Angel.

set -euo pipefail

for amon_name in OPERATOR TIER ENROLL_TOKEN PORT COUNTRY AUTHORITY_URL EXTRA_AUTHORITY_URLS AUTHORITY_SET ADVERTISE_IP ADVERTISE_ADDR RENDEZVOUS QUORUM_NEEDED; do
  amon_value="$(printenv "AMON_${amon_name}" || true)"
  if [[ -n "$amon_value" ]]; then export "GOTHAM_${amon_name}=${amon_value}"; fi
done
unset amon_name amon_value

AUTHORITY_URL="${GOTHAM_AUTHORITY_URL:-http://144.24.205.188:8443}"
EXTRA_AUTHORITY_URLS="${GOTHAM_EXTRA_AUTHORITY_URLS:-http://84.235.232.196:8443 http://84.235.228.107:8443}"
TIER="${GOTHAM_TIER:-mix}"
PORT="${GOTHAM_PORT:-443}"
OPERATOR="${GOTHAM_OPERATOR:-}"
ENROLL_TOKEN="${GOTHAM_ENROLL_TOKEN:-}"
PINNED_AUTHORITIES="${GOTHAM_AUTHORITY_SET:-http://144.24.205.188:8443@09135905bd19175f9f8c41ea4ad5db3f50c2f6dd3dc5ce3ade37319f30375fb7,http://84.235.232.196:8443@2602cd15da3b8d308fdc03a2c2d2bc643619561673984a03f3f43c879a513284,http://84.235.228.107:8443@56f73eeef2d011ea3e30122e9fcd1de193c80adebea11ee9df4320624c464e47}"
REPO="0x9Angel/amon-relay"

BIN=/usr/local/bin/gotham-relay
NOTICE_DIR=/usr/local/share/doc/gotham-relay
NOTICES=(THIRD-PARTY-NOTICES.md LICENSE-AGPL.txt LICENSE)
STATE_DIR=/usr/local/var/gotham-relay
KEYFILE="$STATE_DIR/relay.key"
LOG="$STATE_DIR/relay.log"
PLIST=/Library/LaunchDaemons/org.gotham.relay.plist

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

verify_listed() {
  local dir="$1" name="$2" expected
  expected="$(awk -v a="$name" '$2 == a && NF == 2 { print $1 }' "$dir/SHA256SUMS")"
  if [[ ! "$expected" =~ ^[0-9a-f]{64}$ || "$(sha256_of "$dir/$name")" != "$expected" ]]; then
    echo "[!] $name is not the one the signed SHA256SUMS of $RELEASE_TAG lists: refusing to install the relay without it." >&2
    return 1
  fi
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

[[ "$(id -u)" -eq 0 ]] || { echo "Run with sudo: sudo bash $0"; exit 1; }
case "$TIER" in entry|mix|exit) ;; *) echo "[!] AMON_TIER must be entry|mix|exit (got '$TIER')"; exit 1;; esac
if [[ -z "$OPERATOR" ]]; then
    echo "[!] AMON_OPERATOR is required and was not set."
    echo
    echo "    Clients refuse to build a path through two relays unless they can"
    echo "    prove the relays belong to DIFFERENT operators, and a relay with no"
    echo "    operator label counts as unproven. An unlabelled relay would run,"
    echo "    report itself healthy, and never carry a single packet."
    echo
    echo "    Re-run with a public nickname, e.g.:"
    echo "      sudo AMON_OPERATOR=your-name bash $0"
    echo
    echo "    Use the SAME value on every relay you run, so the network can tell"
    echo "    your machines apart from everyone else's."
    exit 1
fi
[[ "$OPERATOR" =~ ^[A-Za-z0-9._-]{1,32}$ ]] || {
    echo "[!] AMON_OPERATOR must be 1 to 32 characters from A-Z a-z 0-9 . _ -"
    echo "    (got '$OPERATOR')"
    exit 1
}
if [[ ! "$PORT" =~ ^[1-9][0-9]{0,4}$ ]] || (( PORT > 65535 )); then
    echo "[!] AMON_PORT must be a number from 1 to 65535 (got '$PORT')"
    exit 1
fi

case "$(uname -m)" in
  arm64)  ASSET=gotham-relay-macos-aarch64 ;;
  x86_64)
    echo "[!] No Intel (x86_64) macOS build is published for the Amon network relay."
    echo "    Apple Silicon binaries do not run on Intel Macs."
    echo "    Options:"
    echo "      - run the relay on a Linux host instead (install-relay.sh), or"
    echo "      - build from source:  cargo build --release -p crypto-gotham-relay"
    exit 1
    ;;
  *) echo "[!] unsupported CPU arch: $(uname -m)"; exit 1 ;;
esac

echo "[1/5] Downloading $ASSET (latest release) and checking its signature…"
mkdir -p "$(dirname "$BIN")" "$STATE_DIR"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
base="https://github.com/$REPO/releases/latest/download"
curl -fsSL "$base/$ASSET" -o "$TMP/$ASSET" || {
    echo "[!] $base/$ASSET could not be downloaded: the latest release of $REPO has no build for this system. Nothing has been installed." >&2
    exit 1; }
for f in SHA256SUMS SHA256SUMS.sig; do
    curl -fsSL "$base/$f" -o "$TMP/$f" || {
        echo "[!] The latest release of $REPO carries no signed SHA256SUMS ($base/$f could not be downloaded): it was published before releases were signed. Nothing has been installed; run this again once a signed release is out." >&2
        exit 1; }
done
for f in "${NOTICES[@]}"; do
    curl -fsSL "$base/$f" -o "$TMP/$f" || {
        echo "[!] The latest release of $REPO carries no $f, which every release ships with the relay ($base/$f could not be downloaded). Nothing has been installed." >&2
        exit 1; }
done
verify_release "$TMP" "$ASSET" || exit 1
for f in "${NOTICES[@]}"; do
    verify_listed "$TMP" "$f" || exit 1
done
echo "    $ASSET of $RELEASE_TAG, signed by the release key"
install -m 0755 "$TMP/$ASSET" "$BIN"
install -d -m 0755 "$NOTICE_DIR"
for f in "${NOTICES[@]}"; do
    install -m 0644 "$TMP/$f" "$NOTICE_DIR/$f"
done

echo "[2/5] Generating relay identity (if absent)…"
[[ -f "$KEYFILE" ]] || "$BIN" keygen --key-file "$KEYFILE"
chmod 600 "$KEYFILE"
PUBKEY="$("$BIN" pubkey --key-file "$KEYFILE")"

PUB_IP="$(curl -fsSL --max-time 8 https://api.ipify.org || true)"
MODE="direct"
case "${GOTHAM_RENDEZVOUS:-auto}" in
  on|1|true)   MODE="rendezvous" ;;
  off|0|false) MODE="direct" ;;
  *) if [[ -n "${GOTHAM_ADVERTISE_IP:-}" ]]; then MODE="direct"
     elif [[ -n "$PUB_IP" ]] && ifconfig 2>/dev/null | grep -qw "$PUB_IP"; then MODE="direct"
     else MODE="rendezvous"; fi ;;
esac

pick_rendezvous() {
    local out spec re='^([0-9a-fA-F]{64}) ([][0-9A-Fa-f.:]{7,64})$'
    local args=()
    R_KEM=""; R_ADDR=""
    for spec in ${PINNED_AUTHORITIES//,/ }; do
        args+=(--authority "$spec")
    done
    out="$("$BIN" rendezvous-point "${args[@]}" --quorum "${GOTHAM_QUORUM_NEEDED:-2}" 2>/dev/null)" || return 1
    [[ "$out" =~ $re ]] || return 1
    R_KEM="${BASH_REMATCH[1]}"
    R_ADDR="${BASH_REMATCH[2]}"
}

if [[ "$MODE" == "rendezvous" ]]; then
    echo "    No reachable public address — enrolling via a RENDEZVOUS point (RFC B3, works behind CGNAT/4G-5G)."
    if ! pick_rendezvous; then
        echo "[!] No rendezvous point is available that the pinned authorities sign and list."
        echo "    An operator must run a public relay with --rendezvous-capable, or set"
        echo "    AMON_ADVERTISE_IP=<reachable.ip> if you CAN port-forward UDP $PORT."
        echo "    (On your own authorities, set AMON_AUTHORITY_SET=URL@KEY,URL@KEY,… to their keys.)"
        exit 1
    fi
    echo "    Rendezvous relay: $R_ADDR"
    ADVERTISE_XML="    <string>--rendezvous-key</string><string>$R_KEM</string><string>--rendezvous-addr</string><string>$R_ADDR</string>"
    ADVERTISE_MSG="via rendezvous $R_ADDR (CGNAT/B3)"
elif [[ -n "${GOTHAM_ADVERTISE_IP:-}" ]]; then
    ADVERTISE_XML="    <string>--advertise-addr</string><string>${GOTHAM_ADVERTISE_IP}:$PORT</string>"
    ADVERTISE_MSG="${GOTHAM_ADVERTISE_IP}:$PORT (manual)"
else
    ADVERTISE_XML=""
    ADVERTISE_MSG="auto (UPnP-IGD)"
fi
if [[ -n "$ENROLL_TOKEN" ]]; then
    TOKEN_ENV_XML="  <key>EnvironmentVariables</key><dict>
    <key>GOTHAM_ENROLL_TOKEN</key><string>$ENROLL_TOKEN</string>
  </dict>"
    PLIST_MODE=600
else
    TOKEN_ENV_XML=""
    PLIST_MODE=644
fi

AUTHORITIES_XML=""
for u in $EXTRA_AUTHORITY_URLS; do
    AUTHORITIES_XML+="    <string>--extra-authority-url</string><string>$u</string>"$'\n'
done

echo "[3/5] Installing launchd LaunchDaemon…"
cat > "$PLIST" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>org.gotham.relay</string>
  <key>ProgramArguments</key><array>
    <string>$BIN</string><string>run</string>
    <string>--key-file</string><string>$KEYFILE</string>
    <string>--listen-host</string><string>0.0.0.0</string>
    <string>--listen-port</string><string>$PORT</string>
    <string>--authority-url</string><string>$AUTHORITY_URL</string>
${AUTHORITIES_XML}    <string>--operator</string><string>$OPERATOR</string>
$ADVERTISE_XML
    <string>--tier</string><string>$TIER</string>
    <string>--heartbeat-secs</string><string>60</string>
    <string>--replay-cache-path</string><string>$STATE_DIR/replay.bin</string>
    <string>--strict-header-v3</string>
  </array>
$TOKEN_ENV_XML
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>$LOG</string>
  <key>StandardErrorPath</key><string>$LOG</string>
</dict></plist>
PLIST
chmod "$PLIST_MODE" "$PLIST"; chown root:wheel "$PLIST"

echo "[4/5] Loading service…"
launchctl bootout system "$PLIST" 2>/dev/null || true
launchctl bootstrap system "$PLIST"
launchctl enable system/org.gotham.relay

echo "[5/5] Waiting for the authorities to accept enrollment…"
QUORUM_NEEDED="${GOTHAM_QUORUM_NEEDED:-2}"
ALL_AUTHORITIES="$AUTHORITY_URL $EXTRA_AUTHORITY_URLS"

count_attestations() {
    local n=0
    for a in $ALL_AUTHORITIES; do
        local d
        d="$(curl -fsSL --max-time 8 "$a/directory" 2>/dev/null || true)"
        printf '%s' "$d" | grep -qi "$PUBKEY" && n=$((n + 1))
    done
    printf '%s' "$n"
}

ENROLLED=0
SEEN_BY=0
for _ in $(seq 1 20); do
    sleep 5
    SEEN_BY="$(count_attestations)"
    if [[ "$SEEN_BY" -ge "$QUORUM_NEEDED" ]]; then ENROLLED=1; break; fi
done

echo
echo "============================================================"
if [[ "$ENROLLED" -eq 1 ]]; then
    echo " Amon network relay is LIVE and ENROLLED ($SEEN_BY authorities attest it)"
else
    echo " Amon network relay installed - NOT usable by clients yet"
    echo " Attested by $SEEN_BY of the $QUORUM_NEEDED authorities required."
    if [[ "$SEEN_BY" -gt 0 ]]; then
        echo " It IS running and one authority sees it, but clients need a quorum,"
        echo " so no traffic is routed through it until the others accept it."
    elif [[ "$MODE" == "direct" ]]; then
        echo " Most common cause: UDP port $PORT is not reachable from the internet"
        echo " (no router port-forward, or CGNAT). If you are behind CGNAT or on"
        echo " 4G-5G, re-run with AMON_RENDEZVOUS=on to enrol via a rendezvous"
        echo " point instead."
    else
        echo " In rendezvous mode: check the rendezvous relay ${R_ADDR:-?} is up and"
        echo " that outbound UDP to it is not blocked."
    fi
fi
echo "============================================================"
echo " Public key : $PUBKEY"
echo " Advertised : $ADVERTISE_MSG   (tier: $TIER, port $PORT/udp)"
echo " Authority  : $AUTHORITY_URL"
echo " Also enrolled with: $EXTRA_AUTHORITY_URLS"
echo " Operator   : $OPERATOR   (a relay without a label is never routed)"
echo " Live logs  : tail -F $LOG"
echo " Uninstall  : curl -fsSL https://raw.githubusercontent.com/$REPO/main/infra/scripts/uninstall-relay-macos.sh | sudo bash"
echo
echo " Keep this Mac awake on power so the relay stays online:"
echo "   sudo pmset -c sleep 0 disablesleep 1"
echo "============================================================"
