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
COUNTRY="${GOTHAM_COUNTRY:-}"
OPERATOR="${GOTHAM_OPERATOR:-}"
ENROLL_TOKEN="${GOTHAM_ENROLL_TOKEN:-}"
PINNED_AUTHORITIES="${GOTHAM_AUTHORITY_SET:-http://144.24.205.188:8443@09135905bd19175f9f8c41ea4ad5db3f50c2f6dd3dc5ce3ade37319f30375fb7,http://84.235.232.196:8443@2602cd15da3b8d308fdc03a2c2d2bc643619561673984a03f3f43c879a513284,http://84.235.228.107:8443@56f73eeef2d011ea3e30122e9fcd1de193c80adebea11ee9df4320624c464e47}"

REPO="0x9Angel/amon-relay"
case "$(uname -m)" in
  x86_64|amd64)  ASSET="gotham-relay-linux-x86_64" ;;
  aarch64|arm64) ASSET="gotham-relay-linux-aarch64" ;;
  *) echo "[!] unsupported CPU arch: $(uname -m). Build from source (see docs/gotham/README.md)."; exit 1 ;;
esac
INSTALL_DIR=/opt/gotham
BIN="$INSTALL_DIR/bin/gotham-relay"
NOTICE_DIR="$INSTALL_DIR/share"
NOTICES=(THIRD-PARTY-NOTICES.md LICENSE-AGPL.txt LICENSE)
STATE_DIR="$INSTALL_DIR/state"
KEYFILE="$STATE_DIR/relay.key"
ENVFILE=/etc/gotham/relay.env
LOG_DIR=/var/log/gotham
RELAY_USER=gotham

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

write_unit() {
  cat > "$1" <<'UNIT'
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Gotham-Commercial
# Copyright (C) 2026 0x9Angel.

[Unit]
Description=Amon network relay (Amon Messenger project)
Documentation=https://github.com/0x9Angel/amon-relay#readme
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=gotham
Group=gotham
WorkingDirectory=/opt/gotham
EnvironmentFile=/etc/gotham/relay.env
ExecStart=/opt/gotham/bin/gotham-relay run \
    --key-file /opt/gotham/state/relay.key \
    --listen-port ${GOTHAM_PORT} \
    --authority-url ${GOTHAM_AUTHORITY_URL} \
    --advertise-addr ${GOTHAM_ADVERTISE_ADDR} \
    --tier ${GOTHAM_TIER} \
    --replay-size 1000000 \
    --replay-ttl-secs 86400 \
    --strict-header-v3 \
    --replay-cache-path /opt/gotham/state/replay.bin \
    $GOTHAM_EXTRA_ARGS
Restart=always
RestartSec=5
StartLimitInterval=200
StartLimitBurst=5

NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
ProtectClock=yes
PrivateTmp=yes
PrivateDevices=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
ReadWritePaths=/opt/gotham/state /var/log/gotham
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6

LimitNOFILE=65536
TasksMax=4096

Environment="RUST_LOG=info,crypto_gotham_relay=info"
StandardOutput=append:/var/log/gotham/relay.log
StandardError=append:/var/log/gotham/relay.err

[Install]
WantedBy=multi-user.target
UNIT
}

write_logrotate() {
  cat > "$1" <<'LOGROTATE'
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Gotham-Commercial
# Copyright (C) 2026 0x9Angel.

/var/log/gotham/relay.log {
    daily
    rotate 7
    maxsize 50M
    compress
    delaycompress
    missingok
    notifempty
    copytruncate
    su root gotham-relay
}
LOGROTATE
}

open_relay_port() {
    if command -v ufw &>/dev/null; then
        ufw allow "$PORT"/udp comment 'Gotham QUIC relay' >/dev/null 2>&1 || true
        if ! grep -q '^Status: active' <<<"$(ufw status 2>/dev/null)"; then
            echo "    ufw is installed but off: it now has a rule for UDP $PORT, and it stays off."
        fi
    elif command -v firewall-cmd &>/dev/null; then
        firewall-cmd --permanent --add-port="$PORT"/udp >/dev/null 2>&1 || true
        firewall-cmd --reload >/dev/null 2>&1 || true
    else
        echo "    (no ufw/firewalld detected — make sure UDP $PORT is open in your firewall)"
    fi
}

[[ "$(id -u)" -eq 0 ]] || { echo "Run as root: sudo bash $0"; exit 1; }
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
echo "[1/7] Installing dependencies..."
if command -v apt-get &>/dev/null; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -qq -y --no-install-recommends curl ca-certificates libcap2-bin openssh-client
elif command -v pacman &>/dev/null; then
    pacman -Sy --needed --noconfirm curl ca-certificates libcap openssh >/dev/null
elif command -v dnf &>/dev/null; then
    dnf install -y -q curl ca-certificates libcap openssh-clients >/dev/null
elif command -v zypper &>/dev/null; then
    zypper --non-interactive install -y curl ca-certificates libcap-progs openssh-clients >/dev/null
else
    echo "[!] No supported package manager (apt/pacman/dnf/zypper). Install curl, libcap"
    echo "    and ssh-keygen manually, then re-run. (systemd is required for the service.)"
    exit 1
fi

echo "[2/7] Creating $RELAY_USER system user..."
id "$RELAY_USER" &>/dev/null || useradd --system --no-create-home --shell /usr/sbin/nologin "$RELAY_USER"

echo "[3/7] Downloading $ASSET (latest release) and checking its signature..."
mkdir -p "$INSTALL_DIR/bin" "$STATE_DIR" "$(dirname "$ENVFILE")" "$LOG_DIR"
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
install -m 0755 -o root -g root "$TMP/$ASSET" "$BIN"
install -d -m 0755 -o root -g root "$NOTICE_DIR"
for f in "${NOTICES[@]}"; do
    install -m 0644 -o root -g root "$TMP/$f" "$NOTICE_DIR/$f"
done
if [[ "$PORT" -lt 1024 ]]; then setcap 'cap_net_bind_service=+ep' "$BIN"; fi

echo "[4/7] Generating relay identity (if absent)..."
chown -R "$RELAY_USER:$RELAY_USER" "$STATE_DIR" "$LOG_DIR"
[[ -f "$KEYFILE" ]] || sudo -u "$RELAY_USER" "$BIN" keygen --key-file "$KEYFILE"
PUBKEY="$(sudo -u "$RELAY_USER" "$BIN" pubkey --key-file "$KEYFILE")"

echo "[5/7] Determining reachability (direct vs rendezvous)..."
ADVERTISE_IP="${GOTHAM_ADVERTISE_IP:-$(curl -fsSL --max-time 8 https://api.ipify.org || true)}"

EXTRA=""
[[ -n "$COUNTRY"  ]] && EXTRA+=" --country $COUNTRY"
EXTRA+=" --operator $OPERATOR"
for u in $EXTRA_AUTHORITY_URLS; do
  EXTRA+=" --extra-authority-url $u"
done

MODE="direct"
case "${GOTHAM_RENDEZVOUS:-auto}" in
  on|1|true)   MODE="rendezvous" ;;
  off|0|false) MODE="direct" ;;
  *)
    if [[ -n "${GOTHAM_ADVERTISE_IP:-}" ]]; then
        MODE="direct"
    elif [[ -n "$ADVERTISE_IP" ]] && { ip -o addr show 2>/dev/null || ifconfig 2>/dev/null; } | grep -qw "$ADVERTISE_IP"; then
        MODE="direct"
    else
        MODE="rendezvous"
    fi ;;
esac

pick_rendezvous() {
    local out spec re='^([0-9a-fA-F]{64}) ([][0-9A-Fa-f.:]{7,64})$'
    local args=()
    R_KEM=""; R_ADDR=""
    for spec in ${PINNED_AUTHORITIES//,/ }; do
        args+=(--authority "$spec")
    done
    out="$(sudo -u "$RELAY_USER" "$BIN" rendezvous-point "${args[@]}" --quorum "${GOTHAM_QUORUM_NEEDED:-2}" 2>/dev/null)" || return 1
    [[ "$out" =~ $re ]] || return 1
    R_KEM="${BASH_REMATCH[1]}"
    R_ADDR="${BASH_REMATCH[2]}"
}

if [[ "$MODE" == "rendezvous" ]]; then
    echo "    No reachable public address — enrolling via a RENDEZVOUS point"
    echo "    (RFC B3: works behind CGNAT / mobile 4G-5G / broken UPnP, no port-forward)."
    if ! pick_rendezvous; then
        echo "[!] No rendezvous point is available that the pinned authorities sign and list."
        echo "    An operator must run a public relay with --rendezvous-capable, OR"
        echo "    set AMON_ADVERTISE_IP=<reachable.ip> if you CAN port-forward UDP $PORT."
        echo "    (On your own authorities, set AMON_AUTHORITY_SET=URL@KEY,URL@KEY,… to their keys.)"
        exit 1
    fi
    echo "    Rendezvous relay: $R_ADDR"
    EXTRA+=" --rendezvous-key $R_KEM --rendezvous-addr $R_ADDR"
    ADVERTISE_ADDR="${ADVERTISE_IP:-127.0.0.1}:$PORT"
else
    [[ -n "$ADVERTISE_IP" ]] || { echo "[!] Could not auto-detect a public IP. Re-run with AMON_ADVERTISE_IP=<your.public.ip>, or AMON_RENDEZVOUS=on to use a rendezvous point."; exit 1; }
    echo "    Directly reachable — advertising $ADVERTISE_IP:$PORT/udp."
    ADVERTISE_ADDR="$ADVERTISE_IP:$PORT"
fi

cat > "$ENVFILE" <<EOF
GOTHAM_ENROLL_TOKEN=$ENROLL_TOKEN
GOTHAM_AUTHORITY_URL=$AUTHORITY_URL
GOTHAM_ADVERTISE_ADDR=$ADVERTISE_ADDR
GOTHAM_PORT=$PORT
GOTHAM_TIER=$TIER
GOTHAM_EXTRA_ARGS=$EXTRA
EOF
chown root:"$RELAY_USER" "$ENVFILE"
chmod 0640 "$ENVFILE"

echo "[6/7] Installing systemd unit + firewall..."
write_unit /etc/systemd/system/crypto-gotham-relay.service
chmod 0644 /etc/systemd/system/crypto-gotham-relay.service
if [[ "$MODE" == "direct" ]]; then
    open_relay_port
else
    echo "    Rendezvous mode: outbound-only, no inbound firewall rule needed."
fi
if [[ -d /etc/logrotate.d ]]; then
    write_logrotate /etc/logrotate.d/gotham-relay
    chmod 0644 /etc/logrotate.d/gotham-relay
else
    echo "    (no /etc/logrotate.d here: rotate $LOG_DIR/relay.log yourself)"
fi

LOG_FROM=0
[[ -f "$LOG_DIR/relay.log" ]] && LOG_FROM="$(wc -c < "$LOG_DIR/relay.log" | tr -d ' ')"
systemctl daemon-reload
systemctl enable --now crypto-gotham-relay.service

echo "[7/7] Waiting for the authority to accept enrollment..."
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

log_shows_refusal() {
    local recent
    recent="$(tail -c +"$((LOG_FROM + 1))" "$LOG_DIR/relay.log" 2>/dev/null || true)"
    grep -qi "invalid possession proof\|401 Unauthorized\|rejected: missing" <<<"$recent"
}

log_shows_busy() {
    local recent
    recent="$(tail -c +"$((LOG_FROM + 1))" "$LOG_DIR/relay.log" 2>/dev/null || true)"
    grep -qi "503 Service Unavailable\|429 Too Many Requests\|probe capacity reached" <<<"$recent"
}

may_switch_to_rendezvous() {
    [[ "$ENROLLED" -eq 0 && "$REFUSED" -eq 0 && "$BUSY" -eq 0 && "$MODE" == "direct" && "${GOTHAM_RENDEZVOUS:-auto}" != "off" ]]
}

authority_reads_proof() {
    local answer
    answer="$(curl -sS -m 10 -H 'content-type: application/json' \
        -H 'Authorization: Gotham-Enroll-MAC -' \
        -d '{"version":1,"kem_pubkey_hex":"00","addr":"192.0.2.1:9","tier":"mix","seq":0}' \
        "${1%/}/enroll" 2>&1 || true)"
    [[ "$answer" == "malformed enrollment proof" ]]
}

explain_refusal() {
    local behind=0 a
    for a in $ALL_AUTHORITIES; do
        if ! authority_reads_proof "$a"; then
            echo "    $a does not check the token proof of this release yet: it is not updated."
            behind=1
        fi
    done
    if [[ "$behind" -eq 1 ]]; then
        echo "    Nothing is wrong with your connection, and the mode stays as it is. The relay asks"
        echo "    again by itself and is enrolled once those authorities are updated; or run this"
        echo "    installer again later."
    else
        echo "    Every authority reads the proof, so the enrollment token is missing or wrong."
        echo "    Ask the network operator for it, then run:"
        echo "      sudo AMON_ENROLL_TOKEN=<token> AMON_OPERATOR=$OPERATOR bash $0"
    fi
}

ENROLLED=0
REFUSED=0
BUSY=0
SEEN_BY=0
for _ in $(seq 1 20); do
    sleep 5
    SEEN_BY="$(count_attestations)"
    if [[ "$SEEN_BY" -ge "$QUORUM_NEEDED" ]]; then ENROLLED=1; break; fi
    if log_shows_refusal; then
        REFUSED=1
        echo "    Authority refused this relay outright — see the cause below."
        break
    fi
    if [[ "$BUSY" -eq 0 ]] && log_shows_busy; then
        BUSY=1
        echo "    An authority is busy (HTTP 503 or 429): the relay keeps asking by itself."
    fi
done

if may_switch_to_rendezvous; then
    echo
    echo "[!] No authority could reach UDP $PORT on $ADVERTISE_IP."
    echo "    Switching to the rendezvous transport — no port-forward needed."
    if pick_rendezvous; then
        echo "    Rendezvous relay: $R_ADDR"
        MODE="rendezvous"
        EXTRA+=" --rendezvous-key $R_KEM --rendezvous-addr $R_ADDR"
        sed -i "s|^GOTHAM_EXTRA_ARGS=.*|GOTHAM_EXTRA_ARGS=$EXTRA|" "$ENVFILE"
        systemctl restart crypto-gotham-relay.service
        echo "    Re-enrolling…"
        for _ in $(seq 1 20); do
            sleep 5
            SEEN_BY="$(count_attestations)"
            if [[ "$SEEN_BY" -ge "$QUORUM_NEEDED" ]]; then ENROLLED=1; break; fi
        done
    else
        echo "    …but no rendezvous point is available right now, so this relay"
        echo "    cannot join until one comes back. Nothing else to do on your side."
    fi
fi

echo
echo "============================================================"
if [[ "$ENROLLED" -eq 1 ]]; then
    echo " Amon network relay is LIVE and ENROLLED ($SEEN_BY/$QUORUM_NEEDED authorities)"
else
    echo " Amon network relay installed — NOT usable by clients yet"
    echo " Attested by $SEEN_BY of the $QUORUM_NEEDED authorities required."
    if [[ "$SEEN_BY" -gt 0 ]]; then
        echo " It IS running and one authority sees it, but clients need a quorum,"
        echo " so no traffic will be routed through it until the others accept it."
    fi
    if [[ "$REFUSED" -eq 1 ]]; then
        echo " An authority refused this relay (HTTP 401): that is the enrollment token or an"
        echo " authority that is not updated yet, not your network, and the mode is unchanged."
        explain_refusal
    elif [[ "$BUSY" -eq 1 ]]; then
        echo " The authorities were busy (HTTP 503 or 429), which says nothing about your"
        echo " network, and the mode is unchanged. The relay keeps asking by itself and is"
        echo " enrolled once they have room; or run this installer again later."
    elif [[ "$MODE" == "direct" ]]; then
        echo " Most common cause: UDP port $PORT is not reachable from the internet"
        echo " (router port-forward missing, or CGNAT). The authority must reach"
        echo " $ADVERTISE_ADDR/udp. If you are behind CGNAT / 4G-5G, re-run with"
        echo " AMON_RENDEZVOUS=on to enrol via a rendezvous point instead."
    else
        echo " In rendezvous mode: check the rendezvous relay ${R_ADDR:-?} is up and"
        echo " that outbound UDP to it is not blocked. Logs: tail -F $LOG_DIR/relay.log"
    fi
fi
echo "============================================================"
echo " Public key : $PUBKEY"
if [[ "$MODE" == "direct" ]]; then
    echo " Advertised : $ADVERTISE_ADDR/udp   (tier: $TIER, direct)"
else
    echo " Reachable  : via rendezvous ${R_ADDR:-?}   (tier: $TIER, CGNAT/B3)"
fi
echo " Authority  : $AUTHORITY_URL"
echo " Also enrolled with: $EXTRA_AUTHORITY_URLS"
echo " Operator   : $OPERATOR   (a relay without a label is never routed)"
echo "------------------------------------------------------------"
echo " Check this relay at any time — it answers in plain language:"
echo "   sudo $BIN doctor --key-file $KEYFILE"
echo
echo " The relay also checks itself every 5 minutes and logs a warning if the"
echo " network stops using it, so a relay that breaks later does not go unnoticed:"
echo "   journalctl -u crypto-gotham-relay -f | grep SELF-CHECK"
echo
echo " Live logs  : tail -F $LOG_DIR/relay.log"
echo " Status     : systemctl status crypto-gotham-relay.service"
echo " Restart    : sudo systemctl restart crypto-gotham-relay.service"
echo " Uninstall  : curl -fsSL https://raw.githubusercontent.com/$REPO/main/infra/scripts/uninstall-relay.sh | sudo bash"
echo "============================================================"
