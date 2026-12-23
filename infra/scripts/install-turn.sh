#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Gotham-Commercial
# Copyright (C) 2026 0x9Angel.

set -euo pipefail

PRINT_ONLY=0
case "${1:-}" in
  --print-config) PRINT_ONLY=1 ;;
  "") ;;
  *) echo "usage: $0 [--print-config]" >&2; exit 2 ;;
esac

if [[ "${PRINT_ONLY}" -eq 0 && "${EUID}" -ne 0 ]]; then
  echo "error: run as root (sudo), or pass --print-config to see the configuration." >&2
  exit 1
fi

CONF="${TURN_CONF:-/etc/turnserver.conf}"
EXTERNAL_IP="${TURN_EXTERNAL_IP:-$(curl -fsS https://api.ipify.org 2>/dev/null || true)}"
REALM="${TURN_REALM:-${EXTERNAL_IP:-gotham.local}}"
SECRET_FILE="${SECRET_FILE:-/etc/gotham-turn/secret}"
TLS_CERT="${TLS_CERT:-}"
TLS_KEY="${TLS_KEY:-}"
DTLS_PORT=5349
DTLS_CERT="${TURN_DTLS_CERT:-/etc/gotham-turn/dtls-cert.pem}"
DTLS_KEY="${TURN_DTLS_KEY:-/etc/gotham-turn/dtls-key.pem}"
USER_QUOTA="${TURN_USER_QUOTA:-6}"
MAX_LIFETIME="${TURN_MAX_ALLOCATE_LIFETIME:-600}"
QUOTAS_PER_NETWORK="${TURN_QUOTAS_PER_NETWORK:-8}"
MIN_NETWORKS_TO_FILL=100
PEER_ALLOW="${TURN_PEER_ALLOW:-}"
ALERT_PERCENT="${TURN_ALERT_PERCENT:-50}"

if [[ -e "${CONF}" && ! -r "${CONF}" ]]; then
  echo "error: ${CONF} exists but cannot be read; its relay port range must be kept so the firewall still matches. Run as root." >&2
  exit 1
fi

existing_port() {
  [[ -e "${CONF}" ]] || return 0
  sed -n "s/^$1=\([0-9][0-9]*\)$/\1/p" "${CONF}" | head -1
}

MIN_PORT="${MIN_PORT:-$(existing_port min-port)}"
MAX_PORT="${MAX_PORT:-$(existing_port max-port)}"
MIN_PORT="${MIN_PORT:-49152}"
MAX_PORT="${MAX_PORT:-65535}"

is_uint() { [[ "$1" =~ ^[0-9]{1,5}$ ]]; }

if ! is_uint "${MIN_PORT}" || ! is_uint "${MAX_PORT}" \
   || (( MIN_PORT < 1024 || MAX_PORT > 65535 || MIN_PORT >= MAX_PORT )); then
  echo "error: MIN_PORT/MAX_PORT must satisfy 1024 <= MIN_PORT < MAX_PORT <= 65535 (got ${MIN_PORT}-${MAX_PORT})." >&2
  exit 1
fi
if ! is_uint "${USER_QUOTA}" || (( USER_QUOTA < 1 || USER_QUOTA > 64 )); then
  echo "error: TURN_USER_QUOTA must be between 1 and 64 (got ${USER_QUOTA})." >&2
  exit 1
fi
if ! is_uint "${MAX_LIFETIME}" || (( MAX_LIFETIME < 60 || MAX_LIFETIME > 3600 )); then
  echo "error: TURN_MAX_ALLOCATE_LIFETIME must be between 60 and 3600 seconds (got ${MAX_LIFETIME})." >&2
  exit 1
fi
if ! is_uint "${ALERT_PERCENT}" || (( ALERT_PERCENT < 1 || ALERT_PERCENT > 100 )); then
  echo "error: TURN_ALERT_PERCENT must be between 1 and 100 (got ${ALERT_PERCENT})." >&2
  exit 1
fi
if ! is_uint "${QUOTAS_PER_NETWORK}" || (( QUOTAS_PER_NETWORK < 1 || QUOTAS_PER_NETWORK > 1024 )); then
  echo "error: TURN_QUOTAS_PER_NETWORK must be between 1 and 1024, the authority's --turn-quotas-per-network (got ${QUOTAS_PER_NETWORK})." >&2
  exit 1
fi

RELAY_PORTS=$(( MAX_PORT - MIN_PORT + 1 ))
TOTAL_QUOTA=$(( RELAY_PORTS - RELAY_PORTS / 20 - 1 ))
if [[ -n "${TURN_TOTAL_QUOTA:-}" ]]; then
  if ! is_uint "${TURN_TOTAL_QUOTA}" || (( TURN_TOTAL_QUOTA < 1 || TURN_TOTAL_QUOTA >= RELAY_PORTS )); then
    echo "error: TURN_TOTAL_QUOTA must be at least 1 and below the ${RELAY_PORTS} relay ports (got ${TURN_TOTAL_QUOTA})." >&2
    exit 1
  fi
  TOTAL_QUOTA="${TURN_TOTAL_QUOTA}"
fi

PER_NETWORK=$(( QUOTAS_PER_NETWORK * USER_QUOTA ))
NETWORKS_TO_FILL=$(( (TOTAL_QUOTA + PER_NETWORK - 1) / PER_NETWORK ))
if (( NETWORKS_TO_FILL < MIN_NETWORKS_TO_FILL )); then
  SEVERITY="error"
  [[ "${TURN_ALLOW_SMALL_RANGE:-}" == "1" ]] && SEVERITY="warning"
  cat >&2 <<EOF
${SEVERITY}: /turn is unauthenticated and bounded per client network only: anyone
gets a credential, and one network (an IPv4 /24 or an IPv6 /48) holds up to
${QUOTAS_PER_NETWORK} x ${USER_QUOTA} = ${PER_NETWORK} allocations here. total-quota ${TOTAL_QUOTA}, from the relay range
${MIN_PORT}-${MAX_PORT} (${RELAY_PORTS} ports), is filled from ${NETWORKS_TO_FILL} network(s), and then every
relay-only call fails. Widen the range so that it takes at least ${MIN_NETWORKS_TO_FILL}:
  1. in the cloud firewall (security list or security group), allow inbound
     UDP 49152-65535 from anywhere;
  2. on this host: sudo ufw allow 49152:65535/udp
     (no ufw: sudo iptables -I INPUT -p udp --dport 49152:65535 -j ACCEPT,
     then save the rules, e.g. sudo netfilter-persistent save);
  3. re-run: sudo MIN_PORT=49152 MAX_PORT=65535 $0
The new range holds the old one, so calls keep working during the change.
To install this range anyway, set TURN_ALLOW_SMALL_RANGE=1.
EOF
  [[ "${SEVERITY}" == "warning" ]] || exit 1
fi

PEERS=()
for peer in ${PEER_ALLOW}; do
  if [[ "${peer}" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ || "${peer}" =~ ^[0-9A-Fa-f:]*:[0-9A-Fa-f:]*$ ]]; then
    PEERS+=("${peer}")
  else
    echo "error: TURN_PEER_ALLOW holds '${peer}', which is not an IP address." >&2
    exit 1
  fi
done

if [[ -z "${EXTERNAL_IP}" ]]; then
  echo "error: could not auto-detect the public IP; set TURN_EXTERNAL_IP." >&2
  exit 1
fi

if [[ "${#PEERS[@]}" -eq 0 && "${TURN_ALLOW_ANY_PEER:-}" != "1" ]]; then
  cat >&2 <<EOF
error: TURN_PEER_ALLOW is not set. /turn gives a credential to anyone who asks,
and with it this host relays UDP to any public address, under its own address.
A relay-only call only ever relays to another TURN server, so list every TURN
server the authority hands out, this one included:
  sudo TURN_PEER_ALLOW="${EXTERNAL_IP} <other TURN server IPs>" $0
To relay to any public address anyway (calls that are not relay-only, or TURN
servers you do not run), set TURN_ALLOW_ANY_PEER=1.
EOF
  exit 1
fi

if [[ -n "${TLS_CERT}" && -z "${TLS_KEY}" ]] || [[ -z "${TLS_CERT}" && -n "${TLS_KEY}" ]]; then
  echo "error: set both TLS_CERT and TLS_KEY, or neither." >&2
  exit 1
fi

if [[ -n "${TLS_CERT}" ]]; then
  TURN_URL="turns:${REALM}:${DTLS_PORT}"
  TURN_HOST="${REALM}"
  DTLS_CERT="${TLS_CERT}"
  DTLS_KEY="${TLS_KEY}"
else
  TURN_URL="turn:${EXTERNAL_IP}:3478"
  TURN_HOST="${EXTERNAL_IP}"
fi

key_fingerprint() {
  if [[ ! -r "${DTLS_CERT}" ]] || ! command -v openssl >/dev/null 2>&1; then
    printf '<SHA-256 of the public key of %s>' "${DTLS_CERT}"
    return 0
  fi
  openssl x509 -in "${DTLS_CERT}" -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1
}

authority_flags() {
  cat <<EOF
 Point the directory authority at it (the authority mints expiring
 credentials so the app never holds a password):

   gotham-directory-authority \\
     --authority-key <...> --listen 0.0.0.0:8443 \\
     --turn-url ${TURN_URL} \\
     --turn-secret-file ${SECRET_FILE} \\
     --turn-quotas-per-network ${QUOTAS_PER_NETWORK} \\
     --turn-dtls ${TURN_HOST}:${DTLS_PORT}=$(key_fingerprint)

 With upgrade-authority.sh, give the same value in GOTHAM_TURN_DTLS, one
 space between two call servers.

 --turn-dtls makes apps from 2.6 on reach this server over DTLS only, on
 ${DTLS_PORT}/udp, with the key above pinned. Open ${DTLS_PORT}/udp in the cloud firewall
 and check it BEFORE adding the flag: those apps never fall back to clear TURN,
 so their calls fail while the port is closed. Older apps keep using 3478/udp.
 A new key (a replaced certificate) needs the new fingerprint on the authority.

 /turn is unauthenticated: the authority gives a credential to anyone who
 asks, bounded per client network (an IPv4 /24 or an IPv6 /48) only. One
 network holds at most --turn-quotas-per-network (${QUOTAS_PER_NETWORK}) x user-quota (${USER_QUOTA})
 = ${PER_NETWORK} allocations here, so this server is filled from ${NETWORKS_TO_FILL} network(s).
 Keep the authority's --turn-quotas-per-network equal to TURN_QUOTAS_PER_NETWORK.

 This is mitigated, not closed. An attacker with hundreds of networks, rented
 addresses spread over distinct /24s or IPv6 /48s, asks once from each and
 fills this server: every relay-only call fails until they stop, and the
 authority cannot tell them from users, because every online app asks every
 10 minutes. Binding /turn to an anonymous token and serving it over TLS or the
 mixnet need a protocol change, an open item of the 2.5.0 design.
 The signal that works is this server's own allocation count.
 check-turn-allocations reads it every minute (gotham-turn-allocations.timer)
 and fails above ${ALERT_PERCENT}% of total-quota: systemctl --failed lists it, and
 journalctl -u gotham-turn-allocations.service says how many are in use.
EOF
}

detect_local_ip() {
  local ip
  ip="$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -1)"
  [[ -n "${ip}" ]] || ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
  printf '%s' "${ip}"
}
LOCAL_IP="${GOTHAM_LOCAL_IP:-$(detect_local_ip)}"
if [[ -z "${LOCAL_IP}" ]]; then
  echo "[!] Could not determine this host's own IP address."
  echo "    Set it explicitly:  GOTHAM_LOCAL_IP=<address> $0 ..."
  exit 1
fi

write_config() {
  local secret="$1"
  echo "listening-port=3478"
  echo "listening-ip=0.0.0.0"
  echo "relay-ip=${LOCAL_IP}"
  if [[ "${LOCAL_IP}" == "${EXTERNAL_IP}" ]]; then
    echo "external-ip=${EXTERNAL_IP}"
  else
    echo "external-ip=${EXTERNAL_IP}/${LOCAL_IP}"
  fi
  echo "realm=${REALM}"
  echo "server-name=${REALM}"
  echo "use-auth-secret"
  echo "static-auth-secret=${secret}"
  echo "min-port=${MIN_PORT}"
  echo "max-port=${MAX_PORT}"
  echo "total-quota=${TOTAL_QUOTA}"
  echo "user-quota=${USER_QUOTA}"
  echo "max-allocate-lifetime=${MAX_LIFETIME}"
  echo "max-bps=256000"
  echo "stale-nonce=600"
  echo "no-tcp-relay"
  echo "no-multicast-peers"
  local range
  for range in \
    0.0.0.0-0.255.255.255 \
    10.0.0.0-10.255.255.255 \
    100.64.0.0-100.127.255.255 \
    127.0.0.0-127.255.255.255 \
    169.254.0.0-169.254.255.255 \
    172.16.0.0-172.31.255.255 \
    192.0.0.0-192.0.0.255 \
    192.0.2.0-192.0.2.255 \
    192.168.0.0-192.168.255.255 \
    198.18.0.0-198.19.255.255 \
    198.51.100.0-198.51.100.255 \
    203.0.113.0-203.0.113.255 \
    240.0.0.0-255.255.255.255 \
    ::1 \
    ::ffff:0:0-::ffff:ffff:ffff \
    64:ff9b::-64:ff9b::ffff:ffff \
    2001:db8::-2001:db8:ffff:ffff:ffff:ffff:ffff:ffff \
    fc00::-fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff \
    fe80::-febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff; do
    echo "denied-peer-ip=${range}"
  done
  if [[ "${#PEERS[@]}" -gt 0 ]]; then
    echo "denied-peer-ip=0.0.0.0-255.255.255.255"
    echo "denied-peer-ip=::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
    local p
    for p in "${PEERS[@]}"; do
      echo "allowed-peer-ip=${p}"
    done
  fi
  echo "fingerprint"
  echo "proc-user=turnserver"
  echo "proc-group=turnserver"
  echo "no-cli"
  echo "no-software-attribute"
  if [[ -n "${TURN_LOG:-}" ]]; then
    echo "log-file=stdout"
    echo "simple-log"
  else
    echo "log-file=/dev/null"
    echo "simple-log"
    echo "no-stdout-log"
  fi
  echo "tls-listening-port=${DTLS_PORT}"
  echo "cert=${DTLS_CERT}"
  echo "pkey=${DTLS_KEY}"
  if [[ -z "${TLS_CERT}" ]]; then
    echo "no-tls"
  fi
  echo "no-tlsv1"
  echo "no-tlsv1_1"
}

if [[ "${PRINT_ONLY}" -eq 1 ]]; then
  write_config "<the secret in ${SECRET_FILE}>"
  authority_flags >&2
  exit 0
fi

old_value() {
  [[ -f "${CONF}" ]] || return 0
  sed -n "s/^$1=//p" "${CONF}" | head -1
}
OLD_SECRET="$(old_value static-auth-secret)"
if [[ -n "${OLD_SECRET}" && -z "${TURN_SECRET:-}" ]]; then
  if [[ ! -s "${SECRET_FILE}" || "$(cat "${SECRET_FILE}")" != "${OLD_SECRET}" ]]; then
    echo "error: ${CONF} uses a secret that is not the one in ${SECRET_FILE}: going on would cut the calls, because the authority keeps the old one. Name the right file with SECRET_FILE=. Nothing was changed." >&2
    exit 1
  fi
fi
if [[ -z "${TLS_CERT}" ]]; then
  OLD_CERT="$(old_value cert)"
  if [[ -n "${OLD_CERT}" && "${OLD_CERT}" != "${DTLS_CERT}" ]]; then
    echo "error: ${CONF} serves a certificate of yours (${OLD_CERT}): run this again with TLS_CERT and TLS_KEY naming it and its key. Nothing was changed." >&2
    exit 1
  fi
fi
unset OLD_SECRET

mkdir -p "$(dirname "${SECRET_FILE}")"
NEW_SECRET=0
[[ -s "${SECRET_FILE}" ]] || NEW_SECRET=1
(
  umask 077
  if [[ -n "${TURN_SECRET:-}" ]]; then
    printf '%s' "${TURN_SECRET}" > "${SECRET_FILE}"
  elif [[ ! -s "${SECRET_FILE}" ]]; then
    head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "${SECRET_FILE}"
  fi
)
if [[ "${NEW_SECRET}" -eq 1 ]]; then
  chmod 600 "${SECRET_FILE}"
fi
SECRET="$(cat "${SECRET_FILE}")"

if [[ "${LOCAL_IP}" != "${EXTERNAL_IP}" ]]; then
  echo "▸ Behind 1:1 NAT: binding ${LOCAL_IP}, advertising ${EXTERNAL_IP}."
fi

echo "▸ Installing coturn…"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq coturn openssl

if [[ -z "${TLS_CERT}" ]]; then
  install -d -m 0755 "$(dirname "${DTLS_CERT}")" "$(dirname "${DTLS_KEY}")"
  if [[ ! -s "${DTLS_CERT}" || ! -s "${DTLS_KEY}" ]]; then
    echo "▸ Making the key of the encrypted way to this server…"
    (umask 077 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
      -nodes -days 3650 -subj "/CN=call" -keyout "${DTLS_KEY}" -out "${DTLS_CERT}" 2>/dev/null)
  fi
  chown root:turnserver "${DTLS_CERT}" "${DTLS_KEY}"
  chmod 640 "${DTLS_CERT}" "${DTLS_KEY}"
fi

echo "▸ Writing ${CONF}…"
if [[ -f "${CONF}" ]]; then
  cp -pn "${CONF}" "${CONF}.bak-first"
  cp -p "${CONF}" "${CONF}.bak-last"
fi
(umask 077 && write_config "${SECRET}" > "${CONF}")
chmod 640 "${CONF}"

sed -i 's/^#\?TURNSERVER_ENABLED=.*/TURNSERVER_ENABLED=1/' /etc/default/coturn 2>/dev/null || \
  echo "TURNSERVER_ENABLED=1" > /etc/default/coturn

systemctl enable coturn >/dev/null 2>&1 || true
JOURNAL="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/journal-memory.sh"
if [[ -f "${JOURNAL}" ]]; then
  bash "${JOURNAL}" apply turn coturn
  if ! systemctl restart coturn; then
    echo "[!] coturn does not start with its journal in memory: that setting is taken back."
    bash "${JOURNAL}" revert turn coturn
    if ! systemctl restart coturn; then
      if [[ -f "${CONF}.bak-last" ]]; then
        cp -p "${CONF}.bak-last" "${CONF}"
        systemctl restart coturn
        echo "[!] coturn does not start with the new ${CONF}: the one from before is back and serves the calls." >&2
      fi
      exit 1
    fi
  fi
else
  echo "[!] journal-memory.sh is not beside this script: coturn keeps logging to the system journal."
  echo "    Copy infra/scripts/journal-memory.sh to this host and run this script again."
  systemctl restart coturn
fi

install_allocation_check() {
  local here source
  here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  source="${here}/check-turn-allocations.sh"
  if [[ ! -f "${source}" ]] || ! command -v systemctl >/dev/null 2>&1; then
    echo "[!] check-turn-allocations.sh is not beside this script, or there is no systemd here:"
    echo "    the allocation monitor is NOT installed. Copy infra/scripts/check-turn-allocations.sh"
    echo "    to this host and run it every minute: it fails above ${ALERT_PERCENT}% of total-quota."
    return 0
  fi
  install -m 0755 -o root -g root "${source}" /usr/local/sbin/gotham-turn-allocations
  cat > /etc/systemd/system/gotham-turn-allocations.service <<UNIT
[Unit]
Description=Amon network TURN relay allocations against total-quota

[Service]
Type=oneshot
Environment=TURN_CONF=${CONF}
Environment=TURN_ALERT_PERCENT=${ALERT_PERCENT}
ExecStart=/usr/local/sbin/gotham-turn-allocations
SyslogIdentifier=gotham-turn-allocations
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
UNIT
  cat > /etc/systemd/system/gotham-turn-allocations.timer <<UNIT
[Unit]
Description=Check the Amon network TURN relay allocations every minute

[Timer]
OnBootSec=2min
OnUnitActiveSec=1min
AccuracySec=10s

[Install]
WantedBy=timers.target
UNIT
  chmod 0644 /etc/systemd/system/gotham-turn-allocations.service /etc/systemd/system/gotham-turn-allocations.timer
  systemctl daemon-reload
  systemctl enable --now gotham-turn-allocations.timer >/dev/null 2>&1 || \
    echo "[!] could not start gotham-turn-allocations.timer: systemctl status gotham-turn-allocations.timer"
}

echo "▸ Installing the allocation monitor…"
install_allocation_check

if command -v ufw >/dev/null 2>&1; then
  echo "▸ Opening firewall ports (ufw)…"
  ufw allow 3478/udp comment 'gotham-turn' >/dev/null 2>&1 || true
  ufw allow 3478/tcp comment 'gotham-turn' >/dev/null 2>&1 || true
  ufw allow "${DTLS_PORT}/udp" comment 'gotham-turn-dtls' >/dev/null 2>&1 || true
  [[ -n "${TLS_CERT}" ]] && ufw allow "${DTLS_PORT}/tcp" comment 'gotham-turn-tls' >/dev/null 2>&1 || true
  ufw allow "${MIN_PORT}:${MAX_PORT}/udp" comment 'gotham-turn-relay' >/dev/null 2>&1 || true
fi

open_dtls_in_iptables() {
  local rules=/etc/iptables/rules.v4 new
  local rule=(-p udp -m udp --dport "${DTLS_PORT}" -m comment --comment amon-turn-dtls -j ACCEPT)
  command -v iptables >/dev/null 2>&1 || return 0
  if command -v ufw >/dev/null 2>&1 && grep -q '^Status: active' <<<"$(ufw status)"; then
    return 0
  fi
  grep -qE -- '^(-P INPUT DROP|-A INPUT .*-j (REJECT|DROP))' <<<"$(iptables -S INPUT 2>/dev/null)" || return 0
  iptables -C INPUT "${rule[@]}" 2>/dev/null || iptables -I INPUT "${rule[@]}"
  if [[ -f "${rules}" ]] && ! grep -q amon-turn-dtls "${rules}"; then
    new="$(mktemp)"
    awk -v add="-A INPUT ${rule[*]}" '
      /^\*/ { filter = ($0 == "*filter") }
      filter && !done && (/^-A INPUT .*-j (REJECT|DROP)/ || /^COMMIT/) { print add; done = 1 }
      { print }' "${rules}" > "${new}"
    cat "${new}" > "${rules}"
    rm -f "${new}"
  fi
  echo "▸ iptables: UDP ${DTLS_PORT} opened."
}
open_dtls_in_iptables

if [[ "${#PEERS[@]}" -eq 0 ]]; then
  cat <<EOF

[!] TURN_ALLOW_ANY_PEER=1: this host relays UDP to any public address for
    anyone who asks /turn. When every call is relay-only and every TURN server
    is known, restrict it to them (this server included):
      sudo TURN_PEER_ALLOW="${EXTERNAL_IP} <other TURN server IPs>" $0
EOF
fi

cat <<EOF

────────────────────────────────────────────────────────────────────────────
 coturn is LIVE — private (relay-only) calls can now use it.
────────────────────────────────────────────────────────────────────────────
 TURN URL     : ${TURN_URL}
 Shared secret: ${SECRET_FILE}  (chmod 600 — keep it secret)
 Relay ports  : ${MIN_PORT}-${MAX_PORT}/udp  (open them in the cloud firewall)
 Encrypted    : ${DTLS_PORT}/udp, DTLS  (open it in the cloud firewall too)
 Allocations  : ${TOTAL_QUOTA} in all, ${USER_QUOTA} per quota name, ${MAX_LIFETIME} s at most between refreshes
 Monitor      : gotham-turn-allocations.timer, every minute; a failed run of
                gotham-turn-allocations.service means more than ${ALERT_PERCENT}% of total-quota is in use

$(authority_flags)

 Copy ${SECRET_FILE} to the authority host if coturn and the authority run on
 different machines. Verify:  curl -s http://<authority>:8443/turn
────────────────────────────────────────────────────────────────────────────
EOF
