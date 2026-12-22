#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Gotham-Commercial
# Copyright (C) 2026 0x9Angel.

set -euo pipefail

CONF="${TURN_CONF:-/etc/turnserver.conf}"
ALERT_PERCENT="${TURN_ALERT_PERCENT:-50}"

is_uint() { [[ "$1" =~ ^[0-9]{1,6}$ ]]; }

conf_value() {
  sed -n "s/^$1=\([0-9][0-9]*\)$/\1/p" "${CONF}" | head -1
}

if [[ ! -r "${CONF}" ]]; then
  echo "error: ${CONF} cannot be read: run as root, or set TURN_CONF." >&2
  exit 2
fi
if ! is_uint "${ALERT_PERCENT}" || (( ALERT_PERCENT < 1 || ALERT_PERCENT > 100 )); then
  echo "error: TURN_ALERT_PERCENT must be between 1 and 100 (got ${ALERT_PERCENT})." >&2
  exit 2
fi
if ! command -v ss >/dev/null 2>&1; then
  echo "error: ss (iproute2) lists the UDP relay ports in use and is missing." >&2
  exit 2
fi

MIN_PORT="$(conf_value min-port)"
MAX_PORT="$(conf_value max-port)"
TOTAL_QUOTA="$(conf_value total-quota)"
MIN_PORT="${MIN_PORT:-49152}"
MAX_PORT="${MAX_PORT:-65535}"
if (( MIN_PORT >= MAX_PORT )); then
  echo "error: ${CONF} gives the relay range ${MIN_PORT}-${MAX_PORT}." >&2
  exit 2
fi
RELAY_PORTS=$(( MAX_PORT - MIN_PORT + 1 ))
if [[ -z "${TOTAL_QUOTA}" ]] || (( TOTAL_QUOTA < 1 || TOTAL_QUOTA > RELAY_PORTS )); then
  TOTAL_QUOTA="${RELAY_PORTS}"
fi

if ! LISTING="$(ss -H -uan 2>&1)"; then
  echo "error: ss failed: ${LISTING}" >&2
  exit 2
fi
IN_USE="$(awk -v lo="${MIN_PORT}" -v hi="${MAX_PORT}" '
  { n = split($4, parts, ":"); port = parts[n] + 0; if (port >= lo && port <= hi) used++ }
  END { print used + 0 }' <<<"${LISTING}")"
THRESHOLD=$(( TOTAL_QUOTA * ALERT_PERCENT / 100 ))

echo "${IN_USE} of ${TOTAL_QUOTA} relay allocations in use on UDP ${MIN_PORT}-${MAX_PORT} (alert above ${THRESHOLD})"
if (( IN_USE > THRESHOLD )); then
  echo "ALERT: ${IN_USE} of ${TOTAL_QUOTA} relay allocations are in use, more than ${ALERT_PERCENT}% of total-quota. Someone may be filling this TURN server, and relay-only calls fail once it is full. See docs/gotham/private-calls-turn.md." >&2
  exit 1
fi
