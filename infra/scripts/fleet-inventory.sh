#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Gotham-Commercial
# Copyright (C) 2026 0x9Angel.

fleet_inventory_usage() {
  cat >&2 <<'EOF'
    The file holds one line per host, fields separated by spaces:
      authority <host>
      relay <host> <systemd unit> <drop-in file that sets ExecStart> <state folder>
    for example:
      authority 192.0.2.1
      relay 192.0.2.10 gotham-relay-mix quorum.conf /var/lib/gotham-relay-mix
    No host is built into the scripts: keep the file outside the repository.
EOF
}

fleet_host_is_valid() {
  [[ "$1" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]]
}

load_fleet_inventory() {
  local file="${GOTHAM_FLEET_FILE:-}" kind host unit dropin dir extra n=0
  AUTHORITY_HOSTS=()
  FLEET=()
  if [[ -z "$file" ]]; then
    echo "[!] GOTHAM_FLEET_FILE is required: name the inventory of the hosts to work on." >&2
    fleet_inventory_usage
    return 2
  fi
  if [[ ! -f "$file" || ! -r "$file" ]]; then
    echo "[!] GOTHAM_FLEET_FILE names $file, which is not a readable file." >&2
    return 2
  fi
  while read -r kind host unit dropin dir extra || [[ -n "${kind:-}" ]]; do
    n=$((n + 1))
    [[ -n "${kind:-}" ]] || continue
    case "$kind" in
      authority)
        if fleet_host_is_valid "${host:-}" && [[ -z "${unit:-}" ]]; then
          AUTHORITY_HOSTS+=("$host")
          continue
        fi
        ;;
      relay)
        if fleet_host_is_valid "${host:-}" \
          && [[ "${unit:-}" =~ ^[A-Za-z0-9@._-]+$ ]] \
          && [[ "${dropin:-}" =~ ^[A-Za-z0-9._-]+\.conf$ ]] \
          && [[ "${dir:-}" =~ ^/[A-Za-z0-9/._-]+$ && "$dir" != *..* ]] \
          && [[ -z "${extra:-}" ]]; then
          FLEET+=("$host:$unit:$dropin:$dir")
          continue
        fi
        ;;
    esac
    echo "[!] $file, line $n, is not an inventory entry: refusing to touch any host." >&2
    fleet_inventory_usage
    return 2
  done < "$file"
}
