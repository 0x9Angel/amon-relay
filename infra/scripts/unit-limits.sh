#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Gotham-Commercial
# Copyright (C) 2026 0x9Angel.

set -euo pipefail

[[ $# -eq 3 ]] || { echo "usage: unit-limits.sh check|apply|revert TAG UNIT" >&2; exit 2; }
action="$1"
tag="$2"
unit="${3%.service}"
dir="/etc/systemd/system/$unit.service.d"
conf="$dir/60-amon-nofile.conf"
mark="$dir/60-amon-nofile.added-by-$tag"

low() {
  local property value
  for property in LimitNOFILE LimitNOFILESoft; do
    value="$(systemctl show -p "$property" --value "$unit")"
    [[ "$value" == infinity ]] || (( value >= 65536 )) || return 0
  done
  return 1
}

case "$action" in
  check)
    ! low
    ;;
  apply)
    if low; then
      mkdir -p "$dir"
      printf '[Service]\nLimitNOFILE=65536\n' > "$conf"
      chmod 0644 "$conf"
      touch "$mark"
      systemctl daemon-reload
      if low; then
        echo "      $unit: LimitNOFILE is still below 65536, another drop-in of this unit sets it: see systemctl cat $unit" >&2
        exit 1
      fi
      echo "      $unit: LimitNOFILE was below 65536, raised from its next start"
    fi
    ;;
  revert)
    if [[ -f "$mark" ]]; then
      rm -f "$conf" "$mark"
      systemctl daemon-reload
      echo "      $unit: LimitNOFILE is what it was before $tag"
    fi
    ;;
  *)
    exit 2
    ;;
esac
