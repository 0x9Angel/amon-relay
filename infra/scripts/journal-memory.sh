#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Gotham-Commercial
# Copyright (C) 2026 0x9Angel.

set -euo pipefail
shopt -s nullglob

NAMESPACE=amon
CONF=/etc/systemd/journald@$NAMESPACE.conf
UNITS_DIR=/etc/systemd/system
DROPIN=50-amon-journal.conf

usage() {
  cat >&2 <<'USAGE'
usage: journal-memory.sh apply TAG UNIT...    the units log to a journal held in memory, 48 hours at most
       journal-memory.sh revert TAG UNIT...   undoes what apply TAG added
       journal-memory.sh erase UNIT...        shows the old logs of these units on disk, erases nothing
       journal-memory.sh erase --yes UNIT...  erases what the command above shows
  apply and revert restart no unit: restart them afterwards.
USAGE
  exit 2
}

journal_conf() {
  printf '%s\n' '[Journal]' 'Storage=volatile' 'MaxRetentionSec=47h' 'MaxFileSec=1h' \
    'RuntimeMaxUse=64M' 'ForwardToSyslog=no' 'ForwardToKMsg=no' 'ForwardToConsole=no' 'ForwardToWall=no'
}

apply_to() {
  local tag="$1" unit dir version
  shift
  version="$(systemctl --version | awk 'NR == 1 { print $2 }')"
  version="${version%%[!0-9]*}"
  if (( version < 245 )); then
    echo "      systemd $version has no journal namespaces (245 or later): the units keep logging as before" >&2
    return 0
  fi
  if ! journal_conf | cmp -s - "$CONF"; then
    journal_conf > "$CONF"
    chmod 0644 "$CONF"
    systemctl try-restart "systemd-journald@$NAMESPACE.service" 2>/dev/null || true
  fi
  for unit in "$@"; do
    unit="${unit%.service}"
    dir="$UNITS_DIR/$unit.service.d"
    if [[ ! -f "$dir/$DROPIN" ]]; then
      mkdir -p "$dir"
      printf '[Service]\nLogNamespace=%s\n' "$NAMESPACE" > "$dir/$DROPIN"
      chmod 0644 "$dir/$DROPIN"
      touch "$dir/${DROPIN%.conf}.added-by-$tag"
      echo "      $unit: logs to the journal in memory from its next start (journalctl --namespace=$NAMESPACE -u $unit)"
    fi
  done
  systemctl daemon-reload
}

revert_from() {
  local tag="$1" unit dir
  shift
  for unit in "$@"; do
    unit="${unit%.service}"
    dir="$UNITS_DIR/$unit.service.d"
    if [[ -f "$dir/${DROPIN%.conf}.added-by-$tag" ]]; then
      rm -f "$dir/$DROPIN" "$dir/${DROPIN%.conf}".added-by-*
      echo "      $unit: logs to the system journal again from its next start"
    fi
  done
  local left=("$UNITS_DIR"/*.service.d/"$DROPIN")
  if (( ${#left[@]} == 0 )); then
    rm -f "$CONF"
  fi
  systemctl daemon-reload
}

SYSLOG_LINE='[ /](((crypto-)?gotham-(relay|directory-authority)[A-Za-z0-9-]*)|turnserver|coturn)(\[[0-9]+\])?: '

journal_files_of() {
  local file match=()
  local unit
  for unit in "$@"; do
    match+=("_SYSTEMD_UNIT=${unit%.service}.service")
  done
  for file in /var/log/journal/*/*.journal /var/log/journal/*/*.journal~; do
    [[ "$(basename "$(dirname "$file")")" == *.* ]] && continue
    if [[ -n "$(journalctl --file="$file" -q -n 1 -o cat "${match[@]}" 2>/dev/null)" ]]; then
      printf '%s\n' "$file"
    fi
  done
}

text_logs() {
  local file
  for file in /var/log/syslog /var/log/syslog.* /var/log/daemon.log /var/log/daemon.log.* /var/log/messages /var/log/messages-*; do
    [[ -f "$file" ]] || continue
    if (( $(zcat -f -- "$file" | LC_ALL=C grep -a -cE -- "$SYSLOG_LINE" || true) > 0 )); then
      printf '%s\n' "$file"
    fi
  done
}

coturn_files() {
  local unit
  for unit in "$@"; do
    [[ "${unit%.service}" == coturn ]] || continue
    find /var/log /var/tmp /tmp -maxdepth 1 -type f \( -name 'turn_*.log*' -o -name 'turnserver*.log*' -o -name 'turn.log*' \)
    if [[ -d /var/log/turnserver ]]; then
      find /var/log/turnserver -type f
    fi
    return 0
  done
}

erase_old() {
  local yes=0 file tmp
  if [[ "${1:-}" == --yes ]]; then
    yes=1
    shift
  fi
  (( $# > 0 )) || usage
  if (( yes )); then
    journalctl --rotate
  fi
  local journals texts coturn
  mapfile -t journals < <(journal_files_of "$@")
  mapfile -t texts < <(text_logs)
  mapfile -t coturn < <(coturn_files "$@")
  echo "Journal files on disk that hold lines of: $*"
  echo "(journald cannot remove the lines of one unit: each file goes whole, with the lines other services wrote in it)"
  for file in "${journals[@]}"; do echo "  delete  $file"; done
  echo "Text logs that hold lines of these services (only those lines are removed):"
  for file in "${texts[@]}"; do
    echo "  rewrite $file ($(zcat -f -- "$file" | LC_ALL=C grep -a -cE -- "$SYSLOG_LINE") lines)"
  done
  echo "Files written by coturn:"
  for file in "${coturn[@]}"; do echo "  delete  $file"; done
  if (( ! yes )); then
    echo "Nothing was erased. Run again with erase --yes to erase what is listed."
    return 0
  fi
  for file in "${journals[@]}" "${coturn[@]}"; do
    rm -f -- "$file"
  done
  for file in "${texts[@]}"; do
    tmp="$(mktemp "$file.XXXXXX")"
    if [[ "$file" == *.gz ]]; then
      { zcat -- "$file" | LC_ALL=C grep -a -vE -- "$SYSLOG_LINE" || true; } | gzip > "$tmp"
    else
      LC_ALL=C grep -a -vE -- "$SYSLOG_LINE" "$file" > "$tmp" || true
    fi
    cat "$tmp" > "$file"
    rm -f "$tmp"
  done
  echo "Erased."
}

[[ $# -ge 1 ]] || usage
command="$1"
shift
case "$command" in
  apply) [[ $# -ge 2 ]] || usage; apply_to "$@" ;;
  revert) [[ $# -ge 2 ]] || usage; revert_from "$@" ;;
  erase) erase_old "$@" ;;
  *) usage ;;
esac
