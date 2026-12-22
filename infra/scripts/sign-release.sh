#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Gotham-Commercial
# Copyright (C) 2026 0x9Angel.

set -euo pipefail

INFRA="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PINNED="$INFRA/release-signers"
MIN_FILE="$INFRA/release-min-tag"
VERIFIERS=(install-relay.sh install-relay-macos.sh upgrade-fleet.sh upgrade-authority.sh)
NOTICES=(THIRD-PARTY-NOTICES.md LICENSE-AGPL.txt LICENSE)

usage() {
  cat <<'EOF'
usage: sign-release.sh --key <private signing key> --tag <vX.Y.Z> <asset>...
       (the assets include THIRD-PARTY-NOTICES.md, LICENSE-AGPL.txt and LICENSE)
       sign-release.sh --pin <public key file> [--allow-sk]
       sign-release.sh --min-tag <vX.Y.Z>

Signs a relay and authority release. In the current directory it writes
SHA256SUMS (the line "release <tag>", then the SHA-256 and the name of every
asset) and SHA256SUMS.sig, an SSH signature of it. Upload both next to the
assets. install-relay.sh, install-relay-macos.sh, install-relay.ps1,
upgrade-fleet.sh and upgrade-authority.sh refuse a SHA256SUMS that the
pinned key did not sign, a binary it does not list, a release older than
the minimum tag they pin and, for the upgrade scripts, a release other than
the tag they were asked for. They check all of it before they run or
install anything.

The key ceremony, once:
  1. On a machine that is not connected, create a plain Ed25519 key with a
     passphrase:
       ssh-keygen -t ed25519 -C gotham-release -f gotham-release
     Do not make it a FIDO key (ed25519-sk): only OpenSSH 8.2 or later can
     verify one, and the OpenSSH of Windows 10, Windows Server 2019 and
     macOS 11 is 8.1 or older, so every volunteer on those systems would be
     refused. --pin refuses a FIDO key unless --allow-sk says that every
     host that verifies has OpenSSH 8.2 or later. Every verifier needs
     OpenSSH 8.1 or later for the signature check itself.
  2. Keep gotham-release, the private half, on that machine only, with a
     backup in a second safe place. Losing it means pinning a new key in
     every script and asking every volunteer to fetch them again.
  3. In a checkout, pin the public half in infra/release-signers and in
     every script that verifies, then commit:
       infra/scripts/sign-release.sh --pin gotham-release.pub

For each release: copy the built assets to the signing machine, with
THIRD-PARTY-NOTICES.md, LICENSE-AGPL.txt and LICENSE from the commit they were
built from (the licences of the crates in the binaries require their notices
with every copy, and the installers refuse a release without them), run
  sign-release.sh --key gotham-release --tag v0.12.3 gotham-relay-* gotham-directory-authority-* \
    THIRD-PARTY-NOTICES.md LICENSE-AGPL.txt LICENSE
in their directory, and upload SHA256SUMS and SHA256SUMS.sig with them.
The signature is checked against infra/release-signers before either file
is written, so a wrong key publishes nothing. A tag below the minimum tag is
refused: no installer would accept it.

When the release is published (not before: the installers fetch whatever is
latest, so raising the floor while the previous release is still latest
leaves them nothing to install), raise the floor to its tag and commit:
  infra/scripts/sign-release.sh --min-tag v0.12.3
An attacker who can write to the releases can no longer serve an older
signed release, one with a bug fixed since, as the latest. The floor only
goes up.
EOF
}

die() {
  echo "[!] $*" >&2
  exit 1
}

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

rewrite() {
  local file="$1" pattern="$2" line="$3" tmp
  tmp="$(mktemp)"
  awk -v pat="$pattern" -v line="$line" '$0 ~ pat && !done { print line; done = 1; next } { print }' "$file" > "$tmp"
  grep -qxF -- "$line" "$tmp" || { rm -f "$tmp"; die "$file has no line matching $pattern"; }
  cat "$tmp" > "$file"
  rm -f "$tmp"
}

pin() {
  local pub="$1" type="" blob="" rest="" signer f
  [[ -f "$pub" ]] || die "$pub is not a file."
  read -r type blob rest < "$pub" || true
  case "$type" in
    ssh-ed25519) ;;
    sk-ssh-ed25519@openssh.com)
      [[ "$ALLOW_SK" == "1" ]] || die "$pub is a FIDO key (sk-ssh-ed25519), which only OpenSSH 8.2 or later verifies: the OpenSSH of Windows 10, Windows Server 2019 and macOS 11 is older, and every volunteer there would be refused. Make a plain key (ssh-keygen -t ed25519), or pass --allow-sk if every host that verifies has OpenSSH 8.2 or later." ;;
    *) die "$pub is not an Ed25519 public key (it starts with '${type:-nothing}')." ;;
  esac
  [[ "$blob" =~ ^[A-Za-z0-9+/]+=*$ ]] || die "$pub holds no key."
  signer="gotham-release $type $blob"
  for f in "${VERIFIERS[@]}"; do
    rewrite "$INFRA/scripts/$f" '^GOTHAM_RELEASE_SIGNER=' "GOTHAM_RELEASE_SIGNER=\"$signer\""
  done
  rewrite "$INFRA/scripts/install-relay.ps1" '^[$]ReleaseSigner = ' "\$ReleaseSigner = \"$signer\""
  printf '%s\n' "$signer" > "$PINNED"
  echo "Pinned: $signer"
  echo "Commit infra/release-signers and the scripts it names, then sign each release with --key."
}

min_tag() {
  local tag="$1" current="" f
  [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "--min-tag must look like v0.12.3 (got '$tag')."
  [[ ! -s "$MIN_FILE" ]] || current="$(tr -d '[:space:]' < "$MIN_FILE")"
  if [[ -n "$current" ]] && tag_is_below "$tag" "$current"; then
    die "$tag is below the minimum tag $current already pinned: the floor only goes up."
  fi
  for f in "${VERIFIERS[@]}"; do
    rewrite "$INFRA/scripts/$f" '^GOTHAM_MIN_RELEASE_TAG=' "GOTHAM_MIN_RELEASE_TAG=\"$tag\""
  done
  rewrite "$INFRA/scripts/install-relay.ps1" '^[$]MinReleaseTag = ' "\$MinReleaseTag = \"$tag\""
  printf '%s\n' "$tag" > "$MIN_FILE"
  echo "Minimum release tag: $tag"
  echo "Commit infra/release-min-tag and the scripts it names."
}

sign() {
  local key="$1" tag="$2" seen=" " asset name floor=""
  shift 2
  [[ -f "$key" ]] || die "$key is not a file."
  [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]] || die "--tag must look like v0.12.3 (got '$tag')."
  [[ ! -s "$MIN_FILE" ]] || floor="$(tr -d '[:space:]' < "$MIN_FILE")"
  if [[ -n "$floor" ]] && tag_is_below "$tag" "$floor"; then
    die "$tag is below the minimum tag $floor that the installers pin: none of them would accept it."
  fi
  [[ -s "$PINNED" ]] || die "$PINNED pins no key yet: run --pin with the public key first."
  (( $# > 0 )) || die "name the assets to sign."
  command -v ssh-keygen >/dev/null 2>&1 || die "ssh-keygen (OpenSSH 8.1 or later) is needed."
  WORK="$(mktemp -d)"
  trap 'rm -rf "$WORK"' EXIT
  printf 'release %s\n' "$tag" > "$WORK/SHA256SUMS"
  for asset in "$@"; do
    [[ -f "$asset" ]] || die "$asset is not a file."
    name="$(basename -- "$asset")"
    [[ "$name" =~ ^[A-Za-z0-9._-]+$ && "$name" != SHA256SUMS* ]] || die "'$name' cannot be an asset name."
    [[ "$seen" != *" $name "* ]] || die "$name is named twice."
    seen+="$name "
    printf '%s  %s\n' "$(sha256_of "$asset")" "$name" >> "$WORK/SHA256SUMS"
  done
  for name in "${NOTICES[@]}"; do
    [[ "$seen" == *" $name "* ]] || die "the release ships $name with the binaries, and the installers refuse a release without it: name it among the assets. Nothing was written."
  done
  ssh-keygen -Y sign -f "$key" -n gotham-release "$WORK/SHA256SUMS" >/dev/null
  ssh-keygen -Y verify -f "$PINNED" -I gotham-release -n gotham-release \
    -s "$WORK/SHA256SUMS.sig" < "$WORK/SHA256SUMS" >/dev/null 2>&1 \
    || die "the signature does not verify against $PINNED: $key is not the pinned release key. Nothing was written."
  mv "$WORK/SHA256SUMS" SHA256SUMS
  mv "$WORK/SHA256SUMS.sig" SHA256SUMS.sig
  cat SHA256SUMS
  echo "Signed. Upload SHA256SUMS and SHA256SUMS.sig with the assets of $tag."
}

KEY=""
TAG=""
PIN=""
MIN=""
ALLOW_SK=0
ASSETS=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --allow-sk) ALLOW_SK=1; shift ;;
    --key|--tag|--pin|--min-tag)
      [[ $# -ge 2 ]] || { usage >&2; exit 2; }
      case "$1" in
        --key) KEY="$2" ;;
        --tag) TAG="$2" ;;
        --pin) PIN="$2" ;;
        --min-tag) MIN="$2" ;;
      esac
      shift 2 ;;
    --) shift; ASSETS+=("$@"); break ;;
    -*) usage >&2; exit 2 ;;
    *) ASSETS+=("$1"); shift ;;
  esac
done

if [[ -n "$PIN" ]]; then
  pin "$PIN"
elif [[ -n "$MIN" ]]; then
  min_tag "$MIN"
elif [[ -n "$KEY" && -n "$TAG" ]]; then
  sign "$KEY" "$TAG" "${ASSETS[@]}"
else
  usage >&2
  exit 2
fi
