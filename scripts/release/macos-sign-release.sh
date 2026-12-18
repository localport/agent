#!/usr/bin/env bash
# Runs macos-sign.sh in the release workflow with the release identity, in a
# temporary keychain, deleted on exit.
#
#   macos-sign-release.sh app|cli <bin-dir>
#
# MACOS_SIGNING_P12           the identity as PKCS#12, base64
# MACOS_SIGNING_P12_PASSWORD  its password
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
mode="${1:?usage: macos-sign-release.sh app|cli <bin-dir>}"
bin="${2:?usage: macos-sign-release.sh app|cli <bin-dir>}"
[ -n "${MACOS_SIGNING_P12:-}" ] || { echo "::error::the macos-signing environment has no MACOS_SIGNING_P12" >&2; exit 1; }

kc="$RUNNER_TEMP/release-signing.keychain-db"
p12="$RUNNER_TEMP/release-signing.p12"
pw="$(openssl rand -hex 32)"
keychains=()
while IFS= read -r k; do keychains+=("$k"); done < <(security list-keychains -d user | xargs -n1)
trap 'security list-keychains -d user -s "${keychains[@]}"; security delete-keychain "$kc" 2>/dev/null || true; rm -f "$p12"' EXIT
umask 077
printf '%s' "$MACOS_SIGNING_P12" | base64 --decode >"$p12"
security create-keychain -p "$pw" "$kc"
security set-keychain-settings -lut 900 "$kc"
security unlock-keychain -p "$pw" "$kc"
security import "$p12" -k "$kc" -P "$MACOS_SIGNING_P12_PASSWORD" -T /usr/bin/codesign >/dev/null
unset MACOS_SIGNING_P12 MACOS_SIGNING_P12_PASSWORD
rm -f "$p12"
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$pw" "$kc" >/dev/null
# codesign --keychain finds an identity only in a keychain on the search list.
security list-keychains -d user -s "$kc" "${keychains[@]}"
security find-identity -p codesigning "$kc"
MACOS_SIGN_KEYCHAIN="$kc" "$root/scripts/release/macos-sign.sh" "$mode" "$bin"
