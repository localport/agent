#!/usr/bin/env bash
# Runs macos-sign.sh in the release workflow with the release identity.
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
[ -n "${MACOS_SIGNING_P12_PASSWORD:-}" ] || { echo "::error::the macos-signing environment has no MACOS_SIGNING_P12_PASSWORD" >&2; exit 1; }

identity="$(mktemp -d)"
trap 'rm -rf "$identity"' EXIT
printf '%s' "$MACOS_SIGNING_P12" | base64 --decode >"$identity/identity.p12"
printf '%s' "$MACOS_SIGNING_P12_PASSWORD" >"$identity/password"
unset MACOS_SIGNING_P12 MACOS_SIGNING_P12_PASSWORD
MACOS_SIGN_P12="$identity/identity.p12" MACOS_SIGN_P12_PASSWORD_FILE="$identity/password" \
	"$root/scripts/release/macos-sign.sh" "$mode" "$bin"
