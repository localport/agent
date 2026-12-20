#!/usr/bin/env bash
# Builds the Windows release files from the Windows executable in a stage
# directory:
#
#   windows-package.sh <stage> <dist>   writes the zip and the raw exe to <dist>
#
# <stage> holds localport.exe, LICENSE, NOTICE and THIRD_PARTY_NOTICES.
#
# Environment:
#   SOURCE_DATE_EPOCH  zip entry time (seconds)
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

stage="$(cd "${1:?usage: windows-package.sh <stage> <dist>}" && pwd)"
dist="$(mkdir -p "${2:?usage: windows-package.sh <stage> <dist>}" && cd "$2" && pwd)"
: "${SOURCE_DATE_EPOCH:?SOURCE_DATE_EPOCH is required}"

for f in localport.exe LICENSE NOTICE THIRD_PARTY_NOTICES; do
	[ -f "$stage/$f" ] || die "$stage/$f is missing"
done

(cd "$root" && go run ./scripts/release/zipdist "$dist/localport-windows-amd64.zip" \
	"$stage/localport.exe" "$stage/LICENSE" "$stage/NOTICE" "$stage/THIRD_PARTY_NOTICES")
# The raw asset install.ps1 downloads, byte for byte the file in the zip.
cp "$stage/localport.exe" "$dist/localport-windows-amd64.exe"
