#!/usr/bin/env bash
# Checks the darwin CLIs in <dir>, and the Localport.app each one embeds, with
# Apple's codesign: signature, identifier, release certificate, designated
# requirement and hardened runtime. macOS only.
#
#   macos-verify.sh <dir>
#
# MACOS_SIGN_CERT  release certificate (PEM), by default
#                  release/keys/macos-signing.pem
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
dir="${1:?usage: macos-verify.sh <dir>}"
cert="${MACOS_SIGN_CERT:-$root/release/keys/macos-signing.pem}"

die() { printf 'error: %s\n' "$*" >&2; exit 1; }

[ "$(uname -s)" = Darwin ] || die "macos-verify.sh needs macOS"
sha1="$(openssl x509 -in "$cert" -noout -fingerprint -sha1 | sed 's/^.*=//; s/://g' | tr 'A-F' 'a-f')"
[[ "$sha1" =~ ^[0-9a-f]{40}$ ]] || die "cannot read the SHA-1 fingerprint of $cert"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# check <identifier> <path> <name>
check() {
	local req="identifier \"$1\" and certificate leaf = H\"$sha1\"" out
	codesign --verify --strict -R="$req" "$2" || die "$3: signature does not meet $req"
	# Captured first: grep -q exits early and pipefail fails on the broken pipe.
	out="$(codesign --display --verbose=1 -r- "$2" 2>&1)"
	grep -qxF "designated => $req" <<<"$out" || die "$3: the designated requirement is not $req"
	grep -Eq '^CodeDirectory .*flags=0x[0-9a-f]+\([^)]*runtime' <<<"$out" || die "$3: no hardened runtime"
	echo "verified $3 as $1"
}

# embedded_app <cli> <tar> writes the Localport.app archive the CLI embeds. With
# two, the one checked may not be the one the CLI installs.
embedded_app() {
	python3 -I - "$1" "$2" <<'PY'
import sys, zlib

with open(sys.argv[1], "rb") as f:
    data = f.read()
found = []
at = data.find(b"\x1f\x8b\x08")
while at >= 0:
    try:
        tar = zlib.decompressobj(31).decompress(data[at:])
    except zlib.error:
        tar = b""
    if tar.startswith(b"Localport.app"):
        found.append(tar)
    at = data.find(b"\x1f\x8b\x08", at + 1)
if len(found) != 1:
    sys.exit(f"error: {sys.argv[1]} embeds {len(found)} Localport.app archives, want 1")
with open(sys.argv[2], "wb") as f:
    f.write(found[0])
PY
}

for arch in amd64 arm64; do
	cli="$dir/localport-darwin-$arch"
	[ -f "$cli" ] || die "$cli is missing"
	check io.localport.localport "$cli" "localport-darwin-$arch"
	mkdir "$work/$arch"
	embedded_app "$cli" "$work/$arch/app.tar"
	tar -xf "$work/$arch/app.tar" -C "$work/$arch"
	check io.localport.session "$work/$arch/Localport.app" "Localport.app in localport-darwin-$arch"
done
