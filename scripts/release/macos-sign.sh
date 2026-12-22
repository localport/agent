#!/usr/bin/env bash
# Signs the darwin files in <bin-dir> with the hardened runtime and verifies each
# signature. macOS only.
#
#   macos-sign.sh app <bin-dir>
#       wraps localport-app-darwin-<arch> in Localport.app, signs it as
#       io.localport.session and packs Localport.app-darwin-<arch>.tar.gz
#   macos-sign.sh cli <bin-dir>
#       signs localport-darwin-<arch> as io.localport.localport
#
# VERSION              release tag; sets the app's version, else 0.0.0
# MACOS_SIGN_KEYCHAIN  keychain with the release identity; unset signs ad-hoc
# MACOS_SIGN_CERT      release certificate (PEM), by default
#                      release/keys/macos-signing.pem
# SOURCE_DATE_EPOCH    time of the packed files, by default HEAD's commit time
#
# With a keychain, a binary not built with MACOS_RELEASE=1 is refused.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
mode="${1:?usage: macos-sign.sh app|cli <bin-dir>}"
bin="$(cd "${2:?usage: macos-sign.sh app|cli <bin-dir>}" && pwd)"
cert="${MACOS_SIGN_CERT:-$root/release/keys/macos-signing.pem}"
archs="amd64 arm64"

die() { printf 'error: %s\n' "$*" >&2; exit 1; }

[ "$(uname -s)" = Darwin ] || die "macos-sign.sh needs macOS"
case "$mode" in app | cli) ;; *) die "usage: macos-sign.sh app|cli <bin-dir>" ;; esac

version=0.0.0
if [[ "${VERSION:-}" =~ ^v([0-9]+\.[0-9]+\.[0-9]+)(-.*)?$ ]]; then
	version="${BASH_REMATCH[1]}"
fi

epoch="${SOURCE_DATE_EPOCH:-$(git -C "$root" log -1 --format=%ct)}"
[[ "$epoch" =~ ^[0-9]+$ ]] || die "SOURCE_DATE_EPOCH is not a number of seconds: $epoch"
stamp="$(date -u -r "$epoch" +%Y%m%d%H%M.%S)"

identity=-
sha1=""
keychain=()
if [ -n "${MACOS_SIGN_KEYCHAIN:-}" ]; then
	[ -s "$cert" ] || die "$cert is missing: a maintainer creates the macOS signing certificate once, before the first macOS release (RELEASING.md, Keys)"
	sha1="$(openssl x509 -in "$cert" -noout -fingerprint -sha1 | sed 's/^.*=//; s/://g' | tr 'A-F' 'a-f')"
	[[ "$sha1" =~ ^[0-9a-f]{40}$ ]] || die "cannot read the SHA-1 fingerprint of $cert"
	identity="$sha1"
	keychain=(--keychain "$MACOS_SIGN_KEYCHAIN")
else
	echo "MACOS_SIGN_KEYCHAIN is unset: signing ad-hoc, not with the release identity"
fi

# sign <identifier> <path>
sign() {
	codesign --force --sign "$identity" ${keychain[@]+"${keychain[@]}"} \
		--options runtime --timestamp=none --identifier "$1" "$2"
}

# check <identifier> <path> verifies the signature, the hardened runtime and, for a
# release, the certificate.
check() {
	local req="identifier \"$1\""
	[ -z "$sha1" ] || req="$req and certificate leaf = H\"$sha1\""
	codesign --verify --strict "$2" || die "$2: signature does not verify"
	codesign --verify --strict -R="$req" "$2" || die "$2: signature does not meet $req"
	# Captured first: grep -q exits early and pipefail fails on the broken pipe.
	local out
	if [ -n "$sha1" ]; then
		out="$(codesign -d -r- "$2" 2>&1)"
		grep -qF "certificate leaf = H\"$sha1\"" <<<"$out" ||
			die "$2: designated requirement does not name the release certificate"
	fi
	out="$(codesign --display --verbose=1 "$2" 2>&1)"
	grep -Eq '^CodeDirectory .*flags=0x[0-9a-f]+\([^)]*runtime' <<<"$out" ||
		die "$2: no hardened runtime"
	echo "signed $2 as $1${sha1:+ with the release certificate $sha1}"
}

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

fingerprint() {
	[ -z "$sha1" ] || grep -aqF "$sha1" "$1" ||
		die "$1 does not embed the release certificate $sha1: build it with MACOS_RELEASE=1"
}

for arch in $archs; do
	if [ "$mode" = cli ]; then
		cli="$bin/localport-darwin-$arch"
		[ -f "$cli" ] || die "$cli is missing"
		fingerprint "$cli"
		sign io.localport.localport "$cli"
		check io.localport.localport "$cli"
		continue
	fi

	exe="$bin/localport-app-darwin-$arch"
	[ -f "$exe" ] || die "$exe is missing"
	fingerprint "$exe"
	rm -rf "${work:?}/$arch"
	app="$work/$arch/Localport.app"
	mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
	sed "s/@VERSION@/$version/g" "$root/packaging/macos/Info.plist.in" >"$app/Contents/Info.plist"
	install -m 0644 "$root/packaging/macos/AppIcon.icns" "$app/Contents/Resources/AppIcon.icns"
	cp "$exe" "$app/Contents/MacOS/localport"
	chmod 0755 "$app/Contents/MacOS/localport"
	sign io.localport.session "$app"
	check io.localport.session "$app"

	find "$app" -exec env TZ=UTC touch -h -t "$stamp" {} +
	(cd "$work/$arch" && find Localport.app | LC_ALL=C sort) |
		tar -C "$work/$arch" --no-mac-metadata --uid 0 --gid 0 --uname root --gname wheel \
			--format ustar --options gzip:!timestamp -n -T - -czf "$bin/Localport.app-darwin-$arch.tar.gz"
done
