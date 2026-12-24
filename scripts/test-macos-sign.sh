#!/usr/bin/env bash
# Signs the darwin release files with a throwaway certificate as a release does,
# and checks that macos-verify.sh accepts them and refuses wrong signatures
# (`make test-macos-sign`). macOS only. Replaces the darwin files in bin/.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
release="$root/scripts/release"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

"$root/scripts/macos-test-identity.sh" "$work/id"
"$root/scripts/macos-test-identity.sh" "$work/other"
export MACOS_SIGN_CERT="$work/id/cert.pem"
export MACOS_SIGN_P12="$work/id/identity.p12" MACOS_SIGN_P12_PASSWORD_FILE="$work/id/password"
build() { make -C "$root" --no-print-directory "$@" VERSION=v0.0.1 MACOS_RELEASE=1 MACOS_SIGNING_CERT="$MACOS_SIGN_CERT"; }

# refused <reason> <command>...
refused() {
	local reason="$1" out
	shift
	if out="$("$@" 2>&1)"; then fail "accepted, want: $reason"; fi
	grep -qF "$reason" <<<"$out" || fail "refused for the wrong reason, want: $reason; got: $out"
	echo "refused: $reason"
}

build build-darwin
"$release/macos-verify.sh" "$root/bin"
arch="$(uname -m)"
"$root/bin/localport-darwin-${arch/x86_64/amd64}" version >/dev/null || fail "the signed CLI does not run"

refused "localport-darwin-amd64: signature does not meet" \
	env MACOS_SIGN_CERT="$work/other/cert.pem" "$release/macos-verify.sh" "$root/bin"
refused "MACOS_SIGN_P12 holds certificate" \
	env MACOS_SIGN_P12="$work/other/identity.p12" MACOS_SIGN_P12_PASSWORD_FILE="$work/other/password" \
	"$release/macos-sign.sh" cli "$root/bin"

rcodesign="$("$release/rcodesign.sh")"
# resign <rcodesign flag>... signs a copy of the amd64 CLI in $work/bad.
resign() {
	mkdir -p "$work/bad"
	cp "$root"/bin/localport-darwin-* "$work/bad/"
	codesign --remove-signature "$work/bad/localport-darwin-amd64"
	"$rcodesign" sign --p12-file "$MACOS_SIGN_P12" --p12-password-file "$MACOS_SIGN_P12_PASSWORD_FILE" \
		--timestamp-url none --binary-identifier io.localport.localport "$@" "$work/bad/localport-darwin-amd64" >/dev/null 2>&1
}
resign --code-signature-flags runtime
refused "the designated requirement is not" "$release/macos-verify.sh" "$work/bad"
/usr/bin/csreq -b "$work/requirement" -r="$(codesign -d -r- "$root/bin/localport-darwin-amd64" 2>/dev/null | sed 's/^designated => //')"
resign --code-requirements-file "$work/requirement"
refused "no hardened runtime" "$release/macos-verify.sh" "$work/bad"

# Correctly signed CLIs with a wrong app inside: signed ad-hoc, then embedded twice.
for a in amd64 arm64; do
	mkdir "$work/app-$a"
	tar -xzf "$root/bin/Localport.app-darwin-$a.tar.gz" -C "$work/app-$a"
	codesign --force --sign - --options runtime --identifier io.localport.session "$work/app-$a/Localport.app" 2>/dev/null
	tar --no-mac-metadata --format ustar -czf "$root/bin/Localport.app-darwin-$a.tar.gz" -C "$work/app-$a" Localport.app
done
build build-darwin-cli sign-darwin-cli >/dev/null 2>&1
refused "Localport.app in localport-darwin-amd64: signature does not meet" "$release/macos-verify.sh" "$root/bin"
for a in amd64 arm64; do
	cp "$root/bin/Localport.app-darwin-$a.tar.gz" "$work/app.tar.gz"
	cat "$work/app.tar.gz" >>"$root/bin/Localport.app-darwin-$a.tar.gz"
done
build build-darwin-cli sign-darwin-cli >/dev/null 2>&1
refused "embeds 2 Localport.app archives, want 1" "$release/macos-verify.sh" "$root/bin"
echo "macos signing: ok"
