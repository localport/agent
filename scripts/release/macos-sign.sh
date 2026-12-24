#!/usr/bin/env bash
# Signs the darwin files in <bin-dir> with the hardened runtime.
#
#   macos-sign.sh app <bin-dir>
#       wraps localport-app-darwin-<arch> in Localport.app, signs it as
#       io.localport.session and packs Localport.app-darwin-<arch>.tar.gz
#   macos-sign.sh cli <bin-dir>
#       signs localport-darwin-<arch> as io.localport.localport
#
# VERSION            release tag; sets the app's version, else 0.0.0
# MACOS_SIGN_P12     PKCS#12 file with the release identity, on Linux or macOS;
#                    unset signs ad-hoc, on macOS only
# MACOS_SIGN_P12_PASSWORD_FILE
#                    file with the password of MACOS_SIGN_P12
# MACOS_SIGN_CERT    release certificate (PEM), by default
#                    release/keys/macos-signing.pem
# SOURCE_DATE_EPOCH  time of the packed files, by default HEAD's commit time
#
# With an identity, a binary not built with MACOS_RELEASE=1 is refused. The
# signatures are checked on macOS by macos-verify.sh.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
mode="${1:?usage: macos-sign.sh app|cli <bin-dir>}"
bin="$(cd "${2:?usage: macos-sign.sh app|cli <bin-dir>}" && pwd)"
cert="${MACOS_SIGN_CERT:-$root/release/keys/macos-signing.pem}"
archs="amd64 arm64"

die() { printf 'error: %s\n' "$*" >&2; exit 1; }

case "$mode" in app | cli) ;; *) die "usage: macos-sign.sh app|cli <bin-dir>" ;; esac

version=0.0.0
if [[ "${VERSION:-}" =~ ^v([0-9]+\.[0-9]+\.[0-9]+)(-.*)?$ ]]; then
	version="${BASH_REMATCH[1]}"
fi

epoch="${SOURCE_DATE_EPOCH:-$(git -C "$root" log -1 --format=%ct)}"
[[ "$epoch" =~ ^[0-9]+$ ]] || die "SOURCE_DATE_EPOCH is not a number of seconds: $epoch"

sha1=""
if [ -n "${MACOS_SIGN_P12:-}" ]; then
	[ -s "$cert" ] || die "$cert is missing: a maintainer creates the macOS signing certificate once, before the first macOS release (RELEASING.md, Keys)"
	sha1="$(openssl x509 -in "$cert" -noout -fingerprint -sha1 | sed 's/^.*=//; s/://g' | tr 'A-F' 'a-f')"
	[[ "$sha1" =~ ^[0-9a-f]{40}$ ]] || die "cannot read the SHA-1 fingerprint of $cert"
	identity=(--p12-file "$MACOS_SIGN_P12" --p12-password-file "${MACOS_SIGN_P12_PASSWORD_FILE:?required with MACOS_SIGN_P12}")
	rcodesign="$("$root/scripts/release/rcodesign.sh")"
	info="$("$rcodesign" analyze-certificate "${identity[@]}")" || die "cannot read MACOS_SIGN_P12"
	got="$(sed -n 's/^SHA-1 fingerprint: *//p' <<<"$info")"
	[ "$got" = "$sha1" ] || die "MACOS_SIGN_P12 holds certificate ${got:-none}, want $sha1 ($cert)"
else
	[ "$(uname -s)" = Darwin ] || die "ad-hoc signing needs macOS; set MACOS_SIGN_P12 to sign with an identity"
	echo "MACOS_SIGN_P12 is unset: signing ad-hoc, not with the release identity"
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# requirement <identifier> <file> compiles the code requirement
# `identifier "<identifier>" and certificate leaf = H"<sha1>"` as `csreq -b` does.
# rcodesign derives one only from a certificate Apple issued.
requirement() {
	python3 -I - "$1" "$sha1" "$2" <<'PY'
import struct, sys

identifier, sha1, out = sys.argv[1].encode(), bytes.fromhex(sys.argv[2]), sys.argv[3]
AND, IDENTIFIER, ANCHOR_HASH, LEAF = 6, 2, 4, 0


def data(b):
    return struct.pack(">I", len(b)) + b + b"\0" * (-len(b) % 4)


expr = struct.pack(">II", AND, IDENTIFIER) + data(identifier)
expr += struct.pack(">II", ANCHOR_HASH, LEAF) + data(sha1)
with open(out, "wb") as f:
    f.write(struct.pack(">III", 0xFADE0C00, 12 + len(expr), 1) + expr)
PY
}

# sign <identifier> <path>
sign() {
	if [ -z "$sha1" ]; then
		codesign --force --sign - --options runtime --timestamp=none --identifier "$1" "$2"
		codesign --verify --strict "$2" || die "$2: signature does not verify"
		return
	fi
	requirement "$1" "$work/requirement"
	"$rcodesign" sign "${identity[@]}" --timestamp-url none --code-signature-flags runtime \
		--binary-identifier "$1" --code-requirements-file "$work/requirement" "$2"
	echo "signed $2 as $1 with certificate $sha1"
}

# pack <dir> <archive> packs <dir>/Localport.app; equal input gives equal bytes.
pack() {
	python3 -I - "$1" "$2" "$epoch" <<'PY'
import gzip, os, sys, tarfile

src, out, epoch = sys.argv[1], sys.argv[2], int(sys.argv[3])


def normalize(info):
    info.uid, info.gid, info.uname, info.gname = 0, 0, "root", "wheel"
    info.mtime = epoch
    info.mode = 0o755 if info.isdir() or info.mode & 0o100 else 0o644
    return info


with open(out, "wb") as raw, gzip.GzipFile("", "wb", 9, raw, mtime=0) as gz:
    with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        tar.add(os.path.join(src, "Localport.app"), "Localport.app", filter=normalize)
PY
}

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
		continue
	fi

	exe="$bin/localport-app-darwin-$arch"
	[ -f "$exe" ] || die "$exe is missing"
	fingerprint "$exe"
	app="$work/$arch/Localport.app"
	mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
	sed "s/@VERSION@/$version/g" "$root/packaging/macos/Info.plist.in" >"$app/Contents/Info.plist"
	install -m 0644 "$root/packaging/macos/AppIcon.icns" "$app/Contents/Resources/AppIcon.icns"
	install -m 0755 "$exe" "$app/Contents/MacOS/localport"
	sign io.localport.session "$app"
	pack "$work/$arch" "$bin/Localport.app-darwin-$arch.tar.gz"
done
