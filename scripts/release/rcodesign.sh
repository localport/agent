#!/usr/bin/env bash
# Prints the path of rcodesign, which signs macOS code on Linux and macOS. The
# release archive is kept in bin/tools and its SHA-256 checked on every run.
set -euo pipefail

readonly version=0.29.0
root="$(cd "$(dirname "$0")/../.." && pwd)"

case "$(uname -s)-$(uname -m)" in
Linux-x86_64) target=x86_64-unknown-linux-musl sha256=dbe85cedd8ee4217b64e9a0e4c2aef92ab8bcaaa41f20bde99781ff02e600002 ;;
Linux-aarch64) target=aarch64-unknown-linux-musl sha256=4af92c87ddf52f5f2d1258a3b4e56c7dcb8f1b2468df744976c5f139e031961f ;;
Darwin-arm64) target=aarch64-apple-darwin sha256=d1a532150adaf90048260d76359261aa716abafc45c53c5dc18845029184334a ;;
Darwin-x86_64) target=x86_64-apple-darwin sha256=14ef11bedd51a8d95eafd767939ae96d5900e5a61511bef75bb21db6e7c74140 ;;
*) echo "error: no rcodesign build for $(uname -s) $(uname -m)" >&2; exit 1 ;;
esac

name="apple-codesign-$version-$target"
tools="$root/bin/tools"
archive="$tools/$name.tar.gz"
hash_of() { openssl dgst -sha256 "$1" | sed 's/^.*= *//'; }

mkdir -p "$tools"
if [ ! -f "$archive" ] || [ "$(hash_of "$archive")" != "$sha256" ]; then
	curl -fsSL --proto '=https' --retry 3 -o "$archive" \
		"https://github.com/indygreg/apple-platform-rs/releases/download/apple-codesign%2F$version/$name.tar.gz"
	got="$(hash_of "$archive")"
	[ "$got" = "$sha256" ] || { echo "error: $name.tar.gz has SHA-256 $got, want $sha256" >&2; exit 1; }
fi
# An unpacked copy from an earlier run is not covered by the hash.
rm -rf "${tools:?}/$name"
tar -xzf "$archive" -C "$tools"
echo "$tools/$name/rcodesign"
