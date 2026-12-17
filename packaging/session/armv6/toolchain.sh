#!/usr/bin/env bash
# Builds the ARMv6 hard-float glibc cross toolchain and the libpam sysroot
# for the 32-bit ARM glibc localport-session build (Raspberry Pi OS on
# Pi Zero and Pi 1). Linux hosts only; CI runs it and caches <dir>.
#
#   packaging/session/armv6/toolchain.sh <dir>
#
# Output:
#   <dir>/armv6-rpi-linux-gnueabihf   crosstool-ng toolchain: ARMv6, VFP,
#                                     hard float, glibc 2.36, gcc 12
#   <dir>/pam                         libpam headers and libraries from
#                                     Raspbian bookworm (ARMv6 armhf)
#
# crosstool-ng verifies every source tarball it downloads against the
# digests it ships (CT_VERIFY_DOWNLOAD_DIGEST). libpam comes from Raspbian
# bookworm because its libpam needs glibc 2.34 at most, under the toolchain's
# 2.36, and Raspbian is the ARMv6 armhf build Raspberry Pi OS ships. Packages
# are verified as apt does, from InRelease signed by raspbian-archive-keyring.gpg
# (A0DA38D0D76E8B5D638872819165938D90FDDD2E). The pool keeps only current
# versions, so none is pinned.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
dir="${1:?usage: toolchain.sh <dir>}"
mkdir -p "$dir"
dir="$(cd "$dir" && pwd)"

readonly target=armv6-rpi-linux-gnueabihf
readonly ctng_version=1.29.0
readonly ctng_sha256=1e0c5efcf2af674993b74a1783fe78727c8d34b500ebab07eb1bb0a45c8fcc87
readonly raspbian=https://archive.raspbian.org/raspbian
readonly index=main/binary-armhf/Packages.xz
readonly packages="libpam0g libpam0g-dev libaudit1 libcap-ng0"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

fetch() {
	# fetch <url> <sha256> <file>
	curl -fsSL --proto '=https' --retry 3 -o "$3" "$1"
	echo "$2  $3" | sha256sum --check --strict --quiet -
}

if [ ! -x "$dir/$target/bin/$target-gcc" ]; then
	echo ">>> crosstool-ng $ctng_version"
	fetch "https://github.com/crosstool-ng/crosstool-ng/releases/download/crosstool-ng-$ctng_version/crosstool-ng-$ctng_version.tar.xz" \
		"$ctng_sha256" "$work/ctng.tar.xz"
	tar -xJf "$work/ctng.tar.xz" -C "$work"
	(cd "$work/crosstool-ng-$ctng_version" &&
		./configure --prefix="$work/ctng" >/dev/null &&
		make -s >/dev/null &&
		make -s install >/dev/null)

	echo ">>> toolchain $target"
	mkdir -p "$work/build"
	(cd "$work/build" &&
		"$work/ctng/bin/ct-ng" defconfig DEFCONFIG="$here/crosstool.defconfig" &&
		CT_PREFIX="$dir" "$work/ctng/bin/ct-ng" build) || {
		tail -n 200 "$work/build/build.log" >&2 || true
		exit 1
	}
fi

echo ">>> libpam sysroot"
curl -fsSL --proto '=https' --retry 3 -o "$work/InRelease" "$raspbian/dists/bookworm/InRelease"
gpgv --keyring "$here/raspbian-archive-keyring.gpg" --output - "$work/InRelease" >"$work/Release"
sum="$(awk -v f="$index" '/^SHA256:/ { s = 1; next } /^[^ ]/ { s = 0 } s && $3 == f { print $1 }' "$work/Release")"
[ -n "$sum" ] || { echo "error: the bookworm Release lists no $index" >&2; exit 1; }
fetch "$raspbian/dists/bookworm/$index" "$sum" "$work/Packages.xz"
xz -dc "$work/Packages.xz" >"$work/Packages"
rm -rf "$dir/pam"
mkdir -p "$dir/pam"
for p in $packages; do
	read -r path sum < <(awk -v p="$p" '
		/^Package: / { in_p = ($2 == p) }
		in_p && /^Filename: / { f = $2 }
		in_p && /^SHA256: / { s = $2 }
		/^$/ { if (in_p && f != "" && s != "") { print f, s; exit } in_p = 0; f = s = "" }
		END { if (in_p && f != "" && s != "") print f, s }' "$work/Packages") || true
	[ -n "${sum:-}" ] || { echo "error: the bookworm armhf index lists no $p" >&2; exit 1; }
	echo "$p: $path"
	fetch "$raspbian/$path" "$sum" "$work/pkg.deb"
	dpkg-deb -x "$work/pkg.deb" "$dir/pam"
	unset path sum
done
# The -dev symlinks are absolute (/lib/...); point them into the sysroot.
for l in "$dir"/pam/usr/lib/arm-linux-gnueabihf/*.so; do
	t="$(readlink "$l")"
	case "$t" in
	/*) ln -sfn "../../..$t" "$l" ;;
	esac
done
[ -e "$dir/pam/usr/lib/arm-linux-gnueabihf/libpam.so" ] || {
	echo "error: libpam.so does not resolve in $dir/pam" >&2
	exit 1
}
echo "toolchain ready in $dir"
