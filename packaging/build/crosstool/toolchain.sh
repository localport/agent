#!/bin/sh
# Builds the cross toolchain <target>.defconfig names into /opt/x-tools.
# crosstool-NG checks every source tarball it fetches against the digests it
# ships (CT_VERIFY_DOWNLOAD_DIGEST).
#
#   toolchain.sh amd64|arm64|armv6
set -eu

here=$(cd "$(dirname "$0")" && pwd)
target="${1:?usage: toolchain.sh amd64|arm64|armv6}"
work="$HOME/build-$target"
mkdir -p "$work" "$HOME/src"
cd "$work"
cp "$here/$target.defconfig" defconfig
"$HOME/ctng/bin/ct-ng" defconfig >/dev/null
echo "CT_LOCAL_TARBALLS_DIR=\"$HOME/src\"" >>.config
if ! "$HOME/ctng/bin/ct-ng" build >build.out 2>&1; then
	tail -n 100 build.log >&2 || tail -n 100 build.out >&2
	exit 1
fi
cd "$HOME"
rm -rf "$work"
