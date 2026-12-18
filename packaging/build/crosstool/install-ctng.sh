#!/bin/sh
# Builds crosstool-NG into ~/ctng from its release tarball, checked against
# the digest below.
set -eu

version=1.29.0
sha256=1e0c5efcf2af674993b74a1783fe78727c8d34b500ebab07eb1bb0a45c8fcc87

cd "$HOME"
curl -fsSL --proto '=https' --retry 3 -o ctng.tar.xz \
	"https://github.com/crosstool-ng/crosstool-ng/releases/download/crosstool-ng-$version/crosstool-ng-$version.tar.xz"
echo "$sha256  ctng.tar.xz" | sha256sum --check --strict --quiet -
tar -xJf ctng.tar.xz
cd "crosstool-ng-$version"
./configure --prefix="$HOME/ctng" >/dev/null
make -s >/dev/null
make -s install >/dev/null
cd "$HOME"
rm -rf ctng.tar.xz "crosstool-ng-$version"
