#!/usr/bin/env bash
# OpenWrt upgrade check (`make test-openwrt-upgrade`). Builds the OpenWrt
# package of the working tree as releases 0.0.1 to 0.0.3 with the pinned
# OpenWrt SDK (packaging/openwrt/sdk.sh, x86_64), writes the packages and
# scripts/test-openwrt-guest.sh into the pinned OpenWrt x86-64 combined image,
# and boots it under QEMU with procd as PID 1. The guest runs the steps from
# /etc/rc.local, prints them on the serial console and powers off; this
# script fails unless the console shows the guest's ok line.
#
# Environment (the Makefile sets the image):
#   DEBIAN_IMAGE       base of the builder (linux/amd64) and QEMU images
#   OPENWRT_PACKAGES   a directory for the three packages: when it holds all
#                      three, the build is skipped and they are booted as
#                      they are (empty it after changing the code); otherwise
#                      they are built into it. Default: a temporary directory.
#
# Needs Docker. The SDK runs as linux/amd64, emulated on other hosts, and
# QEMU emulates x86-64 without KVM. Kept between runs, so only the first run
# builds the SDK's host Go: the Docker volume localport-openwrt-sdk-<release>
# (the SDK, its downloads, host Go and the Go build cache) and the images
# localport-openwrt-builder and localport-openwrt-qemu.
# `make test-openwrt-upgrade-clean` removes them. The SDK builds its host Go
# with the official Go toolchain in the builder image (sdk.sh
# GO_BOOTSTRAP_ROOT), not with the golang feed's bootstrap chain. Every other
# container and file the check created is removed at the end.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
: "${DEBIAN_IMAGE:?}"

readonly openwrt=25.12.6
readonly image=openwrt-$openwrt-x86-64-generic-ext4-combined.img.gz
readonly image_sha256=f8538784d0288b4133a99ac2a68443e4922ffde6343e80df56a5882364b9d499
readonly image_url=https://downloads.openwrt.org/releases/$openwrt/targets/x86/64/$image
readonly go_version=1.27.4
readonly go_sha256=7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840
readonly cache=localport-openwrt-sdk-$openwrt
readonly builder=localport-openwrt-builder:$openwrt-go$go_version
readonly qemu=localport-openwrt-qemu:$openwrt

case "$(docker info -f '{{.Architecture}}')" in
x86_64 | amd64) host_platform=linux/amd64 ;;
aarch64 | arm64) host_platform=linux/arm64 ;;
*) echo "unsupported Docker host architecture" >&2; exit 1 ;;
esac

id="localport-openwrt-$$"
work="$(mktemp -d)"
# shellcheck disable=SC2329 # invoked by the EXIT trap
cleanup() {
	local status=$?
	docker rm -f "$id" >/dev/null 2>&1 || true
	rm -rf "$work"
	exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

pkg="${OPENWRT_PACKAGES:-$work/pkg}"
mkdir -p "$pkg"
pkg="$(cd "$pkg" && pwd)"
built=1
for v in 1 2 3; do
	[ -s "$pkg/localport-0.0.$v.apk" ] || built=
done

echo ">>> images"
# Docker's layer cache makes these instant after the first run.
printf '%s\n' "FROM $DEBIAN_IMAGE" \
	"RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -qq -y --no-install-recommends build-essential ca-certificates curl file gawk gettext git libncurses-dev python3 python3-setuptools rsync unzip wget zstd >/dev/null && rm -rf /var/lib/apt/lists/*" \
	"RUN curl -fsSL --proto '=https' -o /tmp/go.tgz https://go.dev/dl/go$go_version.linux-amd64.tar.gz && echo '$go_sha256  /tmp/go.tgz' | sha256sum --check --strict --quiet - && tar -C /usr/local -xzf /tmp/go.tgz && rm /tmp/go.tgz" \
	"RUN git config --system --add safe.directory /src" |
	docker build -q --platform linux/amd64 -t "$builder" - >/dev/null
printf '%s\n' "FROM $DEBIAN_IMAGE" \
	"RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -qq -y --no-install-recommends e2fsprogs fdisk qemu-system-x86 >/dev/null && rm -rf /var/lib/apt/lists/*" |
	docker build -q --platform "$host_platform" -t "$qemu" - >/dev/null

if [ -n "$built" ]; then
	echo ">>> using the packages in $pkg"
else
	# sdk.sh packages `git archive HEAD`, so the working tree, untracked files
	# included and ignored ones left out, is committed to a scratch repository.
	echo ">>> snapshot the working tree"
	mkdir "$work/src"
	# shellcheck disable=SC2016 # the sh -c script expands its own arguments
	(cd "$root" && git ls-files -z -co --exclude-standard | xargs -0 sh -c 'for f; do if [ -e "$f" ]; then printf "%s\0" "$f"; fi; done' sh | tar --null -T - -cf -) |
		tar -xf - -C "$work/src"
	git -C "$work/src" init -q
	git -C "$work/src" add -A
	git -C "$work/src" -c user.name=upgrade-check -c user.email=upgrade-check@invalid commit -q -m snapshot

	echo ">>> build the OpenWrt package 0.0.1 to 0.0.3 (SDK $openwrt, x86_64)"
	# shellcheck disable=SC2016 # expands in the container
	docker run --rm --name "$id" --platform linux/amd64 -v "$work/src:/src" -v "$pkg:/out" -v "$cache:/sdk" \
		-e SDK_DIR=/sdk -e GO_BOOTSTRAP_ROOT=/usr/local/go -e GO_BUILD_CACHE=/sdk/go-build \
		-e HOST_IDS="$(id -u):$(id -g)" "$builder" bash -euc '
		for v in 1 2 3; do
			/src/packaging/openwrt/sdk.sh build x86_64 0.0.$v /tmp/out-$v >/tmp/build.log 2>&1 || { tail -n 80 /tmp/build.log; exit 1; }
			cp /tmp/out-$v/localport-openwrt-x86_64.apk /out/localport-0.0.$v.apk
		done
		chown -R "$HOST_IDS" /out'
fi

echo ">>> prepare the OpenWrt $openwrt image"
curl -fsSL --proto '=https' --retry 3 -o "$work/$image" "$image_url"
echo "$image_sha256  $work/$image" | shasum -a 256 --check --strict --quiet - || { echo "$image: checksum mismatch" >&2; exit 1; }
cp "$root/scripts/test-openwrt-guest.sh" "$work/guest.sh"

# The root partition grows by 512 MiB for the packages; debugfs writes the
# files into it, so no loop device or mount is needed. QEMU's serial console
# is the guest's /dev/console, which the guest's output reaches. QEMU runs on
# the Docker host's platform, never itself emulated.
# shellcheck disable=SC2016 # expands in the container
docker run --rm --name "$id" --platform "$host_platform" -v "$work:/w" -v "$pkg:/w/pkg:ro" "$qemu" bash -euc '
	cd /w
	gunzip -c '"$image"' >openwrt.img || [ $? -eq 2 ] # trailing signature block
	# root: the start and size in sectors of partition 2.
	root() { sfdisk -d openwrt.img | sed -n "s/^openwrt.img2 : start= *\([0-9]*\), size= *\([0-9]*\).*/\1 \2/p"; }
	truncate -s +512M openwrt.img
	echo ", +" | sfdisk -q -N 2 --no-reread --no-tell-kernel openwrt.img
	read -r start size <<<"$(root)"
	[ -n "$size" ] || { sfdisk -d openwrt.img; exit 1; }
	dd if=openwrt.img of=root.img bs=512 skip="$start" count="$size" status=none
	e2fsck -fy root.img >/dev/null || [ $? -le 1 ]
	resize2fs -f root.img >/dev/null 2>&1
	{
		echo "mkdir /root/lp"
		for f in pkg/localport-0.0.1.apk pkg/localport-0.0.2.apk pkg/localport-0.0.3.apk guest.sh; do
			echo "write $f /root/lp/$(basename "$f")"
		done
		echo "sif /root/lp/guest.sh mode 0100755"
		echo "rm /etc/rc.local"
		echo "write rc.local /etc/rc.local"
		echo "sif /etc/rc.local mode 0100755"
	} >debugfs.cmd
	printf "#!/bin/sh\n/root/lp/guest.sh >/dev/console 2>&1\npoweroff\nexit 0\n" >rc.local
	debugfs -w -f debugfs.cmd root.img >/dev/null 2>&1
	dd if=root.img of=openwrt.img bs=512 seek="$start" conv=notrunc status=none
	rm root.img
	timeout 1800 qemu-system-x86_64 -M pc -m 1024 -smp 2 -nographic -no-reboot -nic none \
		-drive file=openwrt.img,format=raw >console.log 2>&1 || echo "qemu exited $?" >>console.log
'
grep -aE '^(--- openwrt|FAIL)' "$work/console.log" || true
if ! grep -aq '^--- openwrt: ok' "$work/console.log"; then
	echo "FAIL: the guest did not finish; console tail:" >&2
	tail -n 80 "$work/console.log" >&2
	exit 1
fi
echo ">>> OpenWrt upgraded and removed cleanly"
