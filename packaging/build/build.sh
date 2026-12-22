#!/bin/sh
# Builds and checks localport for one Linux target. Runs in
# packaging/build/Dockerfile.
#
#   build.sh <out> glibc|musl amd64|arm64|arm
#
# CC           the cross compiler, for glibc
# LDFLAGS      added to go build -ldflags
# BUILDVCS     go build -buildvcs, auto by default
# GLIBC_FLOOR  newest glibc symbol version allowed, for glibc
set -eu

out="${1:?usage: build.sh <out> glibc|musl <goarch>}"
libc="${2:?}"
arch="${3:?}"

# The OpenSSF hardening flags for C. Branch protection has these limits:
#   amd64, arm64  no IBT or BTI, since Go's objects lack the property notes
#   arm64 glibc   no PAC, which the toolchain's binutils 2.29.1 cannot assemble
# On arm, stack clash protection covers only large frames, alloca and VLAs.
cflags="-O2 -Wall -Wformat=2 -Werror=format-security -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -fstrict-flex-arrays=3 -fstack-protector-strong -fstack-clash-protection -ftrivial-auto-var-init=zero"
case "$arch" in
amd64) cflags="$cflags -fcf-protection=full" ;;
arm64) [ "$libc" = musl ] && cflags="$cflags -mbranch-protection=standard" ;;
arm) export GOARM=6 ;;
*) echo "build.sh: unknown arch $arch" >&2; exit 2 ;;
esac

CGO_ENABLED=1 GOOS=linux GOARCH="$arch" \
	CGO_CFLAGS="$cflags" \
	CGO_LDFLAGS="-Wl,-z,noexecstack -Wl,-z,relro -Wl,-z,now -Wl,--as-needed -Wl,--no-copy-dt-needed-entries" \
	go build -trimpath -buildvcs="${BUILDVCS:-auto}" -buildmode=pie -tags "pam netgo" \
	-ldflags "${LDFLAGS:-} -linkmode=external -bindnow" -o "$out" ./cmd/localport

# Alpine's armhf start files and libgcc.a are ARMv6KZ (ARM1176), which the
# linker merges into the binary's attribute; crosstool-NG builds plain ARMv6.
cpu=
if [ "$arch" = arm ]; then
	cpu=v6
	[ "$libc" = musl ] && cpu=v6KZ
fi
packaging/build/check.sh "$out" "$libc" "${GLIBC_FLOOR:-}" "$cpu"
