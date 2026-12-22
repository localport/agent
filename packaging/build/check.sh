#!/bin/sh
# Checks that a Linux localport build has the hardening of build.sh, links only
# libc and loads libpam at run time. The ELF is inspected because Go records no
# C or linker flags with -trimpath.
#
#   packaging/build/check.sh <binary> glibc|musl [glibc floor] [arm cpu]
#
# glibc floor  newest glibc symbol version allowed, such as 2.17
# arm cpu      the required Tag_CPU_arch, such as v6
#
# READELF, OBJDUMP and GO replace the tools of the same name.
set -eu

bin="${1:?usage: check.sh <binary> glibc|musl [glibc floor] [arm cpu]}"
libc="${2:?usage: check.sh <binary> glibc|musl [glibc floor] [arm cpu]}"
floor="${3-}"
cpu="${4-}"
readelf="${READELF:-readelf}"
objdump="${OBJDUMP:-objdump}"
go="${GO:-go}"

die() { printf 'error: %s: %s\n' "$bin" "$*" >&2; exit 1; }

[ -f "$bin" ] || die "missing"
case "$libc" in glibc | musl) ;; *) die "libc must be glibc or musl, not $libc" ;; esac

# Captured first: a failing tool inside an if pipeline would read as a pass.
info=$("$go" version -m "$bin") || die "$go version -m failed"

# setting KEY prints a build setting. Go quotes a value with spaces.
setting() { printf '%s\n' "$info" | sed -n "s/^[[:space:]]*build[[:space:]]*$1=//p" | sed 's/^"\(.*\)"$/\1/'; }
has_word() { case " $1 " in *" $2 "*) return 0 ;; esac; return 1; }

[ "$(setting CGO_ENABLED)" = 1 ] || die "not built with cgo"
tags=$(setting -tags | tr ',' ' ')
for t in pam netgo; do has_word "$tags" "$t" || die "built without the $t tag"; done
header=$("$readelf" -h "$bin") || die "$readelf -h failed"
dynamic=$("$readelf" -d "$bin") || die "$readelf -d failed"
segments=$("$readelf" -lW "$bin") || die "$readelf -l failed"
symbols=$("$objdump" -T "$bin") || die "$objdump -T failed"

# Go has no PIE on linux/mips and linux/mipsle (internal/platform/supported.go).
mips=
if printf '%s\n' "$header" | grep -Eq 'Machine:[[:space:]]+MIPS'; then
	mips=1
	[ "$(setting -buildmode)" = exe ] || die "built with -buildmode=$(setting -buildmode), want exe on MIPS"
	printf '%s\n' "$header" | grep -Eq 'Type:[[:space:]]+EXEC' || die "not an executable"
else
	[ "$(setting -buildmode)" = pie ] || die "built with -buildmode=$(setting -buildmode), want pie"
	printf '%s\n' "$header" | grep -Eq 'Type:[[:space:]]+DYN' || die "not a PIE"
fi
printf '%s\n' "$dynamic" | grep -Eq '\((FLAGS|FLAGS_1)\).*(BIND_NOW|NOW)' || die "no immediate binding (BIND_NOW)"
printf '%s\n' "$segments" | grep -q 'GNU_RELRO' || die "no RELRO segment"
stack=$(printf '%s\n' "$segments" | awk '$1 == "GNU_STACK" { print $(NF-1) }')
[ -n "$stack" ] || die "no GNU_STACK segment"
case "$stack" in *E*) die "executable stack ($stack)" ;; esac
printf '%s\n' "$symbols" | grep -qw '__stack_chk_fail' || die "no stack protector (__stack_chk_fail)"
if [ "$libc" = glibc ]; then
	printf '%s\n' "$symbols" | grep -Eq '[[:space:]]__[a-z0-9_]+_chk$' || die "no fortified call (__*_chk)"
fi

printf '%s\n' "$symbols" | grep -qw 'dlopen' || die "imports no dlopen"
needed=$(printf '%s\n' "$dynamic" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p')
for lib in $needed; do
	case "$libc:$lib" in
	*:libpam*) die "links $lib; the PAM binding loads it at run time" ;;
	glibc:libc.so.6 | glibc:libdl.so.2 | glibc:libpthread.so.0 | glibc:librt.so.1 | glibc:ld-linux*.so.*) ;;
	# glibc names the loader ld.so.1 on MIPS.
	glibc:ld.so.1) [ -n "$mips" ] || die "needs $lib" ;;
	# Alpine names musl libc.musl-<arch>.so.1, OpenWrt libc.so.
	musl:libc.musl-*.so.1 | musl:libc.so) ;;
	*) die "needs $lib" ;;
	esac
done

if [ "$libc" = glibc ]; then
	[ -n "$floor" ] || die "a glibc build needs a glibc floor"
	max=$(printf '%s\n' "$symbols" | grep -o 'GLIBC_[0-9.]*' | sed 's/GLIBC_//' |
		sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1)
	[ -n "$max" ] || die "no GLIBC_ symbol versions; not a glibc build"
	top=$(printf '%s\n%s\n' "$max" "$floor" | sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1)
	[ "$top" = "$floor" ] || die "needs GLIBC_$max, floor is $floor"
fi

if [ -n "$cpu" ]; then
	got=$("$readelf" -A "$bin" | sed -n 's/^ *Tag_CPU_arch: *//p')
	[ "$got" = "$cpu" ] || die "Tag_CPU_arch is '${got:-none}', want $cpu"
fi

echo "$bin: $libc build checked${floor:+, glibc floor $floor}${cpu:+, Tag_CPU_arch $cpu}"
