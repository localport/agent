#!/bin/sh
# Checks one Linux localport-session build.
#
#   packaging/session/check.sh <binary> <tags> [glibc floor] [arm arch]
#
# No build may link libpam: a build with the pam tag loads it at run time
# (dlopen), so one build serves hosts with and without libpam, and must
# import dlopen; a build without the tag has no PAM binding. With a glibc floor
# (for example 2.28), no symbol may need a newer GLIBC_ version. With an
# ARM arch (for example v6), the ELF attribute Tag_CPU_arch must name it.
# With STATIC=1 the build must have no program interpreter and no needed
# library. READELF and OBJDUMP select cross binutils; the defaults are
# readelf and objdump.
set -eu

bin="${1:?usage: check.sh <binary> <tags> [glibc floor] [arm arch]}"
tags="${2-}"
floor="${3-}"
arch="${4-}"
readelf="${READELF:-readelf}"
objdump="${OBJDUMP:-objdump}"

die() { printf 'error: %s: %s\n' "$bin" "$*" >&2; exit 1; }

[ -f "$bin" ] || die "missing"
# Captured first: a readelf failure inside an if pipeline would read as a pass.
dynamic=$("$readelf" -d "$bin") || die "$readelf -d failed"

if printf '%s\n' "$dynamic" | grep -q 'libpam'; then die "links libpam; the PAM binding loads it at run time"; fi
case ",$tags," in
*,pam,*)
	symbols=$("$objdump" -T "$bin") || die "$objdump -T failed"
	if ! printf '%s\n' "$symbols" | grep -qw 'dlopen'; then die "built with pam but imports no dlopen"; fi
	;;
esac

if [ "${STATIC-}" = 1 ]; then
	headers=$("$readelf" -l "$bin") || die "$readelf -l failed"
	if printf '%s\n' "$headers" | grep -q 'INTERP'; then die "built static but has a program interpreter"; fi
	if printf '%s\n' "$dynamic" | grep -q 'NEEDED'; then die "built static but needs shared libraries"; fi
	echo "$bin: static"
fi

if [ -n "$floor" ]; then
	max=$("$objdump" -T "$bin" | grep -o 'GLIBC_[0-9.]*' | sed 's/GLIBC_//' |
		sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1)
	[ -n "$max" ] || die "no GLIBC_ symbol versions; not a glibc build"
	top=$(printf '%s\n%s\n' "$max" "$floor" | sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1)
	[ "$top" = "$floor" ] || die "needs GLIBC_$max, floor is $floor"
	echo "$bin: max GLIBC_$max, floor $floor"
fi

if [ -n "$arch" ]; then
	got=$("$readelf" -A "$bin" | sed -n 's/^ *Tag_CPU_arch: *//p')
	[ "$got" = "$arch" ] || die "Tag_CPU_arch is '${got:-none}', want $arch"
	echo "$bin: Tag_CPU_arch $got"
fi
