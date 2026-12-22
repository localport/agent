#!/bin/sh
# Tests packaging/build/check.sh on small cgo programs: the flags of build.sh pass,
# and each missing property fails with an error naming it. `make test-build-check`
# runs it in an image with the toolchains it needs.
set -u

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failures=0

cat >"$work/go.mod" <<'GO'
module buildcheck

go 1.27
GO
cat >"$work/main.go" <<'GO'
package main

/*
#cgo LDFLAGS: -ldl
#include <dlfcn.h>
#include <stdio.h>
static int run(const char *s) {
	char buf[16];
	void *h = dlopen("libpam.so.0", RTLD_NOW);
	return snprintf(buf, sizeof buf, "%s", s) + (h != NULL);
}
*/
import "C"

func main() { C.run(C.CString("x")) }
GO
cat >"$work/linkpam.go" <<'GO'
//go:build linkpam

package main

/*
#cgo LDFLAGS: -lpam
#include <security/pam_appl.h>
static int start(void) { static struct pam_conv c; pam_handle_t *h; return pam_start("x", 0, &c, &h); }
*/
import "C"

func init() { C.start() }
GO

cflags="-O2 -Wall -Wformat=2 -Werror=format-security -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -fstrict-flex-arrays=3 -fstack-protector-strong -ftrivial-auto-var-init=zero"
ldflags="-Wl,-z,noexecstack -Wl,-z,relro -Wl,-z,now"
floor=$(ldd --version | sed -n '1s/.* \([0-9][0-9.]*\)$/\1/p')

# build NAME [CFLAGS] [CGO_LDFLAGS] [TAGS] [BUILDMODE] [GO LDFLAGS]
build() {
	(cd "$work" && CGO_ENABLED=1 CGO_CFLAGS="$2" CGO_LDFLAGS="$3" \
		go build -trimpath -buildmode="$5" -tags "$4" -ldflags "-linkmode=external $6" -o "$work/$1" .) || exit 1
}

# build_mips NAME [GO LDFLAGS]: a little-endian MIPS build with Go's only
# buildmode there, hard-float as Debian's mipsel libc (OpenWrt builds
# soft-float; check.sh reads nothing that differs).
build_mips() {
	(cd "$work" && CGO_ENABLED=1 GOARCH=mipsle CC=mipsel-linux-gnu-gcc \
		CGO_CFLAGS="$cflags" CGO_LDFLAGS="$ldflags" \
		go build -trimpath -buildmode=exe -tags "pam netgo" -ldflags "-linkmode=external $2" -o "$work/$1" .) || exit 1
}

# expect NAME FLOOR WANT [LIBC] [CPU]: check.sh on NAME exits 0 when WANT is
# "pass", or fails with WANT in its error. MIPS names use the cross binutils.
expect() {
	readelf=readelf objdump=objdump
	case "$1" in mips*) readelf=mipsel-linux-gnu-readelf objdump=mipsel-linux-gnu-objdump ;; esac
	out=$(READELF="$readelf" OBJDUMP="$objdump" sh "$root/packaging/build/check.sh" "$work/$1" "${4:-glibc}" "$2" "${5:-}" 2>&1)
	rc=$?
	case "$3" in
	pass) [ "$rc" = 0 ] && return ;;
	*) [ "$rc" != 0 ] && case "$out" in *"$3"*) return ;; esac ;;
	esac
	echo "FAIL $1: exit $rc, output: $out"
	failures=$((failures + 1))
}

build hardened "$cflags" "$ldflags" "pam netgo" pie -bindnow
build exe "$cflags" "$ldflags" "pam netgo" exe -bindnow
build lazy "$cflags" "$ldflags" "pam netgo" pie "-extldflags=-Wl,-z,lazy"
build execstack "$cflags" "$ldflags" "pam netgo" pie "-bindnow -extldflags=-Wl,-z,execstack"
build norelro "$cflags" "$ldflags" "pam netgo" pie "-bindnow -extldflags=-Wl,-z,norelro"
build noprotector "-O2 -fno-stack-protector" "$ldflags" "pam netgo" pie -bindnow
build nofortify "-O2 -fstack-protector-strong -U_FORTIFY_SOURCE" "$ldflags" "pam netgo" pie -bindnow
build nonetgo "$cflags" "$ldflags" pam pie -bindnow
build linkpam "$cflags" "$ldflags" "pam netgo linkpam" pie -bindnow
# Without dlopen: C code calling only snprintf.
mkdir "$work/nodl" && cp "$work/go.mod" "$work/nodl/" &&
	printf 'package main\n\n// #include <stdio.h>\n// static int run(void) { char b[8]; return snprintf(b, sizeof b, "%%d", 1); }\nimport "C"\n\nfunc main() { C.run() }\n' >"$work/nodl/main.go"
(cd "$work/nodl" && CGO_ENABLED=1 CGO_CFLAGS="$cflags" CGO_LDFLAGS="$ldflags" \
	go build -trimpath -buildmode=pie -tags "pam netgo" -ldflags "-linkmode=external -bindnow" -o "$work/nodlopen" .) || exit 1
# Without cgo: a program with no C code.
mkdir "$work/pure" && cp "$work/go.mod" "$work/pure/" && printf 'package main\n\nfunc main() {}\n' >"$work/pure/main.go"
(cd "$work/pure" && CGO_ENABLED=0 go build -trimpath -buildmode=pie -tags "pam netgo" -o "$work/nocgo" .) || exit 1
# A non-MIPS build that needs ld.so.1, the name glibc's loader has only on
# MIPS: linked against an empty library with this soname.
cc -shared -o "$work/ld.so.1" -Wl,-soname,ld.so.1 -x c /dev/null || exit 1
build ldso1 "$cflags" "$ldflags -Wl,--no-as-needed -L$work -l:ld.so.1" "pam netgo" pie -bindnow
build_mips mips -bindnow
build_mips mipslazy "-extldflags=-Wl,-z,lazy"

expect hardened "$floor" pass
expect hardened 2.17 "floor is 2.17"
expect exe "$floor" "want pie"
expect lazy "$floor" "no immediate binding"
expect execstack "$floor" "executable stack"
expect norelro "$floor" "no RELRO"
expect noprotector "$floor" "no stack protector"
expect nofortify "$floor" "no fortified call"
expect nonetgo "$floor" "without the netgo tag"
expect linkpam "$floor" "links libpam"
expect nodlopen "$floor" "imports no dlopen"
expect nocgo "$floor" "not built with cgo"
expect hardened "$floor" "Tag_CPU_arch is" glibc v6
expect hardened "" "needs libc.so.6" musl
expect ldso1 "$floor" "needs ld.so.1"
expect mips "$floor" pass
expect mipslazy "$floor" "no immediate binding"

[ "$failures" = 0 ] || exit 1
echo "build check: all cases pass"
