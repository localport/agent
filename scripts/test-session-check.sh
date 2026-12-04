#!/bin/sh
# Tests packaging/session/check.sh on C fixtures: a pam build linked to
# libpam and a pam build that imports no dlopen are refused, a pam build that
# loads libpam with dlopen and an untagged build pass. Needs cc, readelf,
# objdump and the libpam headers and link library (`make test-session-check`
# runs it in the glibc build image). Prints one line per failure and exits 1
# if any case failed.
set -u

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failures=0

cat >"$work/linked.c" <<'EOF'
#include <security/pam_appl.h>
int main(void) { return pam_start("x", 0, 0, 0) != 0; }
EOF
cat >"$work/dlopen.c" <<'EOF'
#include <dlfcn.h>
int main(void) { return dlopen("libpam.so.0", RTLD_NOW) == 0; }
EOF
cat >"$work/plain.c" <<'EOF'
int main(void) { return 0; }
EOF
cc -o "$work/linked" "$work/linked.c" -lpam || exit 1
cc -o "$work/dlopen" "$work/dlopen.c" -ldl || exit 1
cc -o "$work/plain" "$work/plain.c" || exit 1

# expect NAME BINARY TAGS WANT: check.sh on BINARY with TAGS exits 0 when WANT
# is "pass", or fails with WANT in its error.
expect() {
	out=$(sh "$root/packaging/session/check.sh" "$2" "$3" 2>&1)
	rc=$?
	case "$4" in
	pass) [ "$rc" = 0 ] && return ;;
	*) [ "$rc" != 0 ] && case "$out" in *"$4"*) return ;; esac ;;
	esac
	echo "FAIL $1: exit $rc, output: $out"
	failures=$((failures + 1))
}

expect "pam build linked to libpam" "$work/linked" pam "links libpam"
expect "untagged build linked to libpam" "$work/linked" "" "links libpam"
expect "pam build without dlopen" "$work/plain" pam "imports no dlopen"
expect "pam build that dlopens libpam" "$work/dlopen" pam pass
expect "untagged build" "$work/plain" "" pass

[ "$failures" = 0 ] || exit 1
echo "session check: all cases pass"
