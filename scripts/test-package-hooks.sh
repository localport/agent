#!/bin/sh
# Tests the package hook scripts (packaging/nfpm/*.sh and the OpenWrt
# postinst and prerm in packaging/openwrt/localport/Makefile) for every
# argument case of deb, rpm, apk and opkg, under the shell given as $1
# (default sh; `make test-package-hooks` also runs BusyBox ash). Each script
# runs a copy whose fixed paths point at a stub localport that records its
# arguments and at a temporary device directory; a stub systemd-sysusers on
# PATH keeps postinstall.sh from creating accounts. Prints one line per
# failure and exits 1 if any case failed.
set -u

shell=${1:-sh}
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/bin"
log=$work/calls
stub=$work/bin/localport
failures=0

# write_stub STATUS: the stub localport records its arguments and exits STATUS.
write_stub() {
	printf '#!/bin/sh\necho "$*" >>"%s"\nexit %s\n' "$log" "$1" >"$stub"
	chmod 755 "$stub"
}
printf '#!/bin/sh\nexit 0\n' >"$work/bin/systemd-sysusers"
chmod 755 "$work/bin/systemd-sysusers"

# prepare NAME SOURCE: a copy of the script SOURCE with its fixed paths
# replaced, at $work/NAME.
prepare() {
	sed -e "s|^localport=/usr/bin/localport\$|localport=$stub|" \
		-e "s|^device_dir=/etc/localport-device\$|device_dir=$work/device|" \
		-e "s|^state_dir=/var/lib/localport\$|state_dir=$work/state|" \
		-e "s|^log_dir=/var/log/localport\$|log_dir=$work/log|" \
		-e "s|^apk_installed=/lib/apk/db/installed\$|apk_installed=$work/apk-installed|" \
		-e "s|/usr/bin/localport|$stub|g" "$2" >"$work/$1"
}

# openwrt NAME: the body of define Package/localport/NAME, $$ unescaped.
openwrt() {
	awk -v name="$1" '
		$0 == "define Package/localport/" name { body = 1; next }
		body && $0 == "endef" { exit }
		body { gsub(/\$\$/, "$"); print }
	' "$root/packaging/openwrt/localport/Makefile" >"$work/openwrt-$1.in"
	prepare "openwrt-$1" "$work/openwrt-$1.in"
}

# check DESC WANT-STATUS WANT-CALLS SCRIPT [ARGS...]: runs SCRIPT with ARGS
# under $shell and compares its exit status (0 or nonzero) and the calls the
# stub recorded, joined with ";".
check() {
	desc=$1 want_status=$2 want_calls=$3
	shift 3
	script=$1
	shift
	: >"$log"
	# $shell may be two words (busybox ash).
	PATH="$work/bin:$PATH" $shell "$work/$script" "$@" >/dev/null 2>&1
	status=$?
	calls=$(paste -sd ';' "$log")
	got_status=0
	[ "$status" -eq 0 ] || got_status=nonzero
	if [ "$got_status" != "$want_status" ] || [ "$calls" != "$want_calls" ]; then
		echo "FAIL $desc: status $status, calls '$calls'; want status $want_status, calls '$want_calls'"
		failures=$((failures + 1))
	fi
}

prepare postinstall "$root/packaging/nfpm/postinstall.sh"
prepare postupgrade "$root/packaging/nfpm/postupgrade.sh"
prepare postupgrade-pam "$root/packaging/nfpm/postupgrade-pam.sh"
prepare preremove "$root/packaging/nfpm/preremove.sh"
prepare postremove "$root/packaging/nfpm/postremove.sh"
openwrt postinst
openwrt prerm

write_stub 0
check "deb first install" 0 "" postinstall configure ""
check "deb upgrade" 0 "service upgrade" postinstall configure 1.0.0
check "rpm first install" 0 "" postinstall 1
check "rpm upgrade" 0 "service upgrade" postinstall 2
check "apk install" 0 "" postinstall 1.2.0-r1
check "no arguments" 0 "" postinstall
check "apk post-upgrade" 0 "service upgrade" postupgrade 1.2.0-r1 1.1.0-r1
# With localport-pam installed, apk upgrades both in one transaction:
# localport's post-upgrade skips the step and localport-pam's runs it, so the
# services restart once. A package whose name only starts with localport-pam
# is not it.
printf 'C:Q1x=\nP:localport\nV:1.1.0-r1\n\nC:Q1y=\nP:localport-pam\nV:1.1.0-r1\n' >"$work/apk-installed"
check "apk post-upgrade of localport with localport-pam" 0 "" postupgrade 1.2.0-r1 1.1.0-r1
check "apk post-upgrade of localport-pam" 0 "service upgrade" postupgrade-pam 1.2.0-r1 1.1.0-r1
printf 'C:Q1x=\nP:localport\nV:1.1.0-r1\n\nC:Q1y=\nP:localport-pam-extra\nV:1.0-r0\n' >"$work/apk-installed"
check "apk post-upgrade with another localport-pam* package" 0 "service upgrade" postupgrade 1.2.0-r1 1.1.0-r1
rm -f "$work/apk-installed"
check "deb remove" 0 "service uninstall" preremove remove
check "deb upgrade prerm" 0 "" preremove upgrade 1.2.0
check "deb failed-upgrade prerm" 0 "" preremove failed-upgrade 1.1.0
check "deb deconfigure prerm" 0 "" preremove deconfigure
check "rpm erase" 0 "service uninstall" preremove 0
check "rpm upgrade preun" 0 "" preremove 1
check "apk pre-deinstall" 0 "service uninstall" preremove 1.2.0-r1
check "opkg install postinst" 0 "" openwrt-postinst
check "opkg remove prerm" 0 "service uninstall" openwrt-prerm

# opkg passes its state in the environment.
export PKG_UPGRADE=1
check "opkg upgrade postinst (PKG_UPGRADE)" 0 "service upgrade" openwrt-postinst
check "opkg upgrade prerm" 0 "" openwrt-prerm
export IPKG_INSTROOT=/build/root
check "opkg image build postinst" 0 "" openwrt-postinst
unset PKG_UPGRADE
check "opkg image build prerm" 0 "" openwrt-prerm
unset IPKG_INSTROOT

# A failed step fails the script, as a failed restart does.
write_stub 3
check "deb upgrade, step fails" nonzero "service upgrade" postinstall configure 1.0.0
check "apk post-upgrade, step fails" nonzero "service upgrade" postupgrade 1.2.0-r1 1.1.0-r1
check "apk post-upgrade of localport-pam, step fails" nonzero "service upgrade" postupgrade-pam 1.2.0-r1 1.1.0-r1
check "deb remove, uninstall fails" nonzero "service uninstall" preremove remove
PKG_UPGRADE=1 check "opkg postinst, step fails" nonzero "service upgrade" openwrt-postinst

# A missing binary is skipped.
rm -f "$stub"
check "deb upgrade without the binary" 0 "" postinstall configure 1.0.0
check "apk post-upgrade without the binary" 0 "" postupgrade 1.2.0-r1 1.1.0-r1
check "apk post-upgrade of localport-pam without the binary" 0 "" postupgrade-pam 1.2.0-r1 1.1.0-r1
check "deb remove without the binary" 0 "" preremove remove

# deb purge deletes what `service uninstall --purge` deletes (the device,
# state and log directories) and refuses a symlink in place of any of them
# before it deletes anything.
# fill_purged: the three directories with a file each.
fill_purged() {
	mkdir -p "$work/device/identity" "$work/state/recordings" "$work/log"
	echo key >"$work/device/identity/key.pem"
	echo spool >"$work/state/recordings/meta.json"
	echo log >"$work/log/agent.log"
}
fill_purged
check "deb remove keeps the purged directories" 0 "" postremove remove
[ -d "$work/device" ] && [ -d "$work/state" ] && [ -d "$work/log" ] ||
	{ echo "FAIL deb remove deleted a purged directory"; failures=$((failures + 1)); }
check "rpm postun keeps the purged directories" 0 "" postremove 0
check "deb purge" 0 "" postremove purge
[ ! -e "$work/device" ] && [ ! -e "$work/state" ] && [ ! -e "$work/log" ] ||
	{ echo "FAIL deb purge left a purged directory"; failures=$((failures + 1)); }
check "deb purge without the directories" 0 "" postremove purge
for link in device state log; do
	fill_purged
	rm -rf "${work:?}/$link"
	mkdir "$work/target-$link"
	ln -s "$work/target-$link" "$work/$link"
	check "deb purge with $link a symlink" nonzero "" postremove purge
	[ -d "$work/target-$link" ] && [ -L "$work/$link" ] ||
		{ echo "FAIL deb purge followed the $link symlink"; failures=$((failures + 1)); }
	for kept in device state log; do
		[ "$kept" = "$link" ] || [ -d "$work/$kept" ] ||
			{ echo "FAIL deb purge with $link a symlink deleted $kept"; failures=$((failures + 1)); }
	done
	rm -f "$work/$link"
done

if [ "$failures" -ne 0 ]; then
	echo "package hooks: $failures failure(s) under $shell"
	exit 1
fi
echo "package hooks: all cases pass under $shell"
