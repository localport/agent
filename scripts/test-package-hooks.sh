#!/bin/sh
# Tests the package hooks (packaging/nfpm/*.sh and the OpenWrt postinst and prerm)
# with the arguments each package manager passes. $1 is the shell, sh by default.
#
# The hooks run as copies with their fixed paths moved into a temporary directory,
# and with stubs of localport, systemctl and systemd-sysusers.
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

# write_systemctl STATUS: the stub systemctl records its arguments and exits STATUS.
write_systemctl() {
	printf '#!/bin/sh\necho "systemctl $*" >>"%s"\nexit %s\n' "$log" "$1" >"$work/bin/systemctl"
	chmod 755 "$work/bin/systemctl"
}
write_systemctl 0

# prepare NAME SOURCE: a copy of the script SOURCE with its fixed paths
# replaced, at $work/NAME.
prepare() {
	sed -e "s|^localport=/usr/bin/localport\$|localport=$stub|" \
		-e "s|/run/systemd/system|$work/run-systemd|g" \
		-e "s|^unit_dirs=\"/usr/local/lib/systemd/system /etc/systemd/system\"\$|unit_dirs=\"$work/local-units $work/etc-units\"|" \
		-e "s|^device_dir=/etc/localport-device\$|device_dir=$work/device|" \
		-e "s|^state_dir=/var/lib/localport\$|state_dir=$work/state|" \
		-e "s|^log_dir=/var/log/localport\$|log_dir=$work/log|" \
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

prepare preinstall "$root/packaging/nfpm/preinstall.sh"
prepare postinstall "$root/packaging/nfpm/postinstall.sh"
prepare postupgrade "$root/packaging/nfpm/postupgrade.sh"
prepare preremove "$root/packaging/nfpm/preremove.sh"
prepare postremove "$root/packaging/nfpm/postremove.sh"
openwrt postinst
openwrt prerm

write_stub 0
check "deb first install" 0 "__package-hook install" postinstall configure ""
check "deb upgrade" 0 "__package-hook upgrade" postinstall configure 1.0.0
check "rpm first install" 0 "__package-hook install" postinstall 1
check "rpm upgrade" 0 "__package-hook upgrade" postinstall 2
check "apk install" 0 "__package-hook install" postinstall 1.2.0-r1
check "no arguments" 0 "__package-hook install" postinstall
check "apk post-upgrade" 0 "__package-hook upgrade" postupgrade 1.2.0-r1 1.1.0-r1
check "deb remove" 0 "service uninstall" preremove remove
check "deb upgrade prerm" 0 "" preremove upgrade 1.2.0
check "deb failed-upgrade prerm" 0 "" preremove failed-upgrade 1.1.0
check "deb deconfigure prerm" 0 "" preremove deconfigure
check "rpm erase" 0 "service uninstall" preremove 0
check "rpm upgrade preun" 0 "" preremove 1
check "apk pre-deinstall" 0 "service uninstall" preremove 1.2.0-r1
check "openwrt apk install postinst" 0 "" openwrt-postinst
check "openwrt apk remove prerm" 0 "service uninstall" openwrt-prerm

# OpenWrt's apk passes its state in the environment.
export PKG_UPGRADE=1
check "openwrt apk upgrade postinst (PKG_UPGRADE)" 0 "__package-hook upgrade" openwrt-postinst
check "openwrt apk upgrade prerm" 0 "" openwrt-prerm
export IPKG_INSTROOT=/build/root
check "openwrt apk image build postinst" 0 "" openwrt-postinst
unset PKG_UPGRADE
check "openwrt apk image build prerm" 0 "" openwrt-prerm
unset IPKG_INSTROOT

# A failed step fails the script, as a failed restart does.
write_stub 3
check "deb upgrade, step fails" nonzero "__package-hook upgrade" postinstall configure 1.0.0
check "apk post-upgrade, step fails" nonzero "__package-hook upgrade" postupgrade 1.2.0-r1 1.1.0-r1
check "deb remove, uninstall fails" nonzero "service uninstall" preremove remove
check "deb first install, step fails" nonzero "__package-hook install" postinstall configure ""
PKG_UPGRADE=1 check "openwrt apk postinst, step fails" nonzero "__package-hook upgrade" openwrt-postinst

# A missing binary is skipped.
rm -f "$stub"
check "deb upgrade without the binary" 0 "" postinstall configure 1.0.0
check "apk post-upgrade without the binary" 0 "" postupgrade 1.2.0-r1 1.1.0-r1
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
# A deb in rc state purged after the install script set up a binary install
# leaves the directories that install uses; a copy of a binary install's
# unit an edit --full left does not count.
fill_purged
for units in local-units etc-units; do
	mkdir -p "$work/$units"
	printf '[Unit]\nX-Managed-By=localport\nX-Localport-Unit-Dir=%s\n' "$work/$units" >"$work/$units/localport-session.socket"
	check "deb purge with a binary install in $units" 0 "" postremove purge
	[ -d "$work/device" ] && [ -d "$work/state" ] && [ -d "$work/log" ] ||
		{ echo "FAIL deb purge with a binary install in $units deleted a directory"; failures=$((failures + 1)); }
	rm -rf "${work:?}/$units"
done
mkdir -p "$work/etc-units"
printf '[Unit]\nX-Managed-By=localport\nX-Localport-Unit-Dir=/usr/lib/systemd/system\n' >"$work/etc-units/localport-device.service"
check "deb purge with an edit --full copy of the package unit" 0 "" postremove purge
[ ! -e "$work/device" ] && [ ! -e "$work/state" ] && [ ! -e "$work/log" ] ||
	{ echo "FAIL deb purge with a package unit copy left a directory"; failures=$((failures + 1)); }
rm -rf "${work:?}/etc-units"

# With systemd running, deb configure reloads it before the package hook and
# deb remove and purge reload it after the units are gone; a failed reload
# fails nothing. rpm relies on systemd's file triggers.
write_stub 0
mkdir "$work/run-systemd"
check "deb first install under systemd" 0 "systemctl daemon-reload;__package-hook install" postinstall configure ""
check "deb upgrade under systemd" 0 "systemctl daemon-reload;__package-hook upgrade" postinstall configure 1.0.0
check "rpm upgrade under systemd" 0 "__package-hook upgrade" postinstall 2
check "deb remove postrm under systemd" 0 "systemctl daemon-reload" postremove remove
check "deb purge under systemd" 0 "systemctl daemon-reload" postremove purge
check "rpm postun under systemd" 0 "" postremove 0
write_systemctl 1
check "deb upgrade, reload fails" 0 "systemctl daemon-reload;__package-hook upgrade" postinstall configure 1.0.0
check "deb remove postrm, reload fails" 0 "systemctl daemon-reload" postremove remove
write_systemctl 0
rmdir "$work/run-systemd"

# The pre-install refuses while a binary install's device service exists: an
# agent unit in /usr/local/lib or /etc carrying the marker and the directory
# line naming its own directory. It runs no command.
# unit_file DIR BINARY HEADER [WRITTEN-FOR]: an agent unit in DIR written for
# WRITTEN-FOR (default DIR) with HEADER as its first [Unit] line.
unit_file() {
	mkdir -p "$1"
	printf '[Unit]\n%s\nX-Localport-Unit-Dir=%s\n\n[Service]\nExecStart=%s run --service\n' "$3" "${4:-$1}" "$2" >"$1/localport-device.service"
}
marker=X-Managed-By=localport
check "deb preinst install, no unit" 0 "" preinstall install
check "rpm pre, no unit" 0 "" preinstall 1
unit_file "$work/local-units" /usr/local/bin/localport "$marker"
check "deb preinst install over a binary install" nonzero "" preinstall install
check "deb preinst upgrade over a binary install" nonzero "" preinstall upgrade 1.0.0
check "rpm pre install over a binary install" nonzero "" preinstall 1
check "rpm pre upgrade over a binary install" nonzero "" preinstall 2
check "deb preinst abort-upgrade" 0 "" preinstall abort-upgrade 1.0.0
check "apk pre-install" 0 "" preinstall 1.2.0-r1
rm -rf "$work/local-units"
# The refusal names an existing command: the unit's binary, or a download when the
# binary was deleted. refusal_names DESC BINARY WANT: the refusal for a unit
# running BINARY says WANT.
refusal_names() {
	unit_file "$work/local-units" "$2" "$marker"
	said=$(PATH="$work/bin:$PATH" $shell "$work/preinstall" install 2>&1 >/dev/null)
	case $said in
	*"$3"*) ;;
	*) echo "FAIL $1: said '$said'; want '$3'"; failures=$((failures + 1)) ;;
	esac
	rm -rf "$work/local-units"
}
refusal_names "deb preinst names the unit's binary" "$stub" "sudo $stub service uninstall,"
refusal_names "deb preinst over a deleted binary" "$work/gone/localport" "sudo ./localport service uninstall from a downloaded localport ($work/gone/localport is missing)"
unit_file "$work/etc-units" /opt/bin/localport "$marker"
check "deb preinst over a binary install in /etc" nonzero "" preinstall install
unit_file "$work/etc-units" "$stub" "$marker" /usr/lib/systemd/system
check "deb preinst with an edit --full copy of the package unit" 0 "" preinstall install
unit_file "$work/etc-units" /usr/local/bin/localport "$marker" "$work/local-units"
check "deb preinst with a copy a binary uninstall left" 0 "" preinstall install
: >"$work/etc-units/localport-device.service"
check "deb preinst with the unit masked by an empty file" 0 "" preinstall install
unit_file "$work/etc-units" /opt/bin/localport "Description=someone else"
check "deb preinst with an unmarked unit" 0 "" preinstall install
rm -f "$work/etc-units/localport-device.service"
ln -s /dev/null "$work/etc-units/localport-device.service"
check "deb preinst with the unit masked" 0 "" preinstall install
# An /etc fallback install whose agent unit the administrator masked is
# still a binary install: its launcher service is ours.
printf '[Unit]\n%s\nX-Localport-Unit-Dir=%s\n\n[Service]\nExecStart=/opt/bin/localport __launcher\n' "$marker" "$work/etc-units" >"$work/etc-units/localport-session.service"
check "deb preinst over a binary install in /etc with its agent masked" nonzero "" preinstall install
rm -rf "$work/etc-units"

if [ "$failures" -ne 0 ]; then
	echo "package hooks: $failures failure(s) under $shell"
	exit 1
fi
echo "package hooks: all cases pass under $shell"
