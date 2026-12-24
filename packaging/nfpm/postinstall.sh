#!/bin/sh
# Runs after a deb, rpm or apk install, and after a deb or rpm upgrade. apk
# upgrades run postupgrade.sh. Creates the system accounts, then:
#
#   install  installs the SELinux policy module where SELinux is present
#   upgrade  updates the module and restarts the running services
#
# Accounts, kept when the package is removed (same values as sysusers.conf):
#
#   localport          user and group  the agent
#   localport-session  user and group  sessions of devices with session_account
#   localport-status   group           readers of `localport status`
set -e

localport=/usr/bin/localport

# The package owns /etc/pam.d/localport. Without this record of a binary install,
# localport never rewrites the file.
rm -f /etc/localport-device/pam-localport.sha256

# rpm needs no reload: systemd's file triggers do it.
if [ "${1:-}" = configure ] && [ -d /run/systemd/system ]; then
	systemctl daemon-reload || true
fi

# deb passes `configure [old version]`, rpm the number of installed versions.
upgrading() {
	case "$1" in
	configure) [ -n "${2:-}" ] ;;
	'' | *[!0-9]*) return 1 ;;
	*) [ "$1" -ge 2 ] ;;
	esac
}

# package_hook install|upgrade
package_hook() {
	[ -x "$localport" ] || return 0
	"$localport" __package-hook "$1"
}

hook() {
	if upgrading "$@"; then
		package_hook upgrade
	else
		package_hook install
	fi
}

if command -v systemd-sysusers >/dev/null 2>&1; then
	systemd-sysusers localport.conf
	hook "$@"
	exit 0
fi

nologin=/bin/false
for f in /usr/sbin/nologin /sbin/nologin; do
	if [ -x "$f" ]; then
		nologin=$f
		break
	fi
done

# account NAME DESCRIPTION creates the system group and user NAME.
account() {
	if command -v useradd >/dev/null 2>&1; then
		getent group "$1" >/dev/null 2>&1 || groupadd --system "$1"
		getent passwd "$1" >/dev/null 2>&1 ||
			useradd --system --gid "$1" --no-create-home --home-dir /nonexistent \
				--shell "$nologin" --comment "$2" "$1"
	else
		# BusyBox (Alpine without shadow).
		grep -q "^$1:" /etc/group || addgroup -S "$1"
		id -u "$1" >/dev/null 2>&1 ||
			adduser -S -D -H -h /nonexistent -s "$nologin" -G "$1" -g "$2" "$1"
	fi
}

group() {
	if command -v groupadd >/dev/null 2>&1; then
		getent group "$1" >/dev/null 2>&1 || groupadd --system "$1"
	else
		grep -q "^$1:" /etc/group || addgroup -S "$1"
	fi
}

if ! command -v useradd >/dev/null 2>&1 && ! command -v adduser >/dev/null 2>&1; then
	echo "localport: no useradd or adduser; create the system users and groups localport and localport-session, and the group localport-status" >&2
	exit 1
fi

account localport "Localport agent"
account localport-session "Localport sessions"
group localport-status

hook "$@"
