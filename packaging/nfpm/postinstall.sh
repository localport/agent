#!/bin/sh
# Creates the system accounts of the device service from
# /usr/lib/sysusers.d/localport.conf when systemd-sysusers is present and
# otherwise with the same values: the users and same-name groups "localport"
# (the agent) and "localport-session" (sessions of session_account devices),
# and the group "localport-status" (status readers). Idempotent. Package
# removal and `localport service uninstall --purge` both keep them.
#
# deb `configure` first reloads systemd when it runs, so it reads the units the
# package ships in /usr/lib/systemd/system; a failed reload does not fail the
# script. rpm needs no reload: systemd's file triggers on the unit directory do it.
#
# On an upgrade (deb `configure <old-version>`, rpm `$1` of 2 or more) it then
# runs `localport service upgrade`, which restarts only what was running on
# the new binary (on a binary install it also rewrites the units); its
# failure fails the script. apk runs post-upgrade (postupgrade.sh) instead of
# this on upgrades.
set -e

localport=/usr/bin/localport

# The package owns /etc/pam.d/localport: with the binary install's record of
# its write removed, localport's setup step never rewrites the file.
rm -f /etc/localport-device/pam-localport.sha256

if [ "${1:-}" = configure ] && [ -d /run/systemd/system ]; then
	systemctl daemon-reload || true
fi

upgrading() {
	case "$1" in
	configure) [ -n "${2:-}" ] ;;
	'' | *[!0-9]*) return 1 ;;
	*) [ "$1" -ge 2 ] ;;
	esac
}

upgrade_service() {
	[ -x "$localport" ] || return 0
	"$localport" service upgrade
}

if command -v systemd-sysusers >/dev/null 2>&1; then
	systemd-sysusers localport.conf
	if upgrading "$@"; then
		upgrade_service
	fi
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

if upgrading "$@"; then
	upgrade_service
fi
