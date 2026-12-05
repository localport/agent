#!/bin/sh
# The in-VM half of `make test-openwrt-upgrade` (scripts/test-openwrt-upgrade.sh),
# run as root by /etc/rc.local on OpenWrt with procd as PID 1. /root/lp holds
# the OpenWrt packages localport-0.0.1.apk to localport-0.0.3.apk. Steps:
#   install v1 and `service install` over a device entry with no credential,
#   which the service idles with; upgrade to v2 with both procd services
#   running, both run v2; stop the agent and upgrade to v3, the agent stays
#   stopped and the launcher runs v3; remove the package, no init script is
#   left. Prints one line per step, then "--- openwrt: ok" or a FAIL line.
set -eu

device_dir=/etc/localport-device

fail() {
	echo "FAIL (openwrt): $*"
	cat /tmp/apk.log 2>/dev/null || true
	logread 2>/dev/null | tail -n 40 || true
	exit 1
}
step() { echo "--- openwrt: $*"; }

# install_release N: installs or upgrades to release 0.0.N from /root/lp.
install_release() {
	apk add --allow-untrusted --no-network "/root/lp/localport-0.0.$1.apk" >/tmp/apk.log 2>&1 || fail "installing 0.0.$1 failed"
}

# main_pid SERVICE: the pid of SERVICE's procd instance, empty when none runs.
main_pid() {
	ubus call service list "{\"name\":\"$1\"}" 2>/dev/null | jsonfilter -e '@[*].instances[*].pid' 2>/dev/null | head -n 1
}

# runs_release SERVICE BINARY VERSION: SERVICE's process runs the file now at
# BINARY, which is release VERSION. Waits up to 60 s.
runs_release() {
	i=0
	while :; do
		pid=$(main_pid "$1")
		if [ -n "$pid" ] && [ "$(readlink "/proc/$pid/exe" 2>/dev/null)" = "$2" ]; then
			break
		fi
		i=$((i + 1))
		[ "$i" -lt 60 ] || fail "$1 does not run $2 (pid '${pid}', exe '$(readlink "/proc/${pid:-0}/exe" 2>/dev/null)')"
		# OpenWrt's BusyBox sleep takes whole seconds only.
		sleep 1
	done
	/usr/bin/localport version | grep -qF "$3" || fail "/usr/bin/localport is not $3: $(/usr/bin/localport version)"
}

step "install 0.0.1 and the device service"
install_release 1
mkdir -p "$device_dir"
(umask 027 && printf 'version: 1\ndevices:\n  - identity: upgrade/device/check.abc123\n' >"$device_dir/agent.yaml")
chgrp localport "$device_dir/agent.yaml"
/usr/bin/localport service install
runs_release localport-device /usr/bin/localport v0.0.1
runs_release localport-session /usr/bin/localport-session v0.0.1
# OpenWrt has no PAM: the setup step writes no PAM service.
[ ! -e /etc/pam.d/localport ] || fail "service install wrote /etc/pam.d/localport on a host without PAM"

step "upgrade a running service to 0.0.2"
install_release 2
runs_release localport-device /usr/bin/localport v0.0.2
runs_release localport-session /usr/bin/localport-session v0.0.2

step "upgrade with the agent stopped to 0.0.3"
/etc/init.d/localport-device stop
install_release 3
runs_release localport-session /usr/bin/localport-session v0.0.3
[ -z "$(main_pid localport-device)" ] || fail "the stopped agent was started by the upgrade"

step "remove the package"
apk del localport >/tmp/apk.log 2>&1 || fail "removing the package failed"
for f in /etc/init.d/localport-device /etc/init.d/localport-session; do
	[ ! -e "$f" ] || fail "$f is left after removal"
done
[ -f "$device_dir/agent.yaml" ] || fail "removal deleted the device config"
echo "--- openwrt: ok"
