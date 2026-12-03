#!/bin/sh
# The in-container half of `make test-upgrade` (scripts/test-upgrade.sh),
# run as root in a container whose PID 1 is systemd, or with OpenRC started:
#
#   test-upgrade-guest.sh <deb|rpm|apk> [STEP]
#
# /pkg/v1, /pkg/v2 and /pkg/v3 hold the packages of releases v0.0.1 to
# v0.0.3. The steps, which `all` (the default) runs in order with `install`:
#   install          install v1 and the device service over a device entry
#                    with no credential, which the service idles with
#   enrol            instead of install: trust the CA at /dev-ca.pem, create
#                    the login lptest and spend $UPGRADE_JOIN_TOKEN with
#                    `localport up` on v1; prints the device's session host
#   upgrade-running  upgrade to v2; both services run the v2 files; on apk
#                    the launcher starts once
#   upgrade-stopped  stop the agent, upgrade to v3; the agent stays stopped
#                    and the launcher runs v3
#   start-agent      start the agent again (session mode, after
#                    upgrade-stopped)
#   remove           remove the package; no service definition is left, the
#                    device config stays, and a deb purge deletes it
#   foreground       after remove: install v1 without the service, start a
#                    root `run --system` over the uncredentialed device,
#                    upgrade to v2 and check it restarted on v2; then run a
#                    copy of v2 outside /usr/bin, upgrade to v3 and check the
#                    copy keeps running. `all` runs remove again after it
#   diagnostics      print the services' state and recent log lines
# Prints one line per step and exits non-zero at the first failure.
set -eu

format=${1:?usage: test-upgrade-guest.sh <deb|rpm|apk> [STEP]}
device_dir=/etc/localport-device

# diagnostics: the services' state and recent log lines, on stderr.
diagnostics() {
	if [ "$manager" = systemd ]; then
		systemctl --no-pager status localport-device.service localport-session.socket localport-session.service >&2 || true
		journalctl --no-pager -n 40 -u localport-device.service -u localport-session.socket -u localport-session.service >&2 || true
	else
		tail -n 40 /var/log/localport/*.log /var/log/localport-session.log >&2 2>/dev/null || true
	fi
}

fail() {
	echo "FAIL ($format): $*" >&2
	diagnostics
	exit 1
}
step() { echo "--- $format: $*"; }

if command -v systemctl >/dev/null 2>&1; then
	manager=systemd
	definitions="/etc/systemd/system/localport-device.service /etc/systemd/system/localport-session.service /etc/systemd/system/localport-session.socket"
else
	manager=openrc
	definitions="/etc/init.d/localport-device /etc/init.d/localport-session"
fi

# install_release N: installs release vN, the way an administrator upgrades.
# The package manager's output, the hooks' included, is shown on failure.
install_release() {
	status=0
	case $format in
	deb) DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "/pkg/v$1/"localport_*.deb >/tmp/install.log 2>&1 || status=$? ;;
	rpm) dnf -y install "/pkg/v$1/"localport-*.rpm >/tmp/install.log 2>&1 || status=$? ;;
	apk) apk add --allow-untrusted --no-network "/pkg/v$1/localport-0.0.$1-r1.apk" "/pkg/v$1/localport-pam-0.0.$1-r1.apk" >/tmp/install.log 2>&1 || status=$? ;;
	esac
	[ "$status" -eq 0 ] || { cat /tmp/install.log >&2; fail "installing v0.0.$1 exited $status"; }
}

active() {
	case $manager in
	systemd) systemctl -q is-active "$1.service" ;;
	openrc) rc-service "$1" status >/dev/null 2>&1 ;;
	esac
}

# main_pid SERVICE: the pid of SERVICE's main process, empty when none.
main_pid() {
	case $manager in
	systemd) p=$(systemctl show -p MainPID --value "$1.service"); [ "$p" = 0 ] || echo "$p" ;;
	# supervise-daemon's child, the value the agent script's mainpid reads.
	openrc) cat "/run/openrc/options/$1/child_pid" 2>/dev/null || true ;;
	esac
}

stop_agent() {
	case $manager in
	systemd) systemctl stop localport-device.service ;;
	openrc) rc-service localport-device stop >/dev/null ;;
	esac
}

# runs_release SERVICE BINARY VERSION: SERVICE's main process runs the file
# now at BINARY (not a replaced one, which /proc shows as deleted), and that
# file is release VERSION. Waits up to 30 s for a restart to settle.
runs_release() {
	i=0
	while :; do
		pid=$(main_pid "$1")
		if [ -n "$pid" ] && [ "$(readlink "/proc/$pid/exe" 2>/dev/null)" = "$2" ]; then
			break
		fi
		i=$((i + 1))
		[ "$i" -lt 60 ] || fail "$1 does not run $2 (pid '${pid}', exe '$(readlink "/proc/${pid:-0}/exe" 2>/dev/null)')"
		sleep 0.5
	done
	/usr/bin/localport version | grep -qF "$3" || fail "/usr/bin/localport is not $3: $(/usr/bin/localport version)"
}

# launcher_starts: the number of launcher starts the OpenRC launcher log holds.
launcher_starts() {
	grep -c 'launcher serving' /var/log/localport-session.log 2>/dev/null || true
}

start_agent() {
	case $manager in
	systemd) systemctl start localport-device.service ;;
	openrc) rc-service localport-device start >/dev/null ;;
	esac
}

step_install() {
	step "install v0.0.1 and the device service"
	install_release 1
	mkdir -p "$device_dir"
	(umask 027 && printf 'version: 1\ndevices:\n  - identity: upgrade/device/check.abc123\n' >"$device_dir/agent.yaml")
	chgrp localport "$device_dir/agent.yaml"
	/usr/bin/localport service install
	runs_release localport-device /usr/bin/localport v0.0.1
	runs_release localport-session /usr/bin/localport-session v0.0.1
}

step_enrol() {
	step "install v0.0.1 and enrol with the join token"
	: "${UPGRADE_JOIN_TOKEN:?UPGRADE_JOIN_TOKEN is required for enrol}"
	case $format in
	rpm) cp /dev-ca.pem /etc/pki/ca-trust/source/anchors/localport-dev-ca.pem && update-ca-trust ;;
	*) cp /dev-ca.pem /usr/local/share/ca-certificates/localport-dev-ca.crt && update-ca-certificates >/dev/null 2>&1 ;;
	esac
	case $format in
	apk) id lptest >/dev/null 2>&1 || adduser -D -s /bin/sh lptest ;;
	*) id lptest >/dev/null 2>&1 || useradd --create-home --shell /bin/sh lptest ;;
	esac
	install_release 1
	/usr/bin/localport up "$UPGRADE_JOIN_TOKEN" --enable terminal --logins lptest </dev/null
	runs_release localport-device /usr/bin/localport v0.0.1
	runs_release localport-session /usr/bin/localport-session v0.0.1
	/usr/bin/localport status
}

step_upgrade_running() {
	step "upgrade a running service to v0.0.2"
	starts=$(launcher_starts)
	install_release 2
	runs_release localport-device /usr/bin/localport v0.0.2
	runs_release localport-session /usr/bin/localport-session v0.0.2
	if [ "$format" = apk ]; then
		# localport-pam's hook restarts the launcher once both files are new;
		# localport's own hook leaves it to that one.
		sleep 1
		[ "$(launcher_starts)" -eq $((starts + 1)) ] || fail "the launcher started $(($(launcher_starts) - starts)) times during the upgrade, not once"
	fi
}

step_upgrade_stopped() {
	step "upgrade with the agent stopped to v0.0.3"
	stop_agent
	install_release 3
	runs_release localport-session /usr/bin/localport-session v0.0.3
	if active localport-device; then fail "the stopped agent was started by the upgrade"; fi
}

# start_foreground BINARY: starts `BINARY run --system` in the background and
# waits until it serves, `localport status` answering; sets fg to its pid.
start_foreground() {
	"$1" run --system </dev/null >/tmp/foreground.log 2>&1 &
	fg=$!
	i=0
	until /usr/bin/localport status >/dev/null 2>&1; do
		kill -0 "$fg" 2>/dev/null || { cat /tmp/foreground.log >&2; fail "$1 run --system exited"; }
		i=$((i + 1))
		[ "$i" -lt 60 ] || { cat /tmp/foreground.log >&2; fail "$1 run --system does not answer status"; }
		sleep 0.5
	done
}

stop_foreground() {
	kill -TERM "$fg" 2>/dev/null || true
	wait "$fg" 2>/dev/null || true
}

# foreground_runs BINARY VERSION: the foreground run's process runs the file
# now at BINARY, release VERSION, and answers status. Waits up to 30 s.
foreground_runs() {
	i=0
	until [ "$(readlink "/proc/$fg/exe" 2>/dev/null)" = "$1" ]; do
		i=$((i + 1))
		[ "$i" -lt 60 ] || { cat /tmp/foreground.log >&2; fail "the foreground run does not run $1 (exe '$(readlink "/proc/$fg/exe" 2>/dev/null)')"; }
		sleep 0.5
	done
	"$1" version | grep -qF "$2" || fail "$1 is not $2: $("$1" version)"
	/usr/bin/localport status >/dev/null || { cat /tmp/foreground.log >&2; fail "status fails after the foreground run restarted"; }
}

step_foreground() {
	step "root foreground run: restart on v0.0.2, another copy left on its release"
	install_release 1
	mkdir -p "$device_dir"
	(umask 027 && printf 'version: 1\ndevices:\n  - identity: upgrade/device/check.abc123\n' >"$device_dir/agent.yaml")
	chgrp localport "$device_dir/agent.yaml"
	start_foreground /usr/bin/localport
	install_release 2
	foreground_runs /usr/bin/localport v0.0.2
	stop_foreground
	mkdir -p /opt/localport-copy
	cp /usr/bin/localport /usr/bin/localport-session /opt/localport-copy/
	start_foreground /opt/localport-copy/localport
	install_release 3
	grep -qF 'runs another copy' /tmp/install.log || { cat /tmp/install.log >&2; fail "the upgrade did not report the other copy"; }
	foreground_runs /opt/localport-copy/localport v0.0.2
	stop_foreground
	rm -rf /opt/localport-copy
}

step_start_agent() {
	step "start the agent on v0.0.3"
	start_agent
	runs_release localport-device /usr/bin/localport v0.0.3
}

step_remove() {
	step "remove the package"
	case $format in
	deb) DEBIAN_FRONTEND=noninteractive apt-get remove -qq -y localport >/dev/null ;;
	rpm) dnf -q -y remove localport ;;
	apk) apk del -q localport-pam localport ;;
	esac
	for f in $definitions; do
		[ ! -e "$f" ] || fail "$f is left after removal"
	done
	[ -f "$device_dir/agent.yaml" ] || fail "removal deleted the device config; only a purge may"
	if [ "$format" = deb ]; then
		DEBIAN_FRONTEND=noninteractive apt-get purge -qq -y localport >/dev/null
		[ ! -e "$device_dir" ] || fail "purge left $device_dir"
	fi
}

case ${2:-all} in
all)
	step_install
	step_upgrade_running
	step_upgrade_stopped
	step_remove
	step_foreground
	step_remove
	echo "--- $format: ok"
	;;
diagnostics) diagnostics ;;
install | enrol | upgrade-running | upgrade-stopped | start-agent | remove | foreground)
	"step_$(echo "$2" | tr - _)"
	echo "--- $format: $2 ok"
	;;
*) fail "unknown step $2" ;;
esac
