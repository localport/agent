#!/bin/sh
# The in-container half of `make test-upgrade` (scripts/test-upgrade.sh),
# run as root in a container whose PID 1 is systemd, or with OpenRC started:
#
#   test-upgrade-guest.sh <deb|rpm|apk> [STEP]
#
# /pkg/v1, /pkg/v2 and /pkg/v3 hold the packages of releases v0.0.1 to
# v0.0.3. The steps, which `all` (the default) runs in order with `install`:
#   install          install v1 (on systemd: the four units only in
#                    /usr/lib/systemd/system, none enabled) and the device
#                    service over a device entry with no credential, which the
#                    service idles with; on systemd add an unmarked drop-in,
#                    then a launcher socket drop-in that a second service
#                    install applies (sockets restarted, launcher started once)
#   enrol            instead of install: trust the CA at /dev-ca.pem, create
#                    the login lptest and spend $UPGRADE_JOIN_TOKEN with
#                    `localport up` on v1; prints the device's session host
#   upgrade-running  upgrade to v2; both services run the v2 files; on apk
#                    the launcher starts once
#   mask             systemd: `systemctl mask --now` the agent
#   upgrade-stopped  stop the agent, upgrade to v3; the agent stays stopped
#                    (and masked when it was) and the launcher runs v3
#   override         systemd, after mask: unmask the agent, `systemctl edit
#                    --full` the launcher service, reinstall v3: the copy stays
#                    and the upgrade lists it; revert it and mask the agent
#   start-agent      start the agent again (session mode, after
#                    upgrade-stopped)
#   remove           remove the package; no unit file or enablement link of
#                    ours is left (a mask stays and is then unmasked), the
#                    device config stays, and a deb purge deletes it
#   foreground       after remove: install v1 without the service, start a
#                    root `run --system` over the uncredentialed device,
#                    upgrade to v2 and check it restarted on v2; then run a
#                    copy of v2 outside /usr/bin, upgrade to v3 and check the
#                    copy keeps running. `all` runs remove again after it
#   tarball          deb, after remove: a binary install in /usr/local: units
#                    only in /usr/local/lib, upgrade, mask, uninstall; the
#                    package refuses to install over it, and its binary
#                    refuses to install over the package (AG181)
#   kept-copy        deb, after tarball: `systemctl edit --full` the binary
#                    install's agent; `service uninstall` keeps and lists the
#                    copy, status reports no service, and a binary at another
#                    path refuses to install over the copy (AG041)
#   tarball-etc      deb, after kept-copy: with /usr/local read-only, a binary
#                    install in /opt/localport/bin writes its units to
#                    /etc/systemd/system, upgrades and uninstalls
#   diagnostics      print the services' state and their full journal
# On systemd every operation that can start the launcher runs in a window
# (window_open, window_close) that fails, naming the operation, when systemd
# started localport-session.service more often than the operation allows.
# Prints one line per step and exits non-zero at the first failure.
set -eu

format=${1:?usage: test-upgrade-guest.sh <deb|rpm|apk> [STEP]}
device_dir=/etc/localport-device

# diagnostics: the services' state and the four units' full journal, on stderr.
diagnostics() {
	if [ "$manager" = systemd ]; then
		systemctl --version | head -n 1 >&2 || true
		# shellcheck disable=SC2086 # units is a word list
		systemctl --no-pager status $units >&2 || true
		# Names a start-limit-hit of the launcher: restarts against the limit.
		systemctl show -p NRestarts,StartLimitBurst,StartLimitIntervalUSec localport-session.service >&2 || true
		journalctl --no-pager -o short-precise -u localport-device.service -u localport-session.socket -u localport-status.socket -u localport-session.service >&2 || true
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

units="localport-device.service localport-session.socket localport-status.socket localport-session.service"
if command -v systemctl >/dev/null 2>&1; then
	manager=systemd
else
	manager=openrc
	definitions="/etc/init.d/localport-device /etc/init.d/localport-session"
fi

# SD_MESSAGE_UNIT_STARTED, the journal message systemd logs each time it
# started a unit (UNIT= names it).
unit_started=39f53479d3a045ac8e11786248231fbf

# window_open marks the journal at its last entry: window_close counts the
# launcher starts after the mark. No-op without systemd.
window_open() {
	[ "$manager" = systemd ] || return 0
	window=$(journalctl -q -n 1 -o cat --show-cursor | sed -n 's/^-- cursor: //p')
	[ -n "$window" ] || fail "the journal gave no cursor"
}

# window_close BOUND WHAT: waits until no job is queued for the four units,
# so a start the window's operations caused lands in this window, then fails
# at WHAT when systemd started the launcher more than BOUND times in it.
window_close() {
	[ "$manager" = systemd ] || return 0
	i=0
	# shellcheck disable=SC2086 # units is a word list
	while [ -n "$(systemctl list-jobs --no-legend $units 2>/dev/null)" ]; do
		i=$((i + 1))
		[ "$i" -lt 60 ] || fail "$2: jobs still queued after 30 s: $(systemctl list-jobs --no-legend)"
		sleep 0.5
	done
	n=$(journalctl -q --no-pager -o cat --after-cursor="$window" MESSAGE_ID=$unit_started UNIT=localport-session.service | wc -l)
	[ "$n" -le "$1" ] || fail "$2 started the launcher $n times, want at most $1"
}

# try_release N [reinstall]: installs release vN, the way an administrator
# upgrades, with the output in /tmp/install.log; returns its status.
try_release() {
	status=0
	case $format:${2:-} in
	deb:) DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "/pkg/v$1/"localport_*.deb >/tmp/install.log 2>&1 || status=$? ;;
	deb:reinstall) DEBIAN_FRONTEND=noninteractive apt-get install -y --reinstall --no-install-recommends "/pkg/v$1/"localport_*.deb >/tmp/install.log 2>&1 || status=$? ;;
	rpm:) dnf -y install "/pkg/v$1/"localport-*.rpm >/tmp/install.log 2>&1 || status=$? ;;
	rpm:reinstall) dnf -y reinstall "/pkg/v$1/"localport-*.rpm >/tmp/install.log 2>&1 || status=$? ;;
	apk:) apk add --allow-untrusted --no-network "/pkg/v$1/localport-0.0.$1-r1.apk" >/tmp/install.log 2>&1 || status=$? ;;
	esac
	return "$status"
}

# install_release N [reinstall]: try_release, failing the step on an error.
# The package manager's output, the hooks' included, is shown on failure.
install_release() {
	try_release "$@" || { s=$?; cat /tmp/install.log >&2; fail "installing v0.0.$1 exited $s"; }
}

# write_config: a device entry with no credential, which the service idles with.
write_config() {
	mkdir -p "$device_dir"
	(umask 027 && printf 'version: 1\ndevices:\n  - identity: upgrade/device/check.abc123\n' >"$device_dir/agent.yaml")
	chgrp localport "$device_dir/agent.yaml"
}

# units_only_in DIR: the four units are in DIR and in no other unit
# directory; a mask in /etc/systemd/system is not a unit.
units_only_in() {
	for u in $units; do
		[ -f "$1/$u" ] || fail "$1/$u is missing"
		for d in /usr/lib/systemd/system /usr/local/lib/systemd/system /etc/systemd/system; do
			[ "$d" = "$1" ] && continue
			if [ -e "$d/$u" ] && [ "$(readlink "$d/$u")" != /dev/null ]; then
				fail "$d/$u exists beside $1"
			fi
		done
	done
}

# no_units_left: no unit file or enablement link of ours anywhere; a mask stays.
no_units_left() {
	for u in $units; do
		for d in /usr/lib/systemd/system /usr/local/lib/systemd/system /etc/systemd/system; do
			if [ -e "$d/$u" ] || [ -L "$d/$u" ]; then
				[ "$d" = /etc/systemd/system ] && [ "$(readlink "$d/$u")" = /dev/null ] && continue
				fail "$d/$u is left"
			fi
		done
		for l in /etc/systemd/system/*.wants/"$u" /etc/systemd/system/*.requires/"$u"; do
			[ -L "$l" ] && fail "enablement link $l is left"
		done
	done
	return 0
}

# masked UNIT: UNIT is masked (its /etc entry links to /dev/null).
masked() {
	[ "$(readlink "/etc/systemd/system/$1")" = /dev/null ]
}

# extract N: unpacks release vN's deb into /tmp/vN.
extract() {
	rm -rf "/tmp/v$1"
	dpkg-deb -x "/pkg/v$1/"localport_*.deb "/tmp/v$1"
}

# place N DIR: copies release vN's binaries into DIR, as install.sh does.
place() {
	mkdir -p "$2"
	install -m 0755 "/tmp/v$1/usr/bin/localport" "/tmp/v$1/usr/bin/localport-session" "$2/"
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

# runs_release SERVICE BINARY VERSION [AGENT]: SERVICE's main process runs
# the file now at BINARY (not a replaced one, which /proc shows as deleted),
# and the agent binary AGENT (default /usr/bin/localport) is release VERSION.
# Waits up to 30 s for a restart to settle.
runs_release() {
	agent=${4:-/usr/bin/localport}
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
	"$agent" version | grep -qF "$3" || fail "$agent is not $3: $("$agent" version)"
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
	window_open
	install_release 1
	window_close 1 "the package install of v0.0.1"
	if [ "$manager" = systemd ]; then
		units_only_in /usr/lib/systemd/system
		# localport-session.service has no [Install] section: its sockets start it.
		for u in $units; do
			want=disabled
			[ "$u" = localport-session.service ] && want=static
			state=$(systemctl is-enabled "$u" 2>/dev/null || true)
			[ "$state" = "$want" ] || fail "$u is $state after the package install, want $want"
		done
	fi
	write_config
	window_open
	/usr/bin/localport service install
	runs_release localport-device /usr/bin/localport v0.0.1
	runs_release localport-session /usr/bin/localport-session v0.0.1
	window_close 1 "service install"
	if [ "$manager" = systemd ]; then
		window_open
		mkdir -p /etc/systemd/system/localport-device.service.d
		printf '[Service]\nEnvironment=LOCALPORT_UPGRADE_TEST=1\n' >/etc/systemd/system/localport-device.service.d/x.conf
		systemctl daemon-reload
		window_close 0 "a drop-in and daemon-reload"
		# A changed socket definition: service install restarts the active
		# sockets onto it and starts the launcher once.
		before=$(systemctl show -p ActiveEnterTimestampMonotonic --value localport-session.socket)
		mkdir -p /etc/systemd/system/localport-session.socket.d
		printf '[Socket]\nBacklog=128\n' >/etc/systemd/system/localport-session.socket.d/x.conf
		systemctl daemon-reload
		window_open
		/usr/bin/localport service install
		window_close 1 "service install over a changed socket definition"
		after=$(systemctl show -p ActiveEnterTimestampMonotonic --value localport-session.socket)
		[ "$after" != "$before" ] || fail "service install left localport-session.socket on its old definition"
		active localport-session || fail "the launcher does not run after service install restarted its sockets"
	fi
}

step_mask() {
	step "mask the agent"
	window_open
	systemctl mask --now localport-device.service || fail "systemctl mask failed"
	window_close 0 "systemctl mask --now of the agent"
	if active localport-device; then fail "the masked agent still runs"; fi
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
	window_open
	install_release 1
	window_close 1 "the package install of v0.0.1"
	window_open
	/usr/bin/localport up "$UPGRADE_JOIN_TOKEN" --enable terminal --logins lptest </dev/null
	runs_release localport-device /usr/bin/localport v0.0.1
	runs_release localport-session /usr/bin/localport-session v0.0.1
	window_close 1 "localport up"
	/usr/bin/localport status
}

step_upgrade_running() {
	step "upgrade a running service to v0.0.2"
	starts=$(launcher_starts)
	window_open
	install_release 2
	runs_release localport-device /usr/bin/localport v0.0.2
	runs_release localport-session /usr/bin/localport-session v0.0.2
	window_close 1 "the package upgrade to v0.0.2"
	if [ "$format" = apk ]; then
		# localport's post-upgrade restarts the launcher once.
		sleep 1
		[ "$(launcher_starts)" -eq $((starts + 1)) ] || fail "the launcher started $(($(launcher_starts) - starts)) times during the upgrade, not once"
	fi
}

step_upgrade_stopped() {
	step "upgrade with the agent stopped to v0.0.3"
	was_masked=
	[ "$manager" = systemd ] && masked localport-device.service && was_masked=1
	window_open
	stop_agent
	window_close 0 "stopping the agent"
	window_open
	install_release 3
	runs_release localport-session /usr/bin/localport-session v0.0.3
	window_close 1 "the package upgrade to v0.0.3 with the agent stopped"
	if active localport-device; then fail "the stopped agent was started by the upgrade"; fi
	if [ -n "$was_masked" ] && ! masked localport-device.service; then fail "the upgrade unmasked the agent"; fi
}

step_override() {
	step "edit --full copy of the launcher service survives a reinstall"
	window_open
	systemctl unmask localport-device.service
	window_close 0 "systemctl unmask of the agent"
	window_open
	script -qec 'SYSTEMD_EDITOR=true systemctl edit --full localport-session.service' /dev/null >/dev/null ||
		fail "systemctl edit --full failed"
	window_close 0 "systemctl edit --full of the launcher"
	copy=/etc/systemd/system/localport-session.service
	grep -qx 'X-Managed-By=localport' "$copy" || fail "$copy is not a copy of the vendor unit"
	window_open
	install_release 3 reinstall
	runs_release localport-session /usr/bin/localport-session v0.0.3
	window_close 1 "the package reinstall of v0.0.3"
	[ -f "$copy" ] || fail "the reinstall removed $copy"
	grep -qF "$copy (a systemctl edit --full copy" /tmp/install.log || { cat /tmp/install.log >&2; fail "the upgrade did not list $copy"; }
	window_open
	systemctl revert localport-session.service >/dev/null
	window_close 0 "systemctl revert of the launcher"
	[ ! -e "$copy" ] || fail "systemctl revert left $copy"
	window_open
	systemctl mask localport-device.service
	window_close 0 "systemctl mask of the agent"
}

# run_status_served: `localport status` answers with the run's own status
# document, not the config's fallback (the per-run launcher binds the status
# path when no installed service owns it).
run_status_served() {
	out=$(/usr/bin/localport status 2>&1) && ! printf '%s\n' "$out" | grep -qF "showing the config's"
}

# start_foreground BINARY: starts `BINARY run --system` in the background and
# waits until it serves, `localport status` answering with the run's status
# document; sets fg to its pid.
start_foreground() {
	"$1" run --system </dev/null >/tmp/foreground.log 2>&1 &
	fg=$!
	i=0
	until run_status_served; do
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
	run_status_served || { cat /tmp/foreground.log >&2; fail "status does not show the run's document after the foreground run restarted: $out"; }
}

step_foreground() {
	step "root foreground run: restart on v0.0.2, another copy left on its release"
	window_open
	install_release 1
	window_close 1 "the package install of v0.0.1 without the service"
	write_config
	window_open
	start_foreground /usr/bin/localport
	window_close 1 "a root foreground run"
	window_open
	install_release 2
	foreground_runs /usr/bin/localport v0.0.2
	window_close 1 "the package upgrade to v0.0.2 under a foreground run"
	stop_foreground
	mkdir -p /opt/localport-copy
	cp /usr/bin/localport /usr/bin/localport-session /opt/localport-copy/
	window_open
	start_foreground /opt/localport-copy/localport
	window_close 1 "a root foreground run of a copy"
	window_open
	install_release 3
	foreground_runs /opt/localport-copy/localport v0.0.2
	window_close 1 "the package upgrade to v0.0.3 under a copy's foreground run"
	grep -qF 'runs another copy' /tmp/install.log || { cat /tmp/install.log >&2; fail "the upgrade did not report the other copy"; }
	stop_foreground
	rm -rf /opt/localport-copy
}

step_start_agent() {
	step "start the agent on v0.0.3"
	window_open
	start_agent
	runs_release localport-device /usr/bin/localport v0.0.3
	window_close 1 "starting the agent"
}

step_remove() {
	step "remove the package"
	was_masked=
	[ "$manager" = systemd ] && masked localport-device.service && was_masked=1
	window_open
	case $format in
	deb) DEBIAN_FRONTEND=noninteractive apt-get remove -qq -y localport >/dev/null ;;
	rpm) dnf -q -y remove localport ;;
	apk) apk del -q localport ;;
	esac
	window_close 0 "the package removal"
	if [ "$manager" = systemd ]; then
		no_units_left
		if [ -n "$was_masked" ]; then
			masked localport-device.service || fail "the removal deleted the mask"
			window_open
			systemctl unmask localport-device.service
			window_close 0 "systemctl unmask of the agent"
		fi
	else
		for f in $definitions; do
			[ ! -e "$f" ] || fail "$f is left after removal"
		done
	fi
	for s in /run/localport/session.sock /run/localport/status.sock; do
		[ ! -S "$s" ] || fail "$s is left after removal"
	done
	[ -f "$device_dir/agent.yaml" ] || fail "removal deleted the device config; only a purge may"
	if [ "$format" = deb ]; then
		window_open
		DEBIAN_FRONTEND=noninteractive apt-get purge -qq -y localport >/dev/null
		window_close 0 "the package purge"
		[ ! -e "$device_dir" ] || fail "purge left $device_dir"
	fi
}

step_tarball() {
	step "binary install in /usr/local beside no package"
	bin=/usr/local/bin
	unitdir=/usr/local/lib/systemd/system
	extract 1
	extract 2
	place 1 "$bin"
	write_config
	window_open
	"$bin/localport" service install
	units_only_in "$unitdir"
	runs_release localport-device "$bin/localport" v0.0.1 "$bin/localport"
	window_close 1 "the binary install's service install"
	place 2 "$bin"
	window_open
	"$bin/localport" service upgrade
	runs_release localport-device "$bin/localport" v0.0.2 "$bin/localport"
	runs_release localport-session "$bin/localport-session" v0.0.2 "$bin/localport"
	window_close 1 "the binary install's service upgrade"
	window_open
	systemctl mask --now localport-device.service || fail "systemctl mask of the binary install's agent failed"
	window_close 0 "systemctl mask --now of the binary install's agent"
	window_open
	"$bin/localport" service upgrade || fail "service upgrade with the agent masked failed"
	window_close 1 "service upgrade with the agent masked"
	if active localport-device; then fail "service upgrade started the masked agent"; fi
	window_open
	"$bin/localport" service uninstall
	window_close 0 "the binary install's service uninstall"
	no_units_left
	masked localport-device.service || fail "service uninstall deleted the mask"
	window_open
	systemctl unmask localport-device.service
	window_close 0 "systemctl unmask of the binary install's agent"
	window_open
	"$bin/localport" service install
	runs_release localport-device "$bin/localport" v0.0.2 "$bin/localport"
	window_close 1 "the binary install's service install again"
	window_open
	if try_release 1; then fail "the package installed over the binary install's device service"; fi
	window_close 0 "the refused package install"
	grep -qF "a binary install's device service" /tmp/install.log || { cat /tmp/install.log >&2; fail "the pre-install refusal is not shown"; }
	[ "$(dpkg-query -W -f='${db:Status-Status}' localport 2>/dev/null || true)" != installed ] || fail "the refused package is installed"
	window_open
	"$bin/localport" service uninstall
	window_close 0 "the binary install's service uninstall"
	window_open
	install_release 1
	window_close 1 "the package install of v0.0.1 after the binary install"
	window_open
	if "$bin/localport" service install >/tmp/other.log 2>&1; then fail "the binary install's service install over the package succeeded"; fi
	window_close 0 "the refused binary service install"
	grep -qF AG181 /tmp/other.log || { cat /tmp/other.log >&2; fail "service install over the package did not refuse AG181"; }
	window_open
	DEBIAN_FRONTEND=noninteractive apt-get purge -qq -y localport >/dev/null
	window_close 0 "the package purge"
	no_units_left
	rm -f "$bin/localport" "$bin/localport-session"
}

step_kept_copy() {
	step "binary uninstall keeps and lists an edit --full copy; another binary refuses it"
	bin=/usr/local/bin
	copy=/etc/systemd/system/localport-device.service
	extract 2
	place 2 "$bin"
	write_config
	window_open
	"$bin/localport" service install
	runs_release localport-device "$bin/localport" v0.0.2 "$bin/localport"
	window_close 1 "the binary install's service install"
	window_open
	script -qec 'SYSTEMD_EDITOR=true systemctl edit --full localport-device.service' /dev/null >/dev/null ||
		fail "systemctl edit --full failed"
	window_close 0 "systemctl edit --full of the binary install's agent"
	grep -qx 'X-Localport-Unit-Dir=/usr/local/lib/systemd/system' "$copy" || fail "$copy is not a copy of the binary install's unit"
	window_open
	"$bin/localport" service uninstall >/tmp/uninstall.log 2>&1 || { cat /tmp/uninstall.log >&2; fail "service uninstall with an edit --full copy failed"; }
	window_close 0 "the binary install's service uninstall with a kept copy"
	{ grep -qxF "    $copy" /tmp/uninstall.log && grep -qF 'delete them and run systemctl daemon-reload' /tmp/uninstall.log; } ||
		{ cat /tmp/uninstall.log >&2; fail "service uninstall did not list $copy with its remedy"; }
	[ -f "$copy" ] || fail "service uninstall removed $copy"
	"$bin/localport" status >/tmp/status.log 2>&1 || true
	grep -qF 'not installed' /tmp/status.log || { cat /tmp/status.log >&2; fail "status does not report the device service as not installed"; }
	place 2 /opt/localport/bin
	window_open
	if /opt/localport/bin/localport service install >/tmp/other.log 2>&1; then fail "service install from another binary over the copy succeeded"; fi
	window_close 0 "the refused service install over the copy"
	{ grep -qF AG041 /tmp/other.log && grep -qF "runs $bin/localport," /tmp/other.log; } ||
		{ cat /tmp/other.log >&2; fail "service install from another binary did not refuse the copy that runs $bin/localport"; }
	window_open
	rm -f "$copy"
	systemctl daemon-reload
	window_close 0 "removing the copy and daemon-reload"
	no_units_left
	rm -rf /opt/localport "$bin/localport" "$bin/localport-session"
}

step_tarball_etc() {
	step "binary install with /usr/local read-only: units in /etc/systemd/system"
	bin=/opt/localport/bin
	mount --bind /usr/local /usr/local
	mount -o remount,ro,bind /usr/local
	place 1 "$bin"
	write_config
	window_open
	"$bin/localport" service install
	units_only_in /etc/systemd/system
	runs_release localport-device "$bin/localport" v0.0.1 "$bin/localport"
	window_close 1 "the /etc binary install's service install"
	place 2 "$bin"
	window_open
	"$bin/localport" service upgrade
	runs_release localport-device "$bin/localport" v0.0.2 "$bin/localport"
	window_close 1 "the /etc binary install's service upgrade"
	window_open
	"$bin/localport" service uninstall
	window_close 0 "the /etc binary install's service uninstall"
	no_units_left
	umount /usr/local
	rm -rf /opt/localport
}

case ${2:-all} in
all)
	step_install
	step_upgrade_running
	[ "$manager" = systemd ] && step_mask
	step_upgrade_stopped
	[ "$manager" = systemd ] && step_override
	step_remove
	step_foreground
	step_remove
	if [ "$format" = deb ]; then
		step_tarball
		step_kept_copy
		step_tarball_etc
	fi
	echo "--- $format: ok"
	;;
diagnostics) diagnostics ;;
install | enrol | upgrade-running | mask | upgrade-stopped | override | start-agent | remove | foreground | tarball | kept-copy | tarball-etc)
	"step_$(echo "$2" | tr - _)"
	echo "--- $format: $2 ok"
	;;
*) fail "unknown step $2" ;;
esac
