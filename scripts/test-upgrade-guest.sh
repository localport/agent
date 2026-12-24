#!/bin/sh
# The guest half of scripts/test-upgrade.sh: runs as root under systemd or OpenRC
# and stops at the first failure.
#
#   test-upgrade-guest.sh <deb|rpm|apk> [STEP]
#
# /pkg/v1 to /pkg/v3 hold the packages and binaries of v0.0.1 to v0.0.3. `all`,
# the default, runs the steps of its format in this order:
#
#   install          install v1 and the service, over a device with no credential
#   upgrade-running  upgrade to v2; both services restart on it
#   mask             systemd: mask the agent
#   upgrade-stopped  upgrade to v3; a stopped or masked agent stays as it was
#   override         systemd: an `edit --full` copy survives a reinstall
#   remove           remove the package; the device config stays until a deb purge
#   foreground       a root `run` restarts on an upgrade; a copy elsewhere does not.
#                    `all` runs remove again after it.
#   self-install     a download installs and upgrades itself, refuses an older or
#                    different build and recovers from a killed upgrade
#   self-rollback    systemd: a release that does not start is undone
#   self-uninstall   `service uninstall` deletes the copy and keeps the config
#   self-package     rpm, apk: the package beside a self-installed copy
#   tarball          deb: a binary put in /usr/local/bin by hand is used in place
#   kept-copy        deb: uninstall keeps an `edit --full` copy of a unit
#   self-etc         deb: with /usr/local read-only, installs in /opt/bin
#
# Steps the caller runs by name:
#
#   enrol            in place of install: enrol with $UPGRADE_JOIN_TOKEN, trusting
#                    /dev-ca.pem, and print the device's host
#   start-agent      start the agent again after upgrade-stopped
#   elevate          rpm: `up` of a non-root user through sudo and run0; it stops
#                    before it spends a token
#   selinux-begin    rpm: start of the denial check
#   selinux          rpm: domains and labels are right, with no denial since
#                    selinux-begin
#   diagnostics      print the services' state and journal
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
	[ ! -x /usr/bin/localport ] || /usr/bin/localport status >&2 || true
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

# release_file N: release vN's bare binary for this libc.
release_file() {
	case $format in
	apk) echo "/pkg/v$1/localport_musl" ;;
	*) echo "/pkg/v$1/localport_glibc" ;;
	esac
}

# place N DIR: puts release vN's binary in DIR by hand.
place() {
	mkdir -p "$2"
	rm -f "$2/localport"
	install -m 0755 "$(release_file "$1")" "$2/localport"
}

# download N: puts release vN's binary at $dl, owned by another account, as a
# user's download is.
dl=/var/tmp/localport-download/localport
download() {
	place "$1" "${dl%/*}"
	chown nobody "${dl%/*}" "$dl"
}

# self_installed BINARY N: BINARY is release vN's file, root-owned and
# recorded, and no upgrade is open.
record_dir=/var/lib/localport-install
self_installed() {
	cmp -s "$1" "$(release_file "$2")" || fail "$1 is not release v0.0.$2's file"
	for f in "$1:755" "$record_dir:755" "$record_dir/install.json:644"; do
		mode=$(stat -c '%u:%g:%a' "${f%:*}") || fail "${f%:*} is missing"
		[ "$mode" = "0:0:${f##*:}" ] || fail "${f%:*} is $mode, want 0:0:${f##*:}"
	done
	{ grep -qF "\"path\":\"$1\"" "$record_dir/install.json" && grep -qF "\"version\":\"v0.0.$2\"" "$record_dir/install.json"; } ||
		fail "install.json does not record $1 as v0.0.$2: $(cat "$record_dir/install.json")"
	for f in "$record_dir/upgrade.json" "${1%/*}/.localport-previous" "${1%/*}"/.localport-staged-*; do
		[ ! -e "$f" ] || fail "$f is left"
	done
}

# self_removed BINARY: BINARY, its record and the services are gone and the
# device config is kept.
self_removed() {
	for f in "$1" "$record_dir" "${1%/*}/.localport-previous"; do
		[ ! -e "$f" ] || fail "service uninstall left $f"
	done
	if [ "$manager" = systemd ]; then
		no_units_left
	else
		for f in $definitions; do
			[ ! -e "$f" ] || fail "service uninstall left $f"
		done
	fi
	[ -f "$device_dir/agent.yaml" ] || fail "service uninstall deleted the device config"
}

# refused CODE COMMAND...: COMMAND fails with error CODE.
refused() {
	code=$1
	shift
	if "$@" >/tmp/refused.log 2>&1; then
		cat /tmp/refused.log >&2
		fail "$* succeeded, want $code"
	fi
	grep -qF "$code" /tmp/refused.log || { cat /tmp/refused.log >&2; fail "$* did not fail with $code"; }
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
	runs_release localport-session /usr/bin/localport v0.0.1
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
	runs_release localport-session /usr/bin/localport v0.0.1
	window_close 1 "localport up"
	# The first probe's verdict can be a moment behind the start.
	for _ in $(seq 30); do
		status=$(/usr/bin/localport status) || fail "localport status failed: $status"
		case $status in *"session auth"*"(checked"*) break ;; esac
		sleep 1
	done
	echo "$status"
	case $status in *"session auth"*"(checked"*) ;; *) fail "the launcher reported no probe" ;; esac
	# Under SELinux this fails when the policy keeps the launcher from /etc/shadow.
	case $status in *"session-account sessions"*) fail "the launcher refuses session-account sessions" ;; esac
}

step_upgrade_running() {
	step "upgrade a running service to v0.0.2"
	starts=$(launcher_starts)
	window_open
	install_release 2
	runs_release localport-device /usr/bin/localport v0.0.2
	runs_release localport-session /usr/bin/localport v0.0.2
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
	runs_release localport-session /usr/bin/localport v0.0.3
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
	runs_release localport-session /usr/bin/localport v0.0.3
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
	cp /usr/bin/localport /opt/localport-copy/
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

step_self_install() {
	step "a download installs itself in /usr/local/bin and upgrades to v0.0.2"
	bin=/usr/local/bin/localport
	[ ! -e "$bin" ] || fail "$bin exists before the self-install"
	write_config
	download 1
	window_open
	"$dl" service install
	runs_release localport-device "$bin" v0.0.1 "$bin"
	runs_release localport-session "$bin" v0.0.1 "$bin"
	window_close 1 "the download's service install"
	self_installed "$bin" 1
	[ "$manager" != systemd ] || units_only_in /usr/local/lib/systemd/system

	pids="$(main_pid localport-device) $(main_pid localport-session)"
	window_open
	"$dl" service upgrade
	window_close 0 "service upgrade to the installed release"
	[ "$(main_pid localport-device) $(main_pid localport-session)" = "$pids" ] || fail "service upgrade to the installed release restarted a service"

	download 2
	"$dl" status >/tmp/status.log 2>&1 || true
	grep -qF "$dl service upgrade" /tmp/status.log || { cat /tmp/status.log >&2; fail "a newer copy does not name the upgrade command"; }
	window_open
	"$dl" service upgrade
	runs_release localport-device "$bin" v0.0.2 "$bin"
	runs_release localport-session "$bin" v0.0.2 "$bin"
	window_close 1 "the download's service upgrade"
	self_installed "$bin" 2

	step "an older release and another build of the installed one are refused"
	pids="$(main_pid localport-device) $(main_pid localport-session)"
	download 1
	refused AG201 "$dl" service upgrade
	refused AG201 "$dl" service install
	download 2
	printf x >>"$dl"
	refused AG202 "$dl" service upgrade
	self_installed "$bin" 2
	[ "$(main_pid localport-device) $(main_pid localport-session)" = "$pids" ] || fail "a refused upgrade restarted a service"

	step "an upgrade to v0.0.3 killed before its record is undone"
	download 3
	window_open
	"$dl" service upgrade >/tmp/killed.log 2>&1 &
	upgrade=$!
	# The command watches the restarted agent for 10 s before it records v3.
	i=0
	until cmp -s "$bin" "$(release_file 3)" && [ "$(readlink "/proc/$(main_pid localport-device)/exe" 2>/dev/null)" = "$bin" ]; do
		kill -0 "$upgrade" 2>/dev/null || { cat /tmp/killed.log >&2; fail "the upgrade to v0.0.3 ended before it was killed"; }
		i=$((i + 1))
		[ "$i" -lt 600 ] || { cat /tmp/killed.log >&2; fail "the agent did not restart on v0.0.3"; }
		sleep 0.1
	done
	kill -9 "$upgrade"
	wait "$upgrade" 2>/dev/null || true
	[ -e "$record_dir/upgrade.json" ] || fail "the killed upgrade left no journal"
	download 2
	"$dl" service upgrade
	runs_release localport-device "$bin" v0.0.2 "$bin"
	runs_release localport-session "$bin" v0.0.2 "$bin"
	window_close 2 "the killed upgrade and the command that undid it"
	self_installed "$bin" 2
}

step_self_rollback() {
	step "an upgrade to v0.0.3 that does not start puts v0.0.2 back"
	bin=/usr/local/bin/localport
	dropin=/etc/systemd/system/localport-device.service.d/not-v3.conf
	mkdir -p "${dropin%/*}"
	printf '[Service]\nExecStartPre=/bin/sh -c "! %s version | grep -qF v0.0.3"\n' "$bin" >"$dropin"
	systemctl daemon-reload
	download 3
	window_open
	refused AG204 "$dl" service upgrade
	runs_release localport-device "$bin" v0.0.2 "$bin"
	runs_release localport-session "$bin" v0.0.2 "$bin"
	window_close 2 "the failed upgrade and its rollback"
	self_installed "$bin" 2
	rm -f "$dropin"
	systemctl daemon-reload
}

step_self_uninstall() {
	step "the self-installed copy removes itself"
	bin=/usr/local/bin/localport
	window_open
	"$bin" service uninstall
	window_close 0 "the self-installed copy's service uninstall"
	self_removed "$bin"
	download 2
	"$dl" service uninstall || fail "a second service uninstall failed"
	self_removed "$bin"
	rm -rf "${dl%/*}"
}

step_self_package() {
	step "the package beside a self-installed copy"
	bin=/usr/local/bin/localport
	write_config
	download 1
	"$dl" service install
	runs_release localport-device "$bin" v0.0.1 "$bin"
	if [ "$format" = apk ]; then
		pids="$(main_pid localport-device) $(main_pid localport-session)"
		install_release 1
		install_release 2
		refused AG181 "$dl" service upgrade
		apk del -q localport
		self_installed "$bin" 1
		[ "$(main_pid localport-device) $(main_pid localport-session)" = "$pids" ] || fail "the package restarted the copy's services"
		install_release 2
		"$bin" service uninstall
		self_removed "$bin"
		/usr/bin/localport service install
		runs_release localport-device /usr/bin/localport v0.0.2
		step_remove
		rm -rf "${dl%/*}"
		return
	fi
	rpm -i --nopre --nosignature /pkg/v1/localport-*.rpm || fail "rpm -i --nopre failed"
	pids="$(main_pid localport-device) $(main_pid localport-session)"
	dnf -q -y remove localport
	self_installed "$bin" 1
	units_only_in /usr/local/lib/systemd/system
	[ "$(main_pid localport-device) $(main_pid localport-session)" = "$pids" ] || fail "removing the package restarted the copy's services"
	if [ -e /sys/fs/selinux/enforce ]; then
		semodule -l | grep -qx localport || fail "removing the package removed the module the copy's services need"
	fi
	rpm -i --nopre --nosignature /pkg/v1/localport-*.rpm || fail "the second rpm -i --nopre failed"
	"$bin" service uninstall
	self_removed_beside_package
	step_remove
	rm -rf "${dl%/*}"
}

# self_removed_beside_package: the copy and its units are gone and the
# package's units are in place, stopped.
self_removed_beside_package() {
	for f in "$bin" "$record_dir"; do
		[ ! -e "$f" ] || fail "service uninstall beside the package left $f"
	done
	units_only_in /usr/lib/systemd/system
	if active localport-device; then fail "a service runs after service uninstall beside the package"; fi
}

step_tarball() {
	step "binary put in /usr/local/bin beside no package"
	bin=/usr/local/bin
	unitdir=/usr/local/lib/systemd/system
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
	runs_release localport-session "$bin/localport" v0.0.2 "$bin/localport"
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
	cmp -s "$bin/localport" "$(release_file 2)" || fail "service uninstall removed a binary it did not install"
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
	"$bin/localport" service install >/tmp/other.log 2>&1 || { cat /tmp/other.log >&2; fail "service install from a binary beside the package failed"; }
	runs_release localport-device /usr/bin/localport v0.0.1
	runs_release localport-session /usr/bin/localport v0.0.1
	window_close 1 "service install from a binary beside the package"
	grep -qF 'upgrade the localport package with apt' /tmp/other.log || { cat /tmp/other.log >&2; fail "the newer binary does not name the package manager"; }
	units_only_in /usr/lib/systemd/system
	[ ! -e "$record_dir" ] || fail "a package host has an install record"
	window_open
	DEBIAN_FRONTEND=noninteractive apt-get purge -qq -y localport >/dev/null
	window_close 0 "the package purge"
	no_units_left
	rm -f "$bin/localport"
}

step_kept_copy() {
	step "binary uninstall keeps and lists an edit --full copy; another binary refuses it"
	bin=/usr/local/bin
	copy=/etc/systemd/system/localport-device.service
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
	place 2 /opt/bin
	window_open
	refused AG041 /opt/bin/localport service install
	window_close 0 "the refused service install over the copy"
	grep -qF "runs $bin/localport," /tmp/refused.log ||
		{ cat /tmp/refused.log >&2; fail "the refusal does not name the binary the copy runs"; }
	window_open
	rm -f "$copy"
	systemctl daemon-reload
	window_close 0 "removing the copy and daemon-reload"
	no_units_left
	rm -rf /opt/bin "$bin/localport"
}

step_self_etc() {
	step "self-install with /usr/local read-only: /opt/bin, units in /etc/systemd/system"
	bin=/opt/bin/localport
	mount --bind /usr/local /usr/local
	mount -o remount,ro,bind /usr/local
	write_config
	download 1
	window_open
	"$dl" service install >/tmp/self-etc.log 2>&1 || { cat /tmp/self-etc.log >&2; fail "service install with /usr/local read-only failed"; }
	units_only_in /etc/systemd/system
	runs_release localport-device "$bin" v0.0.1 "$bin"
	window_close 1 "service install with /usr/local read-only"
	self_installed "$bin" 1
	grep -qF "$bin is not on PATH" /tmp/self-etc.log || { cat /tmp/self-etc.log >&2; fail "service install does not say that $bin is not on PATH"; }
	# The recorded path stays in use once /usr/local can be written again.
	umount /usr/local
	download 2
	window_open
	"$dl" service upgrade
	runs_release localport-device "$bin" v0.0.2 "$bin"
	window_close 1 "service upgrade of the copy in /opt/bin"
	self_installed "$bin" 2
	[ ! -e /usr/local/bin/localport ] || fail "the upgrade wrote a second copy to /usr/local/bin"
	window_open
	"$bin" service uninstall
	window_close 0 "service uninstall of the copy in /opt/bin"
	self_removed "$bin"
	rm -rf /opt/bin "${dl%/*}"
}

# as_elevate_user TOOL COMMAND: COMMAND as the user, in a terminal, with TOOL the
# only elevation tool on its PATH.
elevate_home=/home/lpelevate
as_elevate_user() {
	rm -rf "$elevate_home/tools"
	mkdir -p "$elevate_home/tools"
	ln -s "$(command -v "$1")" "$elevate_home/tools/$1"
	su - lpelevate -c "script -qec 'env PATH=$elevate_home/tools $2' /dev/null" 2>&1
}

step_elevate() {
	bin=/usr/local/bin/localport
	[ ! -e "$bin" ] || fail "$bin exists before the elevated up"
	write_config
	useradd --create-home lpelevate
	printf '%s\n' 'lpelevate ALL=(ALL) NOPASSWD: ALL' >/etc/sudoers.d/lpelevate
	chmod 0440 /etc/sudoers.d/lpelevate
	tools=sudo
	if command -v run0 >/dev/null 2>&1; then
		tools="sudo run0"
		cat >/etc/polkit-1/rules.d/49-localport-check.rules <<'EOF_RULE'
polkit.addRule(function(action, subject) {
	if (action.id == "org.freedesktop.systemd1.manage-units" && subject.user == "lpelevate") return polkit.Result.YES;
});
EOF_RULE
		systemctl restart polkit
	fi
	place 1 "$elevate_home/download"
	# A well-formed token of no team: up checks the form before it dials.
	printf 'lpj_%s_%064d\n' "$(printf '%052d' 0 | tr 0 a)" 0 >"$elevate_home/token"
	chown -R lpelevate: "$elevate_home"
	chmod 0600 "$elevate_home/token"
	restorecon -R "$elevate_home"
	for tool in $tools; do
		step "a user without root installs and removes localport through $tool"
		if out=$(as_elevate_user "$tool" "LOCALPORT_JOIN_TOKEN_FILE=$elevate_home/token $elevate_home/download/localport up --api https://127.0.0.1:1 --wait 0"); then
			fail "up through $tool exited 0: $out"
		fi
		case $out in *"[AG126]"*) ;; *) fail "up through $tool did not reach the token spend: $out" ;; esac
		self_installed "$bin" 1
		case $(stat -c %C "$bin") in *:localport_exec_t:*) ;; *) fail "$bin is labelled $(stat -c %C "$bin"), want localport_exec_t" ;; esac
		out=$(as_elevate_user "$tool" "$elevate_home/download/localport service uninstall") || fail "service uninstall through $tool: $out"
		self_removed "$bin"
	done
	rm -f /etc/sudoers.d/lpelevate /etc/polkit-1/rules.d/49-localport-check.rules
	# The user's manager outlives its last session by some seconds, and userdel
	# refuses a user with processes.
	loginctl terminate-user lpelevate 2>/dev/null || true
	i=0
	while pgrep -u lpelevate >/dev/null; do
		i=$((i + 1))
		[ "$i" -lt 60 ] || fail "lpelevate still has processes: $(ps -u lpelevate -o pid=,args=)"
		sleep 0.5
	done
	userdel -r lpelevate
}

selinux_mark=/var/tmp/localport-selinux-mark

step_selinux_begin() {
	step "mark the start of the SELinux denial check"
	# ausearch reads -ts in the locale's %x format.
	LC_ALL=C date '+%x %T' >"$selinux_mark"
}

# in_domain SERVICE TYPE: SERVICE runs, within 30 s, in the SELinux type TYPE.
in_domain() {
	i=0
	while pid=$(main_pid "$1") && [ -z "$pid" ]; do
		i=$((i + 1))
		[ "$i" -lt 60 ] || fail "$1 does not run"
		sleep 0.5
	done
	label=$(tr -d '\0' <"/proc/$pid/attr/current")
	case $label in
	*:"$2":*) ;;
	*) fail "$1 (pid $pid) runs as $label, want type $2" ;;
	esac
}

step_selinux() {
	step "SELinux domains, labels and denials (checked from $(id -Z))"
	[ -f "$selinux_mark" ] || fail "no selinux-begin mark"
	[ "$(getenforce)" = Enforcing ] || fail "SELinux is $(getenforce), want Enforcing"
	systemctl -q is-active auditd || fail "auditd is not running, so denials would go unrecorded"
	modules=$(semodule -l) || fail "semodule -l failed"
	bin=
	if rpm -q localport >/dev/null 2>&1; then
		bin=/usr/bin/localport
	elif [ -e /usr/local/bin/localport ]; then
		bin=/usr/local/bin/localport
	fi
	if [ -n "$bin" ]; then
		printf '%s\n' "$modules" | grep -qx localport || fail "the localport module is not loaded"
		case $(stat -c %C "$bin") in
		*:localport_exec_t:*) ;;
		*) fail "$bin is labelled $(stat -c %C "$bin"), want localport_exec_t" ;;
		esac
		in_domain localport-device localport_t
		in_domain localport-session localport_session_t
	elif printf '%s\n' "$modules" | grep -qx localport; then
		fail "the localport module is left after the removal"
	fi
	# The paths internal/service/selinux_linux.go selinuxLabelled names.
	drift=$(restorecon -inRv /usr/bin/localport /usr/local/bin/localport /opt/bin/localport \
		/etc/localport-device /var/lib/localport /run/localport 2>&1) || fail "restorecon: $drift"
	[ -z "$drift" ] || fail "labels differ from the policy: $drift"
	read -r since_date since_time <"$selinux_mark"
	# ausearch exits 1 both with no match and on an error.
	rc=0
	denials=$(LC_ALL=C ausearch -i -m AVC,USER_AVC,SELINUX_ERR,USER_SELINUX_ERR -ts "$since_date" "$since_time" 2>&1) || rc=$?
	case $rc:$denials in
	"1:<no matches>") ;;
	0:*) fail "SELinux denials since selinux-begin:
$denials" ;;
	*) fail "ausearch exited $rc: $denials" ;;
	esac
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
	step_self_install
	[ "$manager" = systemd ] && step_self_rollback
	step_self_uninstall
	[ "$format" = deb ] || step_self_package
	if [ "$format" = deb ]; then
		step_tarball
		step_kept_copy
		step_self_etc
	fi
	echo "--- $format: ok"
	;;
diagnostics) diagnostics ;;
install | enrol | upgrade-running | mask | upgrade-stopped | override | start-agent | remove | foreground | self-install | self-rollback | self-uninstall | self-package | elevate | tarball | kept-copy | self-etc | selinux-begin | selinux)
	"step_$(echo "$2" | tr - _)"
	echo "--- $format: $2 ok"
	;;
*) fail "unknown step $2" ;;
esac
