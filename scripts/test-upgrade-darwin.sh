#!/usr/bin/env bash
# Upgrade check for macOS (`make test-upgrade-darwin`), run by a maintainer in
# a terminal on a Mac with no device service installed. It signs releases
# v0.0.1 and v0.0.2 of the working tree the way a release is signed: a
# self-signed code-signing certificate, here a throwaway one made for the run
# in a temporary keychain, embedded in each CLI (MACOS_RELEASE=1) and named as
# leaf in every signature (scripts/release/macos-sign.sh). Then:
#
#   1. installs v1 (CLI and Localport.app) in UPGRADE_DIR and enrols this Mac
#      with `sudo localport up $UPGRADE_JOIN_TOKEN --enable terminal --logins
#      $UPGRADE_LOGIN`, which installs the device service; both jobs run v1
#   2. a shell session as the login cannot read UPGRADE_FDA_PATH
#   3. waits while you turn on Full Disk Access for Localport
#   4. the session reads UPGRADE_FDA_PATH
#   5. places v2 beside it as an installer does (staged, renamed in) and runs
#      `sudo localport service upgrade`; both jobs run v2 with new pids
#   6. the session still reads UPGRADE_FDA_PATH: the grant, keyed to the
#      bundle identifier and the certificate, survived the upgrade
#   7. an own-uid foreground device (`localport up $UPGRADE_OWN_JOIN_TOKEN` as
#      you, LOCALPORT_HOME in a scratch directory) runs v1 from a copy you own
#      and serves a session as you
#   8. that copy is removed and v2 copied in its place (not renamed in): the
#      run restarts in place on v0.0.2 once the copy is complete, and a
#      session runs with no AG180
#
# The keychain, the key and the own-uid run are removed at the end; the service
# stays on v2, signed with the throwaway certificate, until the next install.
# Remove the Full Disk Access grant afterwards if you do not want it.
#
# Environment:
#   UPGRADE_DIR          root-owned directory for the CLI and Localport.app,
#                        default /opt/localport-dev
#   UPGRADE_JOIN_TOKEN   join token of a new fleet device
#   UPGRADE_OWN_JOIN_TOKEN  join token of a second new device, for the
#                        own-uid run (terminal access for you)
#   UPGRADE_LOGIN        the device's login for the sessions, default $USER
#   UPGRADE_FDA_PATH     a path Full Disk Access protects, relative to the
#                        login's home, default Library/Safari
#   UPGRADE_SESSION_CLIENT, UPGRADE_SESSION_IDENTITY  as in test-upgrade.sh
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
[ "$(uname -s)" = Darwin ] || { echo "test-upgrade-darwin.sh needs macOS" >&2; exit 1; }
[ "$(id -u)" -ne 0 ] || { echo "run it as yourself; it uses sudo for the root steps" >&2; exit 1; }
dir="${UPGRADE_DIR:-/opt/localport-dev}"
: "${UPGRADE_JOIN_TOKEN:?UPGRADE_JOIN_TOKEN is required}" "${UPGRADE_OWN_JOIN_TOKEN:?UPGRADE_OWN_JOIN_TOKEN is required}"
login="${UPGRADE_LOGIN:-$USER}"
fda_path="${UPGRADE_FDA_PATH:-Library/Safari}"
client="${UPGRADE_SESSION_CLIENT:-$root/bin/localport}"
identity="${UPGRADE_SESSION_IDENTITY:-}"
[ -x "$client" ] || { echo "the session client $client is missing; run make build" >&2; exit 1; }
arch="$(uname -m)"
[ "$arch" = x86_64 ] && arch=amd64
plist=/Library/LaunchDaemons/io.localport.device.plist
app_installed="/Library/Application Support/Localport/Localport.app"

fail() { echo "FAIL: $*" >&2; exit 1; }
step() { echo "--- $*"; }

[ ! -e "$plist" ] || fail "a device service is installed ($plist); remove it first: sudo localport service uninstall --purge"

work="$(mktemp -d)"
kc="$work/upgrade-check.keychain-db"
own_pid=
keychains=()
while IFS= read -r k; do keychains+=("$k"); done < <(security list-keychains -d user | xargs -n1)
cleanup() {
	local status=$?
	if [ -n "$own_pid" ]; then kill "$own_pid" 2>/dev/null || true; wait "$own_pid" 2>/dev/null || true; fi
	security list-keychains -d user -s "${keychains[@]}" || true
	security delete-keychain "$kc" 2>/dev/null || true
	rm -rf "$work"
	exit "$status"
}
trap cleanup EXIT

step "throwaway signing certificate"
(
	umask 077
	cat >"$work/cert.cnf" <<'EOF'
[req]
distinguished_name = dn
prompt = no
x509_extensions = ext
[dn]
CN = Localport upgrade check
[ext]
basicConstraints = critical, CA:false
keyUsage = critical, digitalSignature
extendedKeyUsage = critical, codeSigning
EOF
	/usr/bin/openssl req -x509 -newkey rsa:3072 -nodes -days 2 -config "$work/cert.cnf" \
		-keyout "$work/key.pem" -out "$work/cert.pem" 2>/dev/null
	pw="$(/usr/bin/openssl rand -hex 32)"
	/usr/bin/openssl pkcs12 -export -inkey "$work/key.pem" -in "$work/cert.pem" -passout "pass:$pw" -out "$work/id.p12"
	rm -f "$work/key.pem"
	kpw="$(/usr/bin/openssl rand -hex 32)"
	security create-keychain -p "$kpw" "$kc"
	security set-keychain-settings -lut 3600 "$kc"
	security unlock-keychain -p "$kpw" "$kc"
	security import "$work/id.p12" -k "$kc" -P "$pw" -T /usr/bin/codesign >/dev/null
	rm -f "$work/id.p12"
	security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$kpw" "$kc" >/dev/null
	# codesign --keychain finds an identity only in a keychain on the search list.
	security list-keychains -d user -s "$kc" "${keychains[@]}"
)

for v in 1 2; do
	step "build and sign v0.0.$v"
	make -C "$root" --no-print-directory build-darwin VERSION="v0.0.$v" MACOS_RELEASE=1 \
		MACOS_SIGNING_CERT="$work/cert.pem" MACOS_SIGN_CERT="$work/cert.pem" MACOS_SIGN_KEYCHAIN="$kc" >/dev/null
	mkdir -p "$work/v$v"
	cp "$root/bin/localport-darwin-$arch" "$work/v$v/localport"
	tar -xzf "$root/bin/localport-session-darwin-$arch.tar.gz" -C "$work/v$v"
done

# place N: puts release vN at $dir as an installer does: each file staged in
# $dir, then renamed over the installed one.
place() {
	sudo rm -rf "$dir/.upgrade-stage"
	sudo mkdir -m 0755 "$dir/.upgrade-stage"
	sudo cp -R "$work/v$1/localport" "$work/v$1/Localport.app" "$dir/.upgrade-stage/"
	sudo chown -R root:wheel "$dir/.upgrade-stage"
	sudo chmod -R go-w "$dir/.upgrade-stage"
	sudo rm -rf "$dir/Localport.app.old"
	if [ -e "$dir/Localport.app" ]; then sudo mv "$dir/Localport.app" "$dir/Localport.app.old"; fi
	sudo mv "$dir/.upgrade-stage/Localport.app" "$dir/Localport.app"
	sudo mv "$dir/.upgrade-stage/localport" "$dir/localport"
	sudo rm -rf "$dir/.upgrade-stage" "$dir/Localport.app.old"
}

# job_pid LABEL: the pid of the running system job LABEL, empty when none.
job_pid() { sudo launchctl print "system/$1" 2>/dev/null | awk '$1 == "pid" && $2 == "=" { print $3; exit }'; }

# runs_release N: both jobs run, the installed CLI and app are release vN, and
# each job's process runs the installed file. Prints the two pids.
runs_release() {
	local agent launcher i
	for i in $(seq 30); do
		agent="$(job_pid io.localport.device)"
		launcher="$(job_pid io.localport.session)"
		[ -n "$agent" ] && [ -n "$launcher" ] && break
		[ "$i" -lt 30 ] || fail "the jobs are not both running (agent '$agent', launcher '$launcher')"
		sleep 1
	done
	"$dir/localport" version | grep -qF "v0.0.$1" || fail "$dir/localport is not v0.0.$1"
	[ "$(defaults read "$app_installed/Contents/Info.plist" CFBundleShortVersionString)" = "0.0.$1" ] ||
		fail "$app_installed is not 0.0.$1"
	[ "$(ps -o comm= -p "$agent")" = "$dir/localport" ] || fail "the agent runs $(ps -o comm= -p "$agent")"
	[ "$(ps -o comm= -p "$launcher")" = "$app_installed/Contents/MacOS/localport-session" ] ||
		fail "the launcher runs $(ps -o comm= -p "$launcher")"
	echo "$agent $launcher"
}

# protected_read: true when a shell session as the login lists its
# UPGRADE_FDA_PATH; retries for 60 s over a restart or a fresh enrolment.
protected_read() {
	local out i
	for i in $(seq 30); do
		out="$("$client" ssh ${identity:+--identity "$identity"} "$login@$host" \
			"ls \"\$HOME/$fda_path\" >/dev/null && echo readable" </dev/null 2>&1)" || true
		case "$out" in
		*readable*) return 0 ;;
		*"Operation not permitted"*) return 1 ;;
		esac
		[ "$i" -lt 30 ] || fail "no session as $login on $host: $out"
		sleep 2
	done
}

# own_session_works RELEASE: a terminal session as this user on the own-uid
# run's device runs, within 60 s.
own_session_works() {
	local out i
	for i in $(seq 30); do
		if out="$("$client" ssh ${identity:+--identity "$identity"} "$USER@$own_host" id -un </dev/null 2>&1)" && [ "$out" = "$USER" ]; then
			step "own-uid session on $1: ok"
			return 0
		fi
		[ "$i" -lt 30 ] || { cat "$work/own/run.log" >&2; fail "no own-uid session on $own_host after $1: $out"; }
		sleep 2
	done
}

step "install v0.0.1 and enrol this Mac"
place 1
# up prints its summary, the device's "host" line included, on stderr.
enrol="$(sudo "$dir/localport" up "$UPGRADE_JOIN_TOKEN" --enable terminal --logins "$login" </dev/null 2>&1)" ||
	{ printf '%s\n' "$enrol" >&2; fail "enrolment failed"; }
printf '%s\n' "$enrol"
host="$(printf '%s\n' "$enrol" | awk '$1 == "host" && NF == 2 { print $2; exit }')"
[ -n "$host" ] || fail "no host line in the enrolment output"
# Assigned first: a failure inside $(...) only ends the subshell.
pids="$(runs_release 1)" || exit 1
read -r agent1 launcher1 <<<"$pids"

step "without Full Disk Access the session cannot read $fda_path in the login's home"
if protected_read; then fail "$fda_path in the login's home is readable without Full Disk Access; pick a protected UPGRADE_FDA_PATH"; fi

echo "Turn on Full Disk Access for Localport (System Settings, Privacy & Security, Full Disk Access), then press Enter."
read -r _ </dev/tty
protected_read || fail "the session still cannot read $fda_path in the login's home with Full Disk Access on v0.0.1"
step "v0.0.1 session reads $fda_path in the login's home"

step "place v0.0.2 and run service upgrade"
place 2
sudo "$dir/localport" service upgrade </dev/null
pids="$(runs_release 2)" || exit 1
read -r agent2 launcher2 <<<"$pids"
[ "$agent2" != "$agent1" ] || fail "the agent was not restarted (pid $agent1)"
[ "$launcher2" != "$launcher1" ] || fail "the launcher was not restarted (pid $launcher1)"
protected_read || fail "the Full Disk Access grant did not survive the upgrade"
step "v0.0.2 session reads $fda_path in the login's home: the grant survived the upgrade"

step "own-uid foreground run on v0.0.1"
mkdir -p "$work/own/bin" "$work/own/home"
cp "$work/v1/localport" "$work/own/bin/localport"
LOCALPORT_HOME="$work/own/home" "$work/own/bin/localport" up "$UPGRADE_OWN_JOIN_TOKEN" --enable terminal --noui \
	</dev/null >"$work/own/run.log" 2>&1 &
own_pid=$!
own_host=
for _ in $(seq 60); do
	own_host="$(awk '$1 == "host" && NF == 2 { print $2; exit }' "$work/own/run.log")"
	[ -n "$own_host" ] && break
	kill -0 "$own_pid" 2>/dev/null || { cat "$work/own/run.log" >&2; fail "the own-uid run exited"; }
	sleep 1
done
[ -n "$own_host" ] || { cat "$work/own/run.log" >&2; fail "no host line from the own-uid run"; }
own_session_works v0.0.1

step "replace the own-uid binary with a non-atomic copy of v0.0.2"
rm "$work/own/bin/localport"
cp "$work/v2/localport" "$work/own/bin/localport"
for i in $(seq 60); do
	grep -qF 'localport v0.0.2' "$work/own/run.log" && break
	[ "$i" -lt 60 ] || { cat "$work/own/run.log" >&2; fail "the own-uid run did not restart on v0.0.2"; }
	sleep 1
done
kill -0 "$own_pid" 2>/dev/null || { cat "$work/own/run.log" >&2; fail "the own-uid run ended instead of restarting in place"; }
own_session_works v0.0.2
grep -F AG180 "$work/own/run.log" >&2 && fail "the own-uid run refused a session start with AG180"
echo ">>> macOS upgrade check passed"
