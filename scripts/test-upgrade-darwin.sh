#!/usr/bin/env bash
# The macOS upgrade check (`make test-upgrade-darwin`). Run it in a terminal on a
# Mac with no device service. It enrols the Mac on v0.0.1, upgrades it to v0.0.2
# and checks that a Full Disk Access grant survives. Then a foreground run under
# your own account must restart in place when its binary is replaced.
#
# It asks for sudo and, once, for the grant. The service stays installed on
# v0.0.2 afterwards, and so does the grant.
#
# A grant names the signing certificate, so one test certificate is made on the
# first run and kept in $identity_dir for later ones.
#
# UPGRADE_JOIN_TOKEN        join token of a new fleet device
# UPGRADE_OWN_JOIN_TOKEN    a second one, for the run under your account
# UPGRADE_LOGIN             the login of the sessions, $USER by default
# UPGRADE_FDA_PATH          a protected path in the home of UPGRADE_LOGIN,
#                           Library/Safari by default
# UPGRADE_SESSION_CLIENT, UPGRADE_SESSION_IDENTITY  as in test-upgrade.sh
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
[ "$(uname -s)" = Darwin ] || { echo "test-upgrade-darwin.sh needs macOS" >&2; exit 1; }
[ "$(id -u)" -ne 0 ] || { echo "run it as yourself; it uses sudo for the root steps" >&2; exit 1; }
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
app_visible=/Applications/Localport.app
record="/Library/Application Support/Localport/install.json"
lsregister=/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister

fail() { echo "FAIL: $*" >&2; exit 1; }
step() { echo "--- $*"; }

[ ! -e "$plist" ] || fail "a device service is installed ($plist); remove it first: sudo localport service uninstall --purge"
# Each run builds v0.0.1 again, and an installed v0.0.1 with other content is refused (AG202).
[ ! -e "$app_visible" ] || fail "$app_visible exists; move it away first"
[ ! -e "$record" ] || fail "a localport install is recorded ($record); remove it first: sudo /usr/local/bin/localport service uninstall --purge"

work="$(mktemp -d)"
identity_dir="${XDG_STATE_HOME:-$HOME/.local/state}/localport-upgrade-check"
case "$identity_dir" in *[[:space:]]*) echo "the identity directory $identity_dir contains a space" >&2; exit 1 ;; esac
kc="$identity_dir/upgrade-check.keychain-db"
kc_password="$identity_dir/keychain-password"
cert="$identity_dir/cert.pem"
own_pid=
keychains=()
while IFS= read -r k; do keychains+=("$k"); done < <(security list-keychains -d user | xargs -n1)
cleanup() {
	local status=$?
	if [ -n "$own_pid" ]; then kill "$own_pid" 2>/dev/null || true; wait "$own_pid" 2>/dev/null || true; fi
	security list-keychains -d user -s "${keychains[@]}" || true
	security lock-keychain "$kc" 2>/dev/null || true
	rm -rf "$work"
	exit "$status"
}
trap cleanup EXIT

step "test signing identity"
if [ -s "$kc" ] && [ -s "$kc_password" ] && [ -s "$cert" ]; then
	security unlock-keychain -p "$(cat "$kc_password")" "$kc"
	security list-keychains -d user -s "$kc" "${keychains[@]}"
else
(
	umask 077
	rm -rf "$identity_dir"
	mkdir -p "$identity_dir"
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
	/usr/bin/openssl req -x509 -newkey rsa:3072 -nodes -days 3650 -config "$work/cert.cnf" \
		-keyout "$work/key.pem" -out "$cert" 2>/dev/null
	pw="$(/usr/bin/openssl rand -hex 32)"
	/usr/bin/openssl pkcs12 -export -inkey "$work/key.pem" -in "$cert" -passout "pass:$pw" -out "$work/id.p12"
	rm -f "$work/key.pem"
	kpw="$(/usr/bin/openssl rand -hex 32)"
	printf '%s' "$kpw" >"$kc_password"
	security create-keychain -p "$kpw" "$kc"
	security set-keychain-settings -lut 3600 "$kc"
	security unlock-keychain -p "$kpw" "$kc"
	security import "$work/id.p12" -k "$kc" -P "$pw" -T /usr/bin/codesign >/dev/null
	rm -f "$work/id.p12"
	security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$kpw" "$kc" >/dev/null
	# codesign --keychain finds an identity only in a keychain on the search list.
	security list-keychains -d user -s "$kc" "${keychains[@]}"
)
fi
echo "  certificate SHA-1 $(/usr/bin/openssl x509 -in "$cert" -noout -fingerprint -sha1 | sed 's/.*=//; s/://g')"

for v in 1 2; do
	step "build and sign v0.0.$v"
	make -C "$root" --no-print-directory build-darwin VERSION="v0.0.$v" MACOS_RELEASE=1 \
		MACOS_SIGNING_CERT="$cert" MACOS_SIGN_CERT="$cert" MACOS_SIGN_KEYCHAIN="$kc" >/dev/null
	mkdir -p "$work/v$v"
	cp "$root/bin/localport-darwin-$arch" "$work/v$v/localport"
done

# job_pid LABEL: the pid of the running system job LABEL, empty when none.
job_pid() { sudo launchctl print "system/$1" 2>/dev/null | awk '$1 == "pid" && $2 == "=" { print $3; exit }'; }

# runs_release N: both jobs run, the installed CLI and app are release vN, and
# each job's process runs the installed file. Prints the two pids.
runs_release() {
	local agent launcher i bin
	bin="$(plutil -extract path raw -o - "$record")" || fail "$record names no installed copy"
	for i in $(seq 30); do
		agent="$(job_pid io.localport.device)"
		launcher="$(job_pid io.localport.session)"
		[ -n "$agent" ] && [ -n "$launcher" ] && break
		[ "$i" -lt 30 ] || fail "the jobs are not both running (agent '$agent', launcher '$launcher')"
		sleep 1
	done
	cmp -s "$bin" "$work/v$1/localport" || fail "$bin is not v0.0.$1"
	[ "$(defaults read "$app_installed/Contents/Info.plist" CFBundleShortVersionString)" = "0.0.$1" ] ||
		fail "$app_installed is not 0.0.$1"
	[ "$(ps -o comm= -p "$agent")" = "$bin" ] || fail "the agent runs $(ps -o comm= -p "$agent")"
	[ "$(ps -o comm= -p "$launcher")" = "$app_installed/Contents/MacOS/localport" ] ||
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
		# stdout only: the client prints notices on stderr, such as the device
		# service's version differing from its own.
		if out="$("$client" ssh ${identity:+--identity "$identity"} "$USER@$own_host" id -un </dev/null 2>"$work/own/ssh.err")" && [ "$out" = "$USER" ]; then
			step "own-uid session on $1: ok"
			return 0
		fi
		[ "$i" -lt 30 ] || { cat "$work/own/run.log" "$work/own/ssh.err" >&2; fail "no own-uid session on $own_host after $1: $out"; }
		sleep 2
	done
}

# The identity is stable, so an earlier run's grant still matches; clear it so
# up finds none. tccutil resolves the bundle identifier through Launch Services,
# which a copy of the app provides before the install; it finds none under $TMPDIR.
step "clear an earlier run's Full Disk Access grant"
reset="$identity_dir/reset"
rm -rf "$reset"
mkdir "$reset"
tar -xzf "$root/bin/Localport.app-darwin-$arch.tar.gz" -C "$reset"
sudo "$lsregister" -f -R "$reset/Localport.app"
sudo tccutil reset SystemPolicyAllFiles io.localport.session >/dev/null ||
	fail "tccutil could not reset Full Disk Access for io.localport.session"
sudo "$lsregister" -u "$reset/Localport.app"
rm -r "$reset"

step "install v0.0.1 and enrol this Mac"
# up prints its summary, the device's "host" line included, on stderr.
enrol="$(sudo "$work/v1/localport" up "$UPGRADE_JOIN_TOKEN" --enable terminal --logins "$login" </dev/null 2>&1)" ||
	{ printf '%s\n' "$enrol" >&2; fail "enrolment failed"; }
printf '%s\n' "$enrol"
[[ "$enrol" == *"choose Localport in Applications"* ]] || fail "up did not say how to grant Full Disk Access"
host="$(printf '%s\n' "$enrol" | awk '$1 == "host" && NF == 2 { print $2; exit }')"
[ -n "$host" ] || fail "no host line in the enrolment output"
# Assigned first: a failure inside $(...) only ends the subshell.
pids="$(runs_release 1)" || exit 1
read -r agent1 launcher1 <<<"$pids"

step "without Full Disk Access the session cannot read $fda_path in the login's home"
if protected_read; then fail "$fda_path in the login's home is readable without Full Disk Access; pick a protected UPGRADE_FDA_PATH"; fi

echo "In System Settings, Privacy & Security, Full Disk Access: click +, choose Localport in Applications, turn it on, then press Enter."
read -r _ </dev/tty
protected_read || fail "the session still cannot read $fda_path in the login's home with Full Disk Access on v0.0.1"
step "v0.0.1 session reads $fda_path in the login's home"

step "run service upgrade from v0.0.2"
sudo "$work/v2/localport" service upgrade </dev/null
pids="$(runs_release 2)" || exit 1
read -r agent2 launcher2 <<<"$pids"
[ "$agent2" != "$agent1" ] || fail "the agent was not restarted (pid $agent1)"
[ "$launcher2" != "$launcher1" ] || fail "the launcher was not restarted (pid $launcher1)"
codesign --verify --strict -R="identifier \"io.localport.session\"" "$app_visible" || fail "the upgrade left no signed $app_visible"
protected_read || fail "the Full Disk Access grant did not survive the upgrade"
step "v0.0.2 session reads $fda_path in the login's home: the grant survived the upgrade"

step "own-uid foreground run on v0.0.1"
mkdir -p "$work/own/bin" "$work/own/home"
cp "$work/v1/localport" "$work/own/bin/localport"
LOCALPORT_HOME="$work/own/home" "$work/own/bin/localport" up "$UPGRADE_OWN_JOIN_TOKEN" --enable terminal --noui --foreground \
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
