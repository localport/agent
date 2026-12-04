#!/usr/bin/env bash
# Upgrade check for the Linux packages (`make test-upgrade`). Builds releases
# v0.0.1, v0.0.2 and v0.0.3 of the working tree for the Docker host's
# architecture, packages each as deb, rpm and apk with nfpm, and runs
# scripts/test-upgrade-guest.sh in a privileged container per format: Debian
# and Fedora with systemd as PID 1, Alpine with OpenRC. Each container and
# image is removed before the next target starts, and everything the check
# created is removed at the end.
#
# Environment (the Makefile sets the images):
#   GO_GLIBC_IMAGE, GO_MUSL_IMAGE   build images
#   DEBIAN_IMAGE, FEDORA_IMAGE, ALPINE_IMAGE   target images
#   UPGRADE_TARGETS   subset of "debian fedora alpine", default all
#   NFPM_VERSION      default v2.49.0
#
# Session mode, UPGRADE_SESSION=1, against a running control plane and edge:
# each target enrols a device with its join token instead of installing the
# service over a placeholder entry, and after the install, the running
# upgrade and the restart on v3, opens a terminal session as the login lptest
# with `localport ssh` and checks it runs as lptest.
#   UPGRADE_JOIN_TOKEN_DEBIAN, _FEDORA, _ALPINE   one join token per target
#   UPGRADE_CA       PEM CA the containers trust for the API and the edge
#   UPGRADE_EDGE_HOST  edge name the agent dials, default connect.lp.localhost
#   UPGRADE_EDGE_ADDR  address that name maps to in the containers, default
#                    host-gateway (the Docker host); a host-local edge may
#                    answer only on the host's LAN address
#   UPGRADE_SESSION_CLIENT  localport for the sessions, signed in to the same
#                    control plane, default bin/localport
#   UPGRADE_SESSION_IDENTITY  the client's --identity (<team>/<identity>)
#                    when it holds several credentials
#
# Needs Docker. Packages are unsigned and installed as local files.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
: "${GO_GLIBC_IMAGE:?}" "${GO_MUSL_IMAGE:?}" "${DEBIAN_IMAGE:?}" "${FEDORA_IMAGE:?}" "${ALPINE_IMAGE:?}"
targets="${UPGRADE_TARGETS:-debian fedora alpine}"
nfpm_version="${NFPM_VERSION:-v2.49.0}"
session="${UPGRADE_SESSION:-}"
if [ -n "$session" ]; then
	: "${UPGRADE_CA:?session mode needs UPGRADE_CA}"
	ca="$(cd "$(dirname "$UPGRADE_CA")" && pwd)/$(basename "$UPGRADE_CA")"
	[ -s "$ca" ] || { echo "UPGRADE_CA $ca is not a readable file" >&2; exit 1; }
	edge_host="${UPGRADE_EDGE_HOST:-connect.lp.localhost}"
	edge_addr="${UPGRADE_EDGE_ADDR:-host-gateway}"
	client="${UPGRADE_SESSION_CLIENT:-$root/bin/localport}"
	identity="${UPGRADE_SESSION_IDENTITY:-}"
	[ -x "$client" ] || { echo "the session client $client is missing; run make build" >&2; exit 1; }
fi

case "$(docker info -f '{{.Architecture}}')" in
x86_64 | amd64) arch=amd64 ;;
aarch64 | arm64) arch=arm64 ;;
*) echo "unsupported Docker host architecture" >&2; exit 1 ;;
esac

id="localport-upgrade-$$"
work="$(mktemp -d)"
cache="$id-cache"
# cleanup keeps the script's exit status: bash 3.2 (macOS) otherwise exits
# with the trap's last status after a `set -u` error.
# shellcheck disable=SC2329 # invoked by the EXIT trap
cleanup() {
	local status=$?
	docker rm -f "$id" >/dev/null 2>&1 || true
	docker rmi -f "$id" >/dev/null 2>&1 || true
	docker volume rm -f "$cache" >/dev/null 2>&1 || true
	rm -rf "$work"
	exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# go_run IMAGE SCRIPT: runs SCRIPT in IMAGE with the tree read-only at /src,
# the work directory at /out and a shared Go cache. Every container runs on
# linux/$arch explicitly: without --platform, Docker runs whichever variant of
# a multi-platform image is stored locally, which may be another architecture.
go_run() {
	docker run --rm --platform "linux/$arch" -v "$root:/src:ro" -v "$work:/out" -v "$cache:/cache" -w /src \
		-e GOMODCACHE=/cache/mod -e GOCACHE=/cache/build -e GOPATH=/cache/gopath -e GOFLAGS=-buildvcs=false \
		-e HOST_IDS="$(id -u):$(id -g)" "$1" sh -euc "$2"
}

echo ">>> build v0.0.1 to v0.0.3 (linux/$arch)"
# The go_run scripts expand inside the container, so they are single-quoted.
# shellcheck disable=SC2016
go_run "$GO_GLIBC_IMAGE" '
	apt-get update -qq; apt-get install -qq -y --no-install-recommends libpam0g-dev >/dev/null
	for v in 1 2 3; do
		ld="-s -w -X main.version=v0.0.$v"
		CGO_ENABLED=0 go build -trimpath -ldflags "$ld" -o /out/v$v/localport ./cmd/localport
		CGO_ENABLED=1 go build -trimpath -tags pam -ldflags "$ld" -o /out/v$v/localport-session_glibc ./cmd/localport-session
	done
	go install github.com/goreleaser/nfpm/v2/cmd/nfpm@'"$nfpm_version"
# shellcheck disable=SC2016
go_run "$GO_MUSL_IMAGE" '
	apk add -q --no-cache build-base linux-pam-dev
	for v in 1 2 3; do
		ld="-s -w -X main.version=v0.0.$v"
		CGO_ENABLED=1 go build -trimpath -tags pam -ldflags "$ld" -o /out/v$v/localport-session_musl ./cmd/localport-session
	done'

echo ">>> package"
# shellcheck disable=SC2016
go_run "$GO_GLIBC_IMAGE" '
	sed "s|@APK_KEY_NAME@|upgrade-check|" packaging/nfpm/localport.yaml >/out/localport.yaml
	pkg() { NFPM_ARCH='"$arch"' PKG_VERSION=0.0.$1 BINARY="$2" SESSION_BINARY="$3" RPM_KEY_FILE= APK_KEY_FILE= \
		/cache/gopath/bin/nfpm package --config "$4" --packager "$5" --target "$6" >/dev/null; }
	for v in 1 2 3; do
		d=/out/pkg/v$v; mkdir -p $d
		pkg $v /out/v$v/localport /out/v$v/localport-session_glibc /out/localport.yaml deb $d/
		pkg $v /out/v$v/localport /out/v$v/localport-session_glibc /out/localport.yaml rpm $d/
		pkg $v /out/v$v/localport /out/v$v/localport-session_musl /out/localport.yaml apk $d/localport-0.0.$v-r1.apk
	done
	chown -R "$HOST_IDS" /out'

# guest FORMAT STEP [ENV]...: runs one guest step, bounded so a hung package
# hook or service stop fails the target.
guest() {
	docker exec "${@:3}" "$id" timeout 300 sh /test-upgrade-guest.sh "$1" "$2"
}

# session_works HOST RELEASE: a terminal session on HOST as lptest runs within
# 60 s of a restart.
session_works() {
	local out
	for _ in $(seq 30); do
		if out="$("$client" ssh ${identity:+--identity "$identity"} "lptest@$1" id -un </dev/null 2>&1)" && [ "$out" = lptest ]; then
			echo "--- session on $2: ok"
			return 0
		fi
		sleep 2
	done
	echo "FAIL: no session as lptest on $1 after $2: $out" >&2
	return 1
}

# target_session NAME FORMAT: the session-mode steps.
target_session() {
	local var out host
	var="UPGRADE_JOIN_TOKEN_$(echo "$1" | tr '[:lower:]' '[:upper:]')"
	[ -n "${!var:-}" ] || { echo "FAIL: $var is not set" >&2; return 1; }
	# up prints its summary, the device's "host" line included, on stderr.
	out="$(guest "$2" enrol -e "UPGRADE_JOIN_TOKEN=${!var}" 2>&1)" || { printf '%s\n' "$out"; return 1; }
	printf '%s\n' "$out"
	host="$(printf '%s\n' "$out" | awk '$1 == "host" && NF == 2 { print $2; exit }')"
	[ -n "$host" ] || { echo "FAIL: no host line in the enrolment output" >&2; return 1; }
	if ! { session_works "$host" v0.0.1 &&
		guest "$2" upgrade-running && session_works "$host" v0.0.2 &&
		guest "$2" upgrade-stopped && guest "$2" start-agent && session_works "$host" v0.0.3; }; then
		docker exec "$id" /usr/bin/localport status >&2 || true
		guest "$2" diagnostics || true
		return 1
	fi
	guest "$2" remove
}

# target NAME BASE FORMAT SETUP INIT [RUN FLAG]...: builds an image from BASE
# with SETUP run in it, starts it privileged with INIT as its command and the
# extra docker run flags, runs the guest steps for FORMAT, then removes the
# container and the image.
target() {
	echo ">>> $1"
	printf 'FROM %s\nRUN %s\nCMD %s\n' "$2" "$4" "$5" | docker build -q --platform "linux/$arch" -t "$id" - >/dev/null
	local extra=()
	if [ -n "$session" ]; then
		extra=(--add-host "$edge_host:$edge_addr" -v "$ca:/dev-ca.pem:ro")
	fi
	# ${a[@]+...}: bash 3.2 treats an empty array as unset under set -u.
	docker run -d --platform "linux/$arch" --name "$id" "${@:6}" ${extra[@]+"${extra[@]}"} --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
		--tmpfs /run --tmpfs /run/lock -v "$work/pkg:/pkg:ro" \
		-v "$root/scripts/test-upgrade-guest.sh:/test-upgrade-guest.sh:ro" "$id" >/dev/null
	status=0
	# is-system-running returns at once, with no state, until PID 1 has created
	# the system bus; degraded counts as booted (a container has failed units).
	if [ "$3" != apk ] && ! docker exec "$id" sh -c 'end=$(($(date +%s) + 60))
	while left=$((end - $(date +%s))); [ "$left" -gt 0 ]; do
		case $(timeout "$left" systemctl is-system-running --wait 2>/dev/null) in running | degraded) exit 0 ;; esac
		sleep 0.5
	done
	echo "FAIL: systemd did not finish booting in 60 s: $(systemctl is-system-running 2>&1)" >&2
	exit 1'; then
		status=1
	elif [ -n "$session" ]; then
		target_session "$1" "$3" || status=$?
	else
		guest "$3" all || status=$?
	fi
	docker rm -f "$id" >/dev/null
	docker rmi -f "$id" >/dev/null
	return "$status"
}

failed=0
for t in $targets; do
	case $t in
	debian)
		target debian "$DEBIAN_IMAGE" deb \
			'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -qq -y --no-install-recommends systemd systemd-sysv libpam0g ca-certificates >/dev/null' \
			'["/sbin/init"]' || failed=1 ;;
	fedora)
		target fedora "$FEDORA_IMAGE" rpm 'dnf -q -y install systemd pam shadow-utils ca-certificates util-linux-script' '["/usr/sbin/init"]' || failed=1 ;;
	alpine)
		# OpenRC runs as a service manager without being PID 1: the softlevel
		# file marks the system booted. --init puts a reaping PID 1 under it,
		# as a host's init is: supervise-daemon --stop waits until the exited
		# supervisor's pid is gone, which a zombie never is.
		target alpine "$ALPINE_IMAGE" apk 'apk add -q --no-cache openrc linux-pam ca-certificates' \
			'["sh", "-c", "mkdir -p /run/openrc && touch /run/openrc/softlevel && exec sleep infinity"]' --init || failed=1 ;;
	*) echo "unknown target $t" >&2; failed=1 ;;
	esac
done
[ "$failed" -eq 0 ] && echo ">>> every target upgraded and removed cleanly"
exit "$failed"
