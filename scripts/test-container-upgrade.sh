#!/usr/bin/env bash
# Container image swap check (`make test-container-upgrade`): upgrades a
# device whose host runs only containers, where a release is a new agent-host
# image and no upgrade step runs. Builds the working tree's agent-host image
# (packaging/host/Dockerfile) as v0.0.1 and v0.0.2 for the Docker host's
# architecture and saves each as a tarball. A privileged Docker-in-Docker
# container stands in for the host: it loads the tarballs with `docker load`,
# as a host without registry access does, and runs the agent-host container in
# its PID and network namespaces, device and state directories on volumes.
#
#   1. v1 enrols with the join token; a terminal session as lptest runs.
#   2. v2 is loaded and the container recreated from it with the same
#      arguments and volumes: it runs v0.0.2, keeps its credential (the join
#      token is not spent again) and a terminal session as lptest runs.
#
# Environment (the Makefile sets the images):
#   GO_GLIBC_IMAGE, GO_MUSL_IMAGE   build images
#   DIND_IMAGE                      the host stand-in
#   UPGRADE_JOIN_TOKEN              join token of a device with terminal
#                                   access for the login lptest
#   UPGRADE_CA                      PEM CA the device trusts for API and edge
#   UPGRADE_EDGE_HOST, UPGRADE_EDGE_ADDR, UPGRADE_SESSION_CLIENT,
#   UPGRADE_SESSION_IDENTITY        as in scripts/test-upgrade.sh session mode
#
# For a run on a real container-only host, CONTAINER_UPGRADE_SAVE=<dir> only
# builds the images and writes agent-host-v1.tar and agent-host-v2.tar to
# <dir>, and CONTAINER_UPGRADE_ARCH (amd64 or arm64, default the Docker
# host's) picks the architecture; nothing else is needed or run.
#
# Needs Docker and a running control plane and edge; cleans up on exit.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
: "${GO_GLIBC_IMAGE:?}" "${GO_MUSL_IMAGE:?}" "${DIND_IMAGE:?}"
save="${CONTAINER_UPGRADE_SAVE:-}"
if [ -n "$save" ]; then
	mkdir -p "$save"
	save="$(cd "$save" && pwd)"
else
	: "${UPGRADE_JOIN_TOKEN:?UPGRADE_JOIN_TOKEN is required}" "${UPGRADE_CA:?UPGRADE_CA is required}"
	ca="$(cd "$(dirname "$UPGRADE_CA")" && pwd)/$(basename "$UPGRADE_CA")"
	[ -s "$ca" ] || { echo "UPGRADE_CA $ca is not a readable file" >&2; exit 1; }
	edge_host="${UPGRADE_EDGE_HOST:-connect.lp.localhost}"
	edge_addr="${UPGRADE_EDGE_ADDR:-host-gateway}"
	client="${UPGRADE_SESSION_CLIENT:-$root/bin/localport}"
	identity="${UPGRADE_SESSION_IDENTITY:-}"
	[ -x "$client" ] || { echo "the session client $client is missing; run make build" >&2; exit 1; }
fi

arch="${CONTAINER_UPGRADE_ARCH:-$(docker info -f '{{.Architecture}}')}"
case "$arch" in
x86_64 | amd64) arch=amd64 ;;
aarch64 | arm64) arch=arm64 ;;
*) echo "unsupported architecture $arch" >&2; exit 1 ;;
esac

id="localport-container-upgrade-$$"
image="localport-agent-host-check"
work="$(mktemp -d)"
cache="$id-cache"
# shellcheck disable=SC2329 # invoked by the EXIT trap
cleanup() {
	local status=$?
	docker rm -f -v "$id" >/dev/null 2>&1 || true
	docker rmi -f "$image:v1" "$image:v2" >/dev/null 2>&1 || true
	docker volume rm -f "$cache" >/dev/null 2>&1 || true
	rm -rf "$work"
	exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# go_run IMAGE SCRIPT: as in scripts/test-upgrade.sh, on the target
# architecture (cgo builds the session launchers natively, emulated when the
# Docker host's architecture differs).
go_run() {
	docker run --rm --platform "linux/$arch" -v "$root:/src:ro" -v "$work:/out" -v "$cache:/cache" -w /src \
		-e GOMODCACHE=/cache/mod -e GOCACHE=/cache/build -e GOPATH=/cache/gopath -e GOFLAGS=-buildvcs=false \
		-e HOST_IDS="$(id -u):$(id -g)" "$1" sh -euc "$2"
}

echo ">>> build v0.0.1 and v0.0.2 (linux/$arch)"
# The file names are the ones packaging/host/Dockerfile copies.
# shellcheck disable=SC2016 # expands in the container
go_run "$GO_GLIBC_IMAGE" '
	apt-get update -qq; apt-get install -qq -y --no-install-recommends libpam0g-dev >/dev/null
	for v in 1 2; do
		ld="-s -w -X main.version=v0.0.$v"
		CGO_ENABLED=0 go build -trimpath -ldflags "$ld" -o /out/v$v/localport-linux-'"$arch"' ./cmd/localport
		CGO_ENABLED=1 go build -trimpath -tags pam -ldflags "$ld" -o /out/v$v/localport-session_linux_'"$arch"' ./cmd/localport-session
	done
	chown -R "$HOST_IDS" /out'
# shellcheck disable=SC2016
go_run "$GO_MUSL_IMAGE" '
	apk add -q --no-cache build-base linux-pam-dev
	for v in 1 2; do
		ld="-s -w -X main.version=v0.0.$v"
		CGO_ENABLED=1 go build -trimpath -tags pam -ldflags "$ld" -o /out/v$v/localport-session_linux_'"$arch"'_musl ./cmd/localport-session
		CGO_ENABLED=1 go build -trimpath -ldflags "$ld -linkmode=external -extldflags=-static" -o /out/v$v/localport-session_linux_'"$arch"'_musl_static ./cmd/localport-session
	done
	chown -R "$HOST_IDS" /out'

echo ">>> image tarballs"
for v in 1 2; do
	cp "$root/LICENSE" "$root/NOTICE" "$root/THIRD_PARTY_NOTICES" "$work/v$v/"
	docker buildx build --quiet --load --platform "linux/$arch" -f "$root/packaging/host/Dockerfile" \
		--build-context host="$root/packaging/host" --build-arg VERSION="v0.0.$v" -t "$image:v$v" "$work/v$v" >/dev/null
	docker save -o "$work/agent-host-v$v.tar" "$image:v$v"
	docker rmi -f "$image:v$v" >/dev/null
done
if [ -n "$save" ]; then
	cp "$work/agent-host-v1.tar" "$work/agent-host-v2.tar" "$save/"
	echo ">>> wrote $save/agent-host-v1.tar and $save/agent-host-v2.tar (linux/$arch)"
	exit 0
fi
printf '%s' "$UPGRADE_JOIN_TOKEN" >"$work/join"
chmod 0600 "$work/join"

echo ">>> host"
docker run -d --platform "linux/$arch" --name "$id" --privileged --add-host "$edge_host:$edge_addr" \
	-v "$work:/w:ro" -v "$ca:/dev-ca.pem:ro" "$DIND_IMAGE" >/dev/null
for _ in $(seq 60); do
	docker exec "$id" docker info >/dev/null 2>&1 && break
	sleep 1
done
docker exec "$id" docker info >/dev/null 2>&1 || { echo "FAIL: the host's Docker did not start" >&2; exit 1; }
# A host login for the sessions: the host has no PAM, so a session switches to
# it in process, which refuses a locked password.
docker exec "$id" sh -euc 'adduser -D -s /bin/sh lptest && echo "lptest:$(head -c 18 /dev/urandom | base64)" | chpasswd >/dev/null'
# The agent (root) reads only a token file root owns, so the host keeps its
# own copy; the bind-mounted one belongs to the user running this script.
docker exec "$id" install -m 0600 -o 0 -g 0 /w/join /run/lp-join

host_run() { docker exec "$id" "$@"; }

# start_release N: loads the v0.0.N tarball and (re)creates the agent-host
# container from it, as a host's compose file or unit would.
start_release() {
	host_run docker load -q -i "/w/agent-host-v$1.tar" >/dev/null
	host_run docker rm -f lp >/dev/null 2>&1 || true
	host_run docker run -d --name lp --privileged --pid=host --network=host \
		-v lp-device:/etc/localport-device -v lp-state:/var/lib/localport \
		-v /run/lp-join:/run/secrets/join:ro -e LOCALPORT_JOIN_TOKEN_FILE=/run/secrets/join \
		-v /dev-ca.pem:/etc/ssl/certs/ca-certificates.crt:ro \
		"$image:v$1" up --foreground --enable terminal --logins lptest >/dev/null
}

diagnostics() { host_run docker logs --tail 60 lp >&2 2>&1 || true; }

# session_works HOST RELEASE: waits up to 60 s for a terminal session as
# lptest on HOST to run.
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
	diagnostics
	return 1
}

echo "--- v0.0.1: enrol"
start_release 1
host=
for _ in $(seq 60); do
	# up prints its summary, the device's "host" line included, on stderr.
	host="$(host_run docker logs lp 2>&1 | awk '$1 == "host" && NF == 2 { print $2; exit }')"
	[ -n "$host" ] && break
	sleep 1
done
[ -n "$host" ] || { echo "FAIL: no host line in the enrolment output" >&2; diagnostics; exit 1; }
session_works "$host" v0.0.1

echo "--- v0.0.2: image swap"
start_release 2
host_run docker exec lp /usr/bin/localport version | grep -qF v0.0.2 || { echo "FAIL: the recreated container does not run v0.0.2" >&2; exit 1; }
for _ in $(seq 30); do
	host_run docker logs lp 2>&1 | grep -qF 'join token not used' && break
	sleep 1
done
host_run docker logs lp 2>&1 | grep -qF 'join token not used' || { echo "FAIL: v0.0.2 did not keep the enrolled credential" >&2; diagnostics; exit 1; }
session_works "$host" v0.0.2
echo ">>> the image swap kept the device and its sessions"
