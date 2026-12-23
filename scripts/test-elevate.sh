#!/usr/bin/env bash
# Runs localport as a non-root user that elevates through sudo on Debian, and
# through doas and BusyBox su on Alpine (scripts/test-elevate-guest.sh). Run it
# with `make test-elevate`, which sets the images. Needs Docker.
#
# No join token is spent: the elevated `up` stops at its service check, before it
# asks for the token.
set -euo pipefail

cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

GOOS=linux GOARCH=${DOCKER_HOST_PLATFORM#linux/} CGO_ENABLED=0 go build -trimpath -o "$work/localport" ./cmd/localport

# run IMAGE TOOL SETUP: SETUP, then the guest checks for TOOL.
run() {
	docker run --rm --platform "$DOCKER_HOST_PLATFORM" -e DEBIAN_FRONTEND=noninteractive \
		-e LP=/opt/lp/localport -e TOKEN=lpj_elevatecheck0000 -e TOOL="$2" -e ROOT_PASSWORD=lp-elevate-check \
		-v "$work/localport:/opt/lp/localport:ro" -v "$PWD/scripts/test-elevate-guest.sh:/guest.sh:ro" \
		"$1" sh -euc "$3; sh /guest.sh"
}

echo "== Debian, sudo"
run "$DEBIAN_IMAGE" sudo '
	apt-get update -qq >/dev/null
	apt-get install -qq -y --no-install-recommends sudo >/dev/null
	useradd --create-home --shell /bin/sh lpuser
	printf "%s\n" "Defaults logfile=/var/log/sudo.log" "lpuser ALL=(ALL) NOPASSWD: ALL" >/etc/sudoers.d/lpuser'

echo "== Alpine, doas"
run "$ALPINE_IMAGE" doas '
	apk add -q --no-cache doas util-linux-misc
	adduser -D -s /bin/sh lpuser
	echo "permit nopass lpuser as root" >/etc/doas.d/lpuser.conf'

# No sudo or doas: localport falls back to BusyBox su, which asks for root's
# password on the terminal. The image lacks busybox-suid, which an installed
# Alpine has and su needs.
echo "== Alpine, BusyBox su"
# shellcheck disable=SC2016 # the container's shell expands ROOT_PASSWORD
run "$ALPINE_IMAGE" su '
	apk add -q --no-cache busybox-suid expect procps-ng
	adduser -D -s /bin/sh lpuser
	echo "root:$ROOT_PASSWORD" | chpasswd'
