#!/bin/sh
# Prints the Docker platform (linux/amd64 or linux/arm64) of the architecture
# given as $1, or with none of the Docker daemon's own architecture, for
# `--platform`. Without it, `docker run` of a multi-platform image runs
# whichever variant is stored locally, emulated when only another
# architecture's was pulled. The daemon is asked, not uname, since
# DOCKER_HOST may name another machine. Exits 1 with a message on stderr for
# any other architecture or no running daemon.
arch="${1:-$(docker info -f '{{.Architecture}}' 2>/dev/null)}"
case "$arch" in
x86_64 | amd64) echo linux/amd64 ;;
aarch64 | arm64) echo linux/arm64 ;;
*)
	echo "architecture \"$arch\" (docker info -f '{{.Architecture}}' without an argument): want x86_64, amd64, aarch64 or arm64" >&2
	exit 1
	;;
esac
