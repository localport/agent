#!/bin/sh
# Prints the Docker daemon's own platform (linux/amd64 or linux/arm64) for
# `--platform`. Without it, `docker run` of a multi-platform image runs
# whichever variant is stored locally, emulated when only another
# architecture's was pulled. The daemon is asked, not uname, since
# DOCKER_HOST may name another machine. Exits 1 with a message on stderr for
# any other architecture or no running daemon.
arch="$(docker info -f '{{.Architecture}}' 2>/dev/null)"
case "$arch" in
x86_64 | amd64) echo linux/amd64 ;;
aarch64 | arm64) echo linux/arm64 ;;
*)
	echo "docker info -f '{{.Architecture}}' answered \"$arch\"; want x86_64, amd64, aarch64 or arm64 from a running Docker daemon" >&2
	exit 1
	;;
esac
