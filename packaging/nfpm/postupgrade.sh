#!/bin/sh
# apk post-upgrade of localport: runs `localport service upgrade`, which
# rewrites the device service for the new binaries and restarts only what was
# running. A missing binary is skipped; the step's failure fails the script.
set -e

localport=/usr/bin/localport

[ -x "$localport" ] || exit 0
exec "$localport" service upgrade
