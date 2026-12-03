#!/bin/sh
# apk post-upgrade of localport: runs `localport service upgrade`, which
# rewrites the device service for the new binaries and restarts only what
# was running. When localport-pam is installed, it skips the step:
# localport-pam depends on this exact version, so apk upgrades it in the same
# transaction after this package, and its post-upgrade (postupgrade-pam.sh)
# runs the step once both new binaries are in place. A missing binary is
# skipped; the step's failure fails the script.
set -e

localport=/usr/bin/localport
apk_installed=/lib/apk/db/installed

[ -x "$localport" ] || exit 0
if [ -f "$apk_installed" ] && grep -qx 'P:localport-pam' "$apk_installed"; then
	exit 0
fi
exec "$localport" service upgrade
