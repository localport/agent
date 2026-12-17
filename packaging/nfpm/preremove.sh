#!/bin/sh
# Before the package is removed (deb `prerm remove`, rpm `preun` with `$1` of
# 0, apk pre-deinstall with the old version as `$1`), stops and removes the
# device service with `localport service uninstall`, so no unit is left
# running a deleted binary. The device identity stays (no --purge). An
# upgrade (deb `upgrade`, rpm `$1` of 1 or more) does nothing here. A missing
# binary is skipped; the uninstall's failure fails the script.
set -e

localport=/usr/bin/localport

case "${1:-}" in
remove | 0) ;;
upgrade | failed-upgrade | deconfigure) exit 0 ;;
'' | *[!0-9]*) ;; # apk passes the old version
*) exit 0 ;;      # rpm upgrade
esac

[ -x "$localport" ] || exit 0
exec "$localport" service uninstall
