#!/bin/sh
# Removes the device service before the package's binary is deleted. The device
# identity stays. Upgrades do nothing here.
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
