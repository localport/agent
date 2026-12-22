#!/bin/sh
# apk post-upgrade: moves the package's device service to the new binary and
# restarts what was running. A binary install's service stays as it is.
set -e

localport=/usr/bin/localport

# The package owns /etc/pam.d/localport, as in postinstall.sh.
rm -f /etc/localport-device/pam-localport.sha256

[ -x "$localport" ] || exit 0
exec "$localport" __package-hook upgrade
