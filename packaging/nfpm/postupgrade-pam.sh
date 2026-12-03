#!/bin/sh
# apk post-upgrade of localport-pam: runs `localport service upgrade` once
# both localport and this package's session launcher are new (localport's
# post-upgrade skips the step while this package is installed). A missing
# binary is skipped; the step's failure fails the script.
set -e

localport=/usr/bin/localport

[ -x "$localport" ] || exit 0
exec "$localport" service upgrade
