#!/bin/sh
# Before dpkg or rpm unpacks the package (deb `preinst install` or `upgrade`,
# rpm `%pre` with any `$1`), refuses when a binary install of localport (the
# install script's tarball install) owns the systemd device service: any of
# its four units in /usr/local/lib/systemd/system or /etc/systemd/system
# carries the marker line and the directory line naming that directory, so an
# agent unit an administrator replaced with a mask does not hide it. The
# package's units in /usr/lib/systemd/system would then sit under the same
# names. An administrator's `systemctl edit --full` copy names the directory
# it was copied from, and a mask (a link to /dev/null or an empty file)
# holds neither line: neither is one. The binary is not unpacked yet on a
# fresh install, so this reads the files itself (a Go test keeps the names
# and lines equal to the agent's). Every other call (deb `abort-upgrade`,
# apk) does nothing.
set -e

marker=X-Managed-By=localport
dir_line=X-Localport-Unit-Dir=
unit_names="localport-device.service localport-session.socket localport-status.socket localport-session.service"
unit_dirs="/usr/local/lib/systemd/system /etc/systemd/system"

case "${1:-}" in
install | upgrade) ;;
'' | *[!0-9]*) exit 0 ;;
esac

# ours FILE DIR: FILE is a unit of ours written for DIR.
ours() {
	[ -f "$1" ] && grep -qx "$marker" "$1" && grep -qxF "$dir_line$2" "$1"
}

# program FILE: the program of FILE's first ExecStart line.
program() {
	sed -n 's/^[[:space:]]*ExecStart=[[:space:]]*\([^[:space:]]*\).*/\1/p' "$1" | head -n 1
}

for dir in $unit_dirs; do
	for name in $unit_names; do
		ours "$dir/$name" "$dir" || continue
		# The agent binary, from the agent unit or, when that is masked, the
		# launcher service beside it.
		binary=
		if ours "$dir/localport-device.service" "$dir"; then
			binary=$(program "$dir/localport-device.service")
		elif ours "$dir/localport-session.service" "$dir"; then
			launcher=$(program "$dir/localport-session.service")
			[ -z "$launcher" ] || binary=${launcher%/*}/localport
		fi
		echo "localport: $dir/$name belongs to a binary install's device service${binary:+, which runs $binary}; remove it first with: sudo ${binary:-<that binary>} service uninstall, then install the package again" >&2
		exit 1
	done
done
exit 0
