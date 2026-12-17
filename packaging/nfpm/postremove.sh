#!/bin/sh
# deb `postrm remove` and `purge` reload systemd when it runs, so it drops the
# units the package removed; a failed reload does not fail the script. rpm
# needs no reload: systemd's file triggers on the unit directory do it.
#
# deb `postrm purge` then deletes the whole device directory (local config,
# every credential and its private key, the locks), the agent state directory
# and the log directory, as Debian policy has purge remove all local state.
# That is more than `service uninstall --purge`, which keeps setup and sign-in
# credentials. The binary is gone by then, so the paths are named here (a Go
# test keeps them equal to the agent's) and a symlink at any of them refuses
# the purge. The system accounts stay and their removal commands are printed.
# When a binary install's device service uses the same directories (the
# preinstall.sh rule, copied below since this script cannot source it; a Go
# test keeps the copies equal), purge deletes nothing.
# Calls from rpm and apk do nothing.
set -e

device_dir=/etc/localport-device
state_dir=/var/lib/localport
log_dir=/var/log/localport
marker=X-Managed-By=localport
dir_line=X-Localport-Unit-Dir=
unit_names="localport-device.service localport-session.socket localport-status.socket localport-session.service"
unit_dirs="/usr/local/lib/systemd/system /etc/systemd/system"

# ours FILE DIR: FILE is a unit of ours written for DIR.
ours() {
	[ -f "$1" ] && grep -qx "$marker" "$1" && grep -qxF "$dir_line$2" "$1"
}

case "${1:-}" in
remove | purge)
	if [ -d /run/systemd/system ]; then
		systemctl daemon-reload || true
	fi
	;;
esac

[ "${1:-}" = purge ] || exit 0
for dir in $unit_dirs; do
	for name in $unit_names; do
		ours "$dir/$name" "$dir" || continue
		echo "localport: $dir/$name belongs to a binary install's device service, which uses $device_dir, $state_dir and $log_dir; nothing was purged" >&2
		exit 0
	done
done
for dir in "$device_dir" "$state_dir" "$log_dir"; do
	if [ -L "$dir" ]; then
		echo "localport: $dir is a symlink; nothing was purged" >&2
		exit 1
	fi
done
for dir in "$device_dir" "$state_dir" "$log_dir"; do
	[ -e "$dir" ] || continue
	rm -rf -- "$dir"
	echo "localport: deleted $dir"
done
echo "localport: the device certificates stay valid until the devices are removed in the dashboard"
echo "localport: kept the system users localport and localport-session and the group localport-status (they may own files elsewhere); to remove them: userdel localport, groupdel localport, userdel localport-session, groupdel localport-session, groupdel localport-status"
