#!/bin/sh
# deb `postrm purge`: deletes what `localport service uninstall --purge`
# deletes on Linux, as Debian policy has purge remove local configuration and
# state: the machine-wide device directory (the local config, the device
# credentials with their private keys, and its locks), the agent state
# directory and the agent log directory. The binary is gone by then, so this
# names the fixed root-owned paths itself (a Go test keeps them equal to the
# agent's), and refuses a symlink in place of any of them. The system
# accounts stay, as with --purge; the commands that remove them are printed.
# The devices stay listed on the control plane until they are removed there.
# Every other call (rpm, apk, deb remove) does nothing.
set -e

device_dir=/etc/localport-device
state_dir=/var/lib/localport
log_dir=/var/log/localport

[ "${1:-}" = purge ] || exit 0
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
