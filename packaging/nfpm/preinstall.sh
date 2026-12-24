#!/bin/sh
# Refuses a deb or rpm install while a binary install owns the systemd device
# service, whose units would override the package's units of the same names.
#
# A unit is a binary install's when it has our marker and names the directory it
# lies in. An administrator's `systemctl edit --full` copy names another directory,
# and a mask is empty. All four units are checked, since any of them can be masked.
# The names and lines match the agent's (checked by a Go test): on a first install
# there is no binary to ask yet.
set -e

marker=X-Managed-By=localport
dir_line=X-Localport-Unit-Dir=
unit_names="localport-device.service localport-session.socket localport-status.socket localport-session.service"
unit_dirs="/usr/local/lib/systemd/system /etc/systemd/system"

case "${1:-}" in
install | upgrade) ;;
'' | *[!0-9]*) exit 0 ;;
esac

# ours FILE DIR succeeds when FILE is a binary install's unit written for DIR.
ours() {
	[ -f "$1" ] && grep -qx "$marker" "$1" && grep -qxF "$dir_line$2" "$1"
}

program() {
	sed -n 's/^[[:space:]]*ExecStart=[[:space:]]*\([^[:space:]]*\).*/\1/p' "$1" | head -n 1
}

for dir in $unit_dirs; do
	for name in $unit_names; do
		ours "$dir/$name" "$dir" || continue
		# Both services run the same binary; either unit can be masked.
		binary=
		if ours "$dir/localport-device.service" "$dir"; then
			binary=$(program "$dir/localport-device.service")
		elif ours "$dir/localport-session.service" "$dir"; then
			binary=$(program "$dir/localport-session.service")
		fi
		# Same text as uninstallCommand in internal/service/service.go.
		if [ -n "$binary" ] && [ -e "$binary" ]; then
			remove="sudo $binary service uninstall"
		else
			remove="sudo ./localport service uninstall from a downloaded localport${binary:+ ($binary is missing)}"
		fi
		echo "localport: $dir/$name belongs to a binary install's device service${binary:+, which runs $binary}; remove it first with: $remove, then install the package again" >&2
		exit 1
	done
done
exit 0
