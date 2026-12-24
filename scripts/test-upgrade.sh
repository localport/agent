#!/usr/bin/env bash
# Builds v0.0.1 to v0.0.3 of the working tree and runs the install, upgrade and
# removal steps of scripts/test-upgrade-guest.sh on each target. Run it through
# `make test-upgrade` or `make test-selinux`, which set the images. Needs Docker.
#
#   debian, fedora, alpine         privileged containers with systemd or OpenRC
#   fedora-selinux, alma9-selinux  cloud images in QEMU with SELinux enforcing;
#                                  slow without /dev/kvm. `make
#                                  test-selinux-clean` deletes the kept images.
#
# UPGRADE_TARGETS  the targets to run, "debian fedora alpine" by default
# NFPM_VERSION     v2.49.0 by default
#
# UPGRADE_SESSION=1 enrols a real device per target and opens a terminal session
# as lptest after each step. It needs a running control plane and edge:
#
# UPGRADE_JOIN_TOKEN_<TARGET>  one per target, such as _FEDORA_SELINUX
# UPGRADE_CA                   CA of the API and the edge (PEM)
# UPGRADE_EDGE_HOST            edge name, connect.lp.localhost by default
# UPGRADE_EDGE_ADDR            its address in the containers, the Docker host by
#                              default
# UPGRADE_SESSION_CLIENT       a signed-in localport, bin/localport by default
# UPGRADE_SESSION_IDENTITY     its --identity, when it has several credentials
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
: "${GO_GLIBC_IMAGE:?}" "${GO_MUSL_IMAGE:?}" "${DEBIAN_IMAGE:?}" "${FEDORA_IMAGE:?}" "${ALPINE_IMAGE:?}"
targets="${UPGRADE_TARGETS:-debian fedora alpine}"
nfpm_version="${NFPM_VERSION:-v2.49.0}"
session="${UPGRADE_SESSION:-}"
if [ -n "$session" ]; then
	: "${UPGRADE_CA:?session mode needs UPGRADE_CA}"
	ca="$(cd "$(dirname "$UPGRADE_CA")" && pwd)/$(basename "$UPGRADE_CA")"
	[ -s "$ca" ] || { echo "UPGRADE_CA $ca is not a readable file" >&2; exit 1; }
	edge_host="${UPGRADE_EDGE_HOST:-connect.lp.localhost}"
	edge_addr="${UPGRADE_EDGE_ADDR:-host-gateway}"
	client="${UPGRADE_SESSION_CLIENT:-$root/bin/localport}"
	identity="${UPGRADE_SESSION_IDENTITY:-}"
	[ -x "$client" ] || { echo "the session client $client is missing; run make build" >&2; exit 1; }
fi

platform="$(sh "$root/scripts/docker-platform.sh")" || exit 1
arch="${platform#linux/}"

id="localport-upgrade-$$"
work="$(mktemp -d)"
cache="$id-cache"
# cleanup keeps the script's exit status: bash 3.2 (macOS) otherwise exits
# with the trap's last status after a `set -u` error.
# shellcheck disable=SC2329 # invoked by the EXIT trap
cleanup() {
	local status=$?
	docker rm -fv "$id" >/dev/null 2>&1 || true
	docker rmi -f "$id" >/dev/null 2>&1 || true
	docker volume rm -f "$cache" >/dev/null 2>&1 || true
	rm -rf "$work"
	exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# go_run IMAGE SCRIPT: runs SCRIPT in IMAGE with the tree read-only at /src,
# the work directory at /out and a shared Go cache. Every container runs on
# linux/$arch explicitly: without --platform, Docker runs whichever variant of
# a multi-platform image is stored locally, which may be another architecture.
go_run() {
	docker run --rm --platform "linux/$arch" -v "$root:/src:ro" -v "$work:/out" -v "$cache:/cache" -w /src \
		-e GOMODCACHE=/cache/mod -e GOCACHE=/cache/build -e GOPATH=/cache/gopath -e GOFLAGS=-buildvcs=false \
		-e HOST_IDS="$(id -u):$(id -g)" "$1" sh -euc "$2"
}

echo ">>> build v0.0.1 to v0.0.3 (linux/$arch)"
# The go_run scripts expand inside the container, so they are single-quoted.
# shellcheck disable=SC2016
go_run "$GO_GLIBC_IMAGE" '
	apt-get update -qq; apt-get install -qq -y --no-install-recommends libpam0g-dev >/dev/null
	for v in 1 2 3; do
		ld="-s -w -X main.version=v0.0.$v"
		CGO_ENABLED=1 go build -trimpath -tags "pam netgo" -ldflags "$ld" -o /out/v$v/localport_glibc ./cmd/localport
	done
	go install github.com/goreleaser/nfpm/v2/cmd/nfpm@'"$nfpm_version"
# shellcheck disable=SC2016
go_run "$GO_MUSL_IMAGE" '
	apk add -q --no-cache build-base linux-pam-dev
	for v in 1 2 3; do
		ld="-s -w -X main.version=v0.0.$v"
		CGO_ENABLED=1 go build -trimpath -tags "pam netgo" -ldflags "$ld" -o /out/v$v/localport_musl ./cmd/localport
	done'

echo ">>> package"
# shellcheck disable=SC2016
go_run "$GO_GLIBC_IMAGE" '
	sed "s|@APK_KEY_NAME@|upgrade-check|" packaging/nfpm/localport.yaml >/out/localport.yaml
	pkg() { NFPM_ARCH='"$arch"' PKG_VERSION=0.0.$1 BINARY="$2" RPM_KEY_FILE= APK_KEY_FILE= \
		/cache/gopath/bin/nfpm package --config "$3" --packager "$4" --target "$5" >/dev/null; }
	for v in 1 2 3; do
		d=/out/pkg/v$v; mkdir -p $d
		cp /out/v$v/localport_glibc /out/v$v/localport_musl $d/
		pkg $v /out/v$v/localport_glibc /out/localport.yaml deb $d/
		pkg $v /out/v$v/localport_glibc /out/localport.yaml rpm $d/
		pkg $v /out/v$v/localport_musl /out/localport.yaml apk $d/localport-0.0.$v-r1.apk
	done
	chown -R "$HOST_IDS" /out'

# guest FORMAT STEP [-e NAME=VALUE]...: runs one guest step, bounded so a
# hung package hook or service stop fails the target. In a VM target the
# step goes over the command channel (vm_exec).
guest() {
	if [ -n "$vm" ]; then
		vm_exec "$@"
	else
		docker exec "${@:3}" "$id" timeout 300 sh /test-upgrade-guest.sh "$1" "$2"
	fi
}

# quote WORD: WORD single-quoted for sh.
quote() {
	printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}

# vm_exec FORMAT STEP [-e NAME=VALUE]...: guest() in a VM target. The step
# runs under a longer bound, since emulated package installs are slow.
vm_exec() {
	local line="env" format=$1 step=$2
	shift 2
	while [ $# -ge 2 ] && [ "$1" = -e ]; do
		line="$line $(quote "$2")"
		shift 2
	done
	line="$line timeout 1200 sh /test-upgrade-guest.sh $format $step"
	printf '%s\n' "$line" | docker exec -i "$id" timeout 1500 bash /w/exec.sh
}

vm=
readonly selinux_images=localport-selinux-images
readonly selinux_qemu=localport-selinux-qemu:$arch

# vm_target NAME IMAGE_URL SHA256 PACKAGES: boots the cloud image at
# IMAGE_URL (kept in $selinux_images, checked against SHA256) with SELinux
# enforcing, installing PACKAGES first, and runs the rpm guest steps with the
# selinux check through the command channel.
vm_target() {
	local name=$1 url=$2 sum=$3 packages=$4 dir="$work/$1" status=0
	local file=${url##*/}
	echo ">>> $name"
	vm=1
	mkdir -p "$dir/seed" "$dir/data"
	cp -R "$work/pkg" "$dir/data/pkg"
	cp "$root/scripts/test-upgrade-guest.sh" "$dir/data/"
	[ -z "$session" ] || cp "$ca" "$dir/data/dev-ca.pem"
	printf 'instance-id: localport-%s\nlocal-hostname: %s\n' "$name" "$name" >"$dir/seed/meta-data"
	# The runner is in bin_t, so systemd starts it unconfined_service_t, the
	# domain an administrator's root shell commands reach the package
	# manager from; /pkg is relabelled for the package manager to read.
	cat >"$dir/seed/user-data" <<EOF
#cloud-config
packages: [$packages]
write_files:
  - path: /usr/local/sbin/localport-test-runner
    permissions: "0755"
    content: |
      #!/bin/bash
      while :; do
        exec 3<>/dev/virtio-ports/lp.cmd
        while read -r id line <&3; do
          echo "@@start \$id" >&3
          bash -c "\$line" </dev/null >&3 2>&3
          echo "@@exit \$id \$?" >&3
        done
        exec 3>&-
        sleep 0.2
      done
  - path: /etc/systemd/system/localport-test-runner.service
    content: |
      [Service]
      ExecStart=/usr/local/sbin/localport-test-runner
runcmd:
  - - sh
    - -euc
    - |
      mkdir -p /mnt/lp
      mount -o ro /dev/disk/by-label/LPDATA /mnt/lp
      cp -R /mnt/lp/pkg /pkg
      cp /mnt/lp/test-upgrade-guest.sh /test-upgrade-guest.sh
      if [ -f /mnt/lp/dev-ca.pem ]; then cp /mnt/lp/dev-ca.pem /dev-ca.pem; fi
      if [ -f /mnt/lp/hosts ]; then cat /mnt/lp/hosts >>/etc/hosts; fi
      umount /mnt/lp
      chcon -R -t usr_t /pkg
      restorecon /usr/local/sbin/localport-test-runner
      systemctl daemon-reload
      systemctl start localport-test-runner.service
EOF
	# exec.sh, run in the container: sends one command line from stdin to
	# the guest under a unique ID and copies its output up to the exit line
	# with the ID. Output of an earlier command whose client timed out comes
	# first on the channel and is dropped.
	cat >"$dir/exec.sh" <<'EOF'
IFS= read -r line
read -r id </proc/sys/kernel/random/uuid
coproc S { socat - UNIX-CONNECT:/vm/cmd.sock; }
printf '%s %s\n' "$id" "$line" >&"${S[1]}"
code=1 started=
while IFS= read -r out <&"${S[0]}"; do
	case $out in
	"@@start $id") started=1; continue ;;
	"@@exit $id "*) code=${out##* }; break ;;
	esac
	[ -z "$started" ] || printf '%s\n' "$out"
done
kill "$S_PID" 2>/dev/null
exit "$code"
EOF
	local qemu_cmd
	case $arch in
	arm64) qemu_cmd="qemu-system-aarch64 -M virt -bios /usr/share/qemu-efi-aarch64/QEMU_EFI.fd" ;;
	amd64) qemu_cmd="qemu-system-x86_64 -M q35" ;;
	*) echo "no SELinux VM target for linux/$arch" >&2; return 1 ;;
	esac
	local extra=() accel=tcg
	if docker run --rm --platform "linux/$arch" --device /dev/kvm "$selinux_qemu" true >/dev/null 2>&1; then
		extra+=(--device /dev/kvm) accel=kvm
	fi
	if [ -n "$session" ]; then
		extra+=(--add-host "$edge_host:$edge_addr" -e "EDGE_HOST=$edge_host")
	fi
	# The disk, the seeds and the channel's socket stay in the container
	# (/vm); the work directory is mounted read-only. The serial console is
	# the container's log.
	# shellcheck disable=SC2016 # expands in the container
	docker run -d --platform "linux/$arch" --name "$id" ${extra[@]+"${extra[@]}"} -v "$dir:/w:ro" -v "$selinux_images:/images" \
		-e "ACCEL=$accel" -e "URL=$url" -e "SUM=$sum" -e "FILE=$file" "$selinux_qemu" bash -euc '
		f=/images/$FILE
		if ! echo "$SUM  $f" | sha256sum --check --status 2>/dev/null; then
			curl -fsSL --proto "=https" --retry 3 -o "$f.part" "$URL"
			echo "$SUM  $f.part" | sha256sum --check --strict --quiet - || { echo "$FILE: checksum mismatch" >&2; exit 1; }
			mv "$f.part" "$f"
		fi
		mkdir /vm
		cp -R /w/data /vm/data
		if [ -n "${EDGE_HOST:-}" ]; then
			echo "$(getent ahostsv4 "$EDGE_HOST" | awk "NR == 1 { print \$1 }") $EDGE_HOST" >/vm/data/hosts
		fi
		cd /vm
		genisoimage -quiet -output seed.iso -volid cidata -joliet -rock /w/seed/user-data /w/seed/meta-data
		genisoimage -quiet -output data.iso -volid LPDATA -joliet -rock data
		qemu-img create -q -f qcow2 -b "$f" -F qcow2 disk.qcow2 12G
		# The firmware drives virtio-net itself: no iPXE option ROM.
		exec '"$qemu_cmd"' -accel "$ACCEL" -cpu max -smp 4 -m 2048 -display none -monitor none \
			-serial stdio -netdev user,id=net0 -device virtio-net-pci,netdev=net0,romfile= \
			-drive if=virtio,file=disk.qcow2,format=qcow2 \
			-drive if=virtio,file=seed.iso,format=raw,readonly=on \
			-drive if=virtio,file=data.iso,format=raw,readonly=on \
			-device virtio-serial-pci -chardev socket,id=lp,path=/vm/cmd.sock,server=on,wait=off \
			-device virtserialport,chardev=lp,name=lp.cmd' >/dev/null
	echo "--- $name: booting"
	local ready=
	for _ in $(seq 240); do
		[ "$(docker inspect -f "{{.State.Running}}" "$id" 2>/dev/null)" = true ] || break
		if printf 'true\n' | docker exec -i "$id" timeout 10 bash /w/exec.sh >/dev/null 2>&1; then
			ready=1
			break
		fi
		sleep 5
	done
	if [ -z "$ready" ]; then
		echo "FAIL: $name stopped or did not start its command channel in 20 minutes; console tail:" >&2
		docker logs --tail 80 "$id" >&2 2>&1 || true
		status=1
	elif [ -n "$session" ]; then
		{ guest rpm selinux-begin && target_session "$name" rpm && guest rpm selinux; } || status=1
	else
		for s in selinux-begin install selinux upgrade-running selinux mask upgrade-stopped override \
			remove selinux foreground remove selinux self-install selinux self-uninstall selinux \
			self-package selinux elevate selinux; do
			guest rpm "$s" || { status=1; break; }
		done
		[ "$status" -ne 0 ] || echo "--- rpm: ok"
	fi
	docker rm -fv "$id" >/dev/null
	vm=
	return "$status"
}

# selinux_qemu_image: builds $selinux_qemu, from Docker's layer cache after
# the first run.
selinux_qemu_image() {
	local qemu_pkgs="qemu-system-arm qemu-efi-aarch64"
	[ "$arch" = amd64 ] && qemu_pkgs=qemu-system-x86
	printf '%s\n' "FROM $DEBIAN_IMAGE" \
		"RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -qq -y --no-install-recommends $qemu_pkgs qemu-utils genisoimage socat curl ca-certificates >/dev/null && rm -rf /var/lib/apt/lists/*" |
		docker build -q --platform "linux/$arch" -t "$selinux_qemu" - >/dev/null
}

# session_works HOST RELEASE: a terminal session on HOST as lptest runs within
# 60 s of a restart.
session_works() {
	local out
	for _ in $(seq 30); do
		if out="$("$client" ssh ${identity:+--identity "$identity"} "lptest@$1" id -un </dev/null 2>"$work/session.err")" && [ "$out" = lptest ]; then
			echo "--- session on $2: ok"
			return 0
		fi
		sleep 2
	done
	echo "FAIL: no session as lptest on $1 after $2: $out $(cat "$work/session.err")" >&2
	return 1
}

# target_session NAME FORMAT: the session-mode steps.
target_session() {
	local var out host
	var="UPGRADE_JOIN_TOKEN_$(echo "$1" | tr '[:lower:]-' '[:upper:]_')"
	[ -n "${!var:-}" ] || { echo "FAIL: $var is not set" >&2; return 1; }
	# up prints its summary, the device's "host" line included, on stderr.
	out="$(guest "$2" enrol -e "UPGRADE_JOIN_TOKEN=${!var}" 2>&1)" || { printf '%s\n' "$out"; return 1; }
	printf '%s\n' "$out"
	host="$(printf '%s\n' "$out" | awk '$1 == "host" && NF == 2 { print $2; exit }')"
	[ -n "$host" ] || { echo "FAIL: no host line in the enrolment output" >&2; return 1; }
	if ! { session_works "$host" v0.0.1 &&
		guest "$2" upgrade-running && session_works "$host" v0.0.2 &&
		guest "$2" upgrade-stopped && guest "$2" start-agent && session_works "$host" v0.0.3; }; then
		guest "$2" diagnostics || true
		return 1
	fi
	[ -z "$vm" ] || guest "$2" selinux || return 1
	guest "$2" remove
}

# target NAME BASE FORMAT SETUP INIT [RUN FLAG]...: builds an image from BASE
# with SETUP run in it, starts it privileged with INIT as its command and the
# extra docker run flags, runs the guest steps for FORMAT, then removes the
# container and the image.
target() {
	echo ">>> $1"
	printf 'FROM %s\nRUN %s\nCMD %s\n' "$2" "$4" "$5" | docker build -q --platform "linux/$arch" -t "$id" - >/dev/null
	local extra=()
	if [ -n "$session" ]; then
		extra=(--add-host "$edge_host:$edge_addr" -v "$ca:/dev-ca.pem:ro")
	fi
	# ${a[@]+...}: bash 3.2 treats an empty array as unset under set -u.
	docker run -d --platform "linux/$arch" --name "$id" "${@:6}" ${extra[@]+"${extra[@]}"} --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
		--tmpfs /run --tmpfs /run/lock -v "$work/pkg:/pkg:ro" \
		-v "$root/scripts/test-upgrade-guest.sh:/test-upgrade-guest.sh:ro" "$id" >/dev/null
	status=0
	# is-system-running returns at once, with no state, until PID 1 has created
	# the system bus; degraded counts as booted (a container has failed units).
	if [ "$3" != apk ] && ! docker exec "$id" sh -c 'end=$(($(date +%s) + 60))
	while left=$((end - $(date +%s))); [ "$left" -gt 0 ]; do
		case $(timeout "$left" systemctl is-system-running --wait 2>/dev/null) in running | degraded) exit 0 ;; esac
		sleep 0.5
	done
	echo "FAIL: systemd did not finish booting in 60 s: $(systemctl is-system-running 2>&1)" >&2
	exit 1'; then
		status=1
	elif [ -n "$session" ]; then
		target_session "$1" "$3" || status=$?
	else
		guest "$3" all || status=$?
	fi
	docker rm -fv "$id" >/dev/null
	docker rmi -f "$id" >/dev/null
	return "$status"
}

failed=0
for t in $targets; do
	case $t in
	debian)
		target debian "$DEBIAN_IMAGE" deb \
			'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -qq -y --no-install-recommends systemd systemd-sysv libpam0g ca-certificates >/dev/null' \
			'["/sbin/init"]' || failed=1 ;;
	fedora)
		target fedora "$FEDORA_IMAGE" rpm 'dnf -q -y install systemd pam shadow-utils ca-certificates util-linux-script' '["/usr/sbin/init"]' || failed=1 ;;
	alpine)
		# OpenRC runs as a service manager without being PID 1: the softlevel
		# file marks the system booted. --init puts a reaping PID 1 under it,
		# as a host's init is: supervise-daemon --stop waits until the exited
		# supervisor's pid is gone, which a zombie never is.
		target alpine "$ALPINE_IMAGE" apk 'apk add -q --no-cache openrc linux-pam ca-certificates' \
			'["sh", "-c", "mkdir -p /run/openrc && touch /run/openrc/softlevel && exec sleep infinity"]' --init || failed=1 ;;
	# Fedora Cloud keeps script(1) in util-linux-script.
	fedora-selinux)
		selinux_qemu_image &&
			case $arch in
			arm64) vm_target fedora-selinux https://dl.fedoraproject.org/pub/fedora/linux/releases/45/Cloud/aarch64/images/Fedora-Cloud-Base-Generic-45-1.4.aarch64.qcow2 \
				1632acc8bc14d45b6c9596a0acc71b070d3748d1abdcf1a519be5c983bb0286c "util-linux-script, polkit" ;;
			*) vm_target fedora-selinux https://dl.fedoraproject.org/pub/fedora/linux/releases/45/Cloud/x86_64/images/Fedora-Cloud-Base-Generic-45-1.4.x86_64.qcow2 \
				50bdc5e70f6a24f540932d15411c1c6ae9fcfa40fb990d876d83c5cc823b2ad0 "util-linux-script, polkit" ;;
			esac || failed=1 ;;
	alma9-selinux)
		selinux_qemu_image &&
			case $arch in
			arm64) vm_target alma9-selinux https://repo.almalinux.org/almalinux/9/cloud/aarch64/images/AlmaLinux-9-GenericCloud-9.9-20261130.aarch64.qcow2 \
				8ca1c56cf119a8ace6e3cd2cbde42b9e71de6c60a2dd973ccce522137c00a0a2 "" ;;
			*) vm_target alma9-selinux https://repo.almalinux.org/almalinux/9/cloud/x86_64/images/AlmaLinux-9-GenericCloud-9.9-20261130.x86_64.qcow2 \
				8d1aefbea25472d141055c2aa0a9da383fae2a948d676de8a689b47f74c1ee5b "" ;;
			esac || failed=1 ;;
	*) echo "unknown target $t" >&2; failed=1 ;;
	esac
done
[ "$failed" -eq 0 ] && echo ">>> every target upgraded and removed cleanly"
exit "$failed"
