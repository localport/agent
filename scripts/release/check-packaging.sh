#!/usr/bin/env bash
# Builds the Windows release files and validates the Scoop and winget manifests
# against their pinned schemas (packaging/windows/Dockerfile). Needs Docker.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root"
work="bin/check-packaging"
version=v0.0.0
image=localport-packaging-check

rm -rf "$work"
mkdir -p "$work/stage" "$work/dist" "$work/rendered"

scripts/release/winres.sh "$version"
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$version" \
	-o "$work/stage/localport.exe" ./cmd/localport
cp LICENSE NOTICE THIRD_PARTY_NOTICES "$work/stage/"
SOURCE_DATE_EPOCH=0 scripts/release/windows-package.sh "$work/stage" "$work/dist"

platform="$("$root/scripts/docker-platform.sh")" || exit 1

docker build --quiet --platform "$platform" -t "$image" - <packaging/windows/Dockerfile >/dev/null
# The container sees the tracked files and the work directory only.
ctx="$(mktemp -d)"
trap 'rm -rf "$ctx"' EXIT
scripts/release/tracked-context.sh "$ctx"
mkdir -p "$ctx/src/$work"
docker run --rm --platform "$platform" --user "$(id -u):$(id -g)" -v "$ctx/src:/src:ro" -v "$root/$work:/src/$work" -w /src \
	-e VERSION="$version" "$image" bash -euc '
	# Manifests render from checksums.txt; the other platforms are not built
	# here, so their names carry the hash of an empty file.
	cd '"$work"'/dist
	empty=$(sha256sum </dev/null | cut -d" " -f1)
	{ sha256sum localport-windows-amd64.exe localport-windows-amd64.zip
	  for n in localport-darwin-arm64 localport-darwin-amd64 localport-linux-arm64 localport-linux-amd64; do echo "$empty  $n"; done
	} >checksums.txt
	cd /src
	scripts/release/manifests.sh render '"$work"'/dist '"$work"'/rendered
	python3 -I packaging/windows/validate_manifests.py '"$work"'/rendered /schemas/winget /schemas/scoop.json
'
echo "check-packaging: manifests valid"
