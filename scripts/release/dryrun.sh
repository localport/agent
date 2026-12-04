#!/usr/bin/env bash
# Runs the release pipeline with throwaway keys. Publishes nothing.
#
#   make release-dryrun
#
# Needs Docker, nfpm, gpg and openssl, and the localport-session and darwin
# binaries in bin/ that `make dist` packages (the session builds make them).
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root"

for tool in docker nfpm gpg openssl; do
	command -v "$tool" >/dev/null 2>&1 || { echo "error: $tool is required" >&2; exit 1; }
done

keys="$(mktemp -d "${TMPDIR:-/tmp}/lp-keys.XXXXXX")"
GNUPGHOME="$keys/gnupg"
export GNUPGHOME
cleanup() {
	gpgconf --kill gpg-agent >/dev/null 2>&1 || true
	rm -rf "$keys" dist/dryrun-keys
}
trap cleanup EXIT
mkdir -m 700 "$GNUPGHOME"

echo ">>> throwaway keys"
gpg --batch --quiet --pinentry-mode loopback --passphrase '' \
	--quick-gen-key 'Localport dry run <dryrun@localport.invalid>' rsa4096 sign 1d
gpg --batch --armor --pinentry-mode loopback --passphrase '' --export-secret-keys >"$keys/repo.asc"
openssl genrsa -out "$keys/apk.rsa" 4096 2>/dev/null

version="v0.0.0"
make dist VERSION="$version"

# Inside the tree, where the repository containers can read them.
pub="dist/dryrun-keys"
rm -rf "$pub"
mkdir -p "$pub"
gpg --batch --export >"$pub/localport-archive-keyring.gpg"
gpg --batch --armor --export >"$pub/RPM-GPG-KEY-localport"
openssl rsa -in "$keys/apk.rsa" -pubout -out "$pub/localport-dryrun.rsa.pub" 2>/dev/null
date -u +%Y.%m.%d >"$pub/VERSION"

VERSION="$version" RPM_KEY_FILE="$keys/repo.asc" APK_KEY_FILE="$keys/apk.rsa" KEYS_DIR="$pub" \
	make packages
make repo REPO_GPG_KEY_FILE="$keys/repo.asc"
KEYS_DIR="$pub" make repo-apk APK_KEY_FILE="$keys/apk.rsa"
scripts/release/repo-test.sh dist/repo "$pub"

case "$(docker info -f '{{.Architecture}}')" in
x86_64 | amd64) platform=linux/amd64 ;;
aarch64 | arm64) platform=linux/arm64 ;;
*) echo "unsupported Docker host architecture" >&2; exit 1 ;;
esac

echo ">>> container image"
image="localport-dryrun:$$"
docker buildx build --quiet --load --platform "$platform" -f packaging/Dockerfile -t "$image" dist >/dev/null
docker run --rm --platform "$platform" "$image" version
docker rmi "$image" >/dev/null

echo ">>> agent-host image"
docker buildx build --quiet --load --platform "$platform" -f packaging/host/Dockerfile --build-context host=packaging/host -t "$image" dist >/dev/null
docker run --rm --platform "$platform" "$image" version
# The static launcher loads in the image: without arguments it prints its
# usage and exits 2.
rc=0
docker run --rm --platform "$platform" --entrypoint /usr/bin/localport-session "$image" >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 2 ] || { echo "agent-host image: localport-session exited $rc, want 2 (usage)" >&2; exit 1; }
docker rmi "$image" >/dev/null
