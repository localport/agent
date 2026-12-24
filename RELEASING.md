# Releasing

How agent releases are built, signed and published, and how the signing keys
are managed. See [localport.io/docs/installation](https://localport.io/docs/installation)
for installation and [SECURITY.md](SECURITY.md) for verification.

## What a release contains

| Artifact | Where | Verified by |
|---|---|---|
| `localport` binaries for linux (amd64, arm64, armv6+; `localport-linux-<arch>` for glibc 2.17 or later, `localport-linux-<arch>-musl` for musl), darwin (amd64, arm64; each carries the signed `Localport.app` its session launcher runs from), windows (amd64) | GitHub release | `checksums.txt`; the darwin files also by their code signature (macOS signing certificate) |
| Windows zip (`localport-windows-amd64.zip`), without an Authenticode signature | GitHub release | `checksums.txt` |
| OpenWrt packages (`localport-openwrt-<package arch>.apk`) | GitHub release; feed `openwrt/<series>/<package arch>/` on `pkg.localport.io` | `checksums.txt`; the feed's `packages.adb` against the OpenWrt key |
| `checksums.txt` | GitHub release | `checksums.txt.sig` (release key) and `checksums.txt.sigstore.json` (release workflow) |
| SLSA build provenance for every file | GitHub attestations | `gh attestation verify` |
| SPDX SBOM (`localport.spdx.json`) | GitHub release | `checksums.txt` |
| deb, rpm and apk packages | `pkg.localport.io` | apt, dnf, apk against the repository keys |
| Container images, amd64, arm64, arm/v7 | `ghcr.io/localport/agent`, `ghcr.io/localport/agent-host` | cosign (release workflow), build provenance |
| Homebrew formula, Scoop manifest, winget manifest | their repositories | SHA-256 pinned from the signed `checksums.txt` |

Prereleases (`vX.Y.Z-rc.N`) publish the GitHub release and versioned images
only, without OpenWrt packages (OpenWrt versions are `X.Y.Z` only). Package
repositories, the OpenWrt feed and package managers carry stable releases.

## Keys

| Key | Held in | Signs |
|---|---|---|
| Release key, `ecdsa-sha2-nistp256` | the maintainer's hardware (Secure Enclave), never exported | `checksums.txt`, by hand for each release |
| Repository key, OpenPGP RSA 4096 | the `release` environment secret `REPO_GPG_PRIVATE_KEY` | apt `InRelease`/`Release.gpg`, rpm packages, `repomd.xml` |
| apk key, RSA 4096 | the `release` environment secret `APK_PRIVATE_KEY` | apk packages, `APKINDEX.tar.gz` |
| OpenWrt key, ECDSA P-256 | the `release` environment secret `OPENWRT_PRIVATE_KEY` | each OpenWrt feed's `packages.adb` (the packages themselves are unsigned, as in OpenWrt's own feeds) |
| macOS signing certificate, self-signed, RSA 3072, code signing, 10 years | the `macos-signing` environment secrets `MACOS_SIGNING_P12` (base64 PKCS#12) and `MACOS_SIGNING_P12_PASSWORD`; the environment requires a maintainer's approval | the darwin `localport` and `Localport.app` (identifiers `io.localport.localport`, `io.localport.session`); macOS keys a Full Disk Access grant to it |
| Workflow identity (Sigstore, keyless) | GitHub OIDC, no stored key | `checksums.txt.sigstore.json`, the images, build provenance |

Public halves are committed:

- `release/signing-key.pub` and `release/allowed_signers`: the release key.
- `release/keys/localport-archive-keyring.gpg` (binary) and
  `release/keys/RPM-GPG-KEY-localport` (armored): the repository key.
- `release/keys/<name>.rsa.pub`: the apk key. The file name is the name apk
  matches signatures against.
- `release/keys/localport-openwrt.pem`: the OpenWrt key. Publish copies it to
  `openwrt/` in the repository; routers install it in `/etc/apk/keys/`.
  `.gitignore` ignores `*.pem` except under `release/keys/`.
- `release/keys/VERSION`: the version of the `localport-archive-keyring`
  package, as `YYYY.MM.DD`.
- `release/keys/macos-signing.pem`: the macOS signing certificate. A release
  build (`MACOS_RELEASE=1`) embeds its SHA-1 fingerprint in the darwin CLI,
  which installs only a `Localport.app` signed with the same certificate.

The install scripts embed these public keys and the macOS certificate's SHA-1
fingerprint; the install guide publishes its SHA-256 fingerprint. A key
change requires new install scripts.

## Cutting a release

1. Confirm `main` is green, then sign the tag with the release key and push:

   ```sh
   git tag -s -u release/signing-key.pub vX.Y.Z -m vX.Y.Z
   git push origin vX.Y.Z
   ```

2. The tag starts the build jobs:
   - **Check tag** accepts `vX.Y.Z` and `vX.Y.Z-PRERELEASE` only.
   - **Builds** builds the Linux binaries (glibc and musl per arch).
     **OpenWrt** builds one package per package arch with the pinned SDK
     (stable tags only).
   - **Build Localport.app** builds the app's executables, on macOS.
   - **Sign Localport.app** waits for approval in the `macos-signing`
     environment, then signs the app with the macOS signing certificate.
   - **Build darwin CLI** builds the darwin `localport` with the signed app
     embedded.
   - **Sign darwin CLI** waits for approval again and signs the CLI with the
     same certificate. Both signing jobs run on Linux with
     [rcodesign](https://github.com/indygreg/apple-platform-rs).
   - **Build draft** builds the rest of the release set, the Windows zip and
     the SBOM.
   - **Draft release** writes `checksums.txt`, attests provenance, signs
     `checksums.txt` with Sigstore and creates the draft release.

   Only **Sign Localport.app** and **Sign darwin CLI** (`MACOS_SIGNING_P12`)
   hold a secret.

3. Sign the draft on the Mac that holds the release key:

   ```sh
   make release-sign TAG=vX.Y.Z
   ```

   This downloads the draft, checks every file's provenance against this
   repository's release workflow and the tag, checks every hash, checks the
   signatures of the darwin CLIs and the `Localport.app` in each with Apple's
   `codesign`, signs `checksums.txt` (confirm on the key), verifies the
   signature against `release/allowed_signers` and uploads
   `checksums.txt.sig`.

4. Approve the **Publish** job in the `release` environment. It verifies
   `checksums.txt.sig` before anything else, then:
   - pushes both images without a tag, starts each one on every platform and
     signs it, so a failing image stops the release before any tag or the
     repository is public;
   - builds and signs the packages, merges them into the published repository,
     rebuilds and signs the indexes, and adds the OpenWrt packages to the feed
     with a signed `packages.adb` per package arch;
   - installs from the new repository on Debian, Ubuntu, Rocky Linux, Amazon
     Linux, Fedora and Alpine, and stops if any install fails;
   - adds the version tag to both images, and `latest` for a stable release;
   - publishes the repository;
   - publishes the GitHub release;
   - opens pull requests on `localport/homebrew-tap` and
     `localport/scoop-bucket`.

   The **winget** job then opens the `microsoft/winget-pkgs` pull request with
   [Komac](https://github.com/russellbanks/Komac), once the repository
   variable `WINGET_IDENTIFIER` is set. It runs in the `winget` environment,
   which holds only `WINGET_TOKEN`, and its `GITHUB_TOKEN` has no permissions.

5. Merge the Homebrew and Scoop pull requests once their checks pass.

Build artifacts are kept 7 days: approve every job within that time, or choose
**Re-run all jobs**. A failed job can be re-run; **Draft release** replaces the
draft it made before, so sign again after it, and an already published package
version keeps its file. Komac skips a version that already has an open pull
request.

`make release-dryrun` packages the binaries in `bin/` and runs the Linux part
of step 4 with throwaway keys; it publishes nothing. `make test-macos-sign`
tests the macOS signing. `make dist` needs the Linux and darwin binaries
in `bin/` first; only the cgo builds make them (`make build-linux`, `make
build-darwin`). A local `make build-linux` sends only tracked files to Docker
(`scripts/release/tracked-context.sh`), so `git add` a new file before a
local build. The **CI** workflow runs the cgo builds and the dry
run on every push to `main` and every pull request. The **Packaging**
workflow builds the x86_64 OpenWrt package on every push to `main` and on
every pull request that changes the pipeline.

## Key rotation

### Release key

- **Lost** (hardware replaced, key not exposed): generate a new key, add its
  line to `release/allowed_signers` beside the old one, replace
  `release/signing-key.pub`, and ship installers with the new file. Earlier
  releases keep verifying against the old line.
- **Compromised**: generate a new key and remove the old line. For every
  release still in use, run `gh attestation verify` on its files, then sign
  its `checksums.txt` with the new key and replace `checksums.txt.sig`. Ship
  installers with the new `allowed_signers` and announce the rotation.

`allowed_signers` sets no `valid-after` or `valid-before`. OpenSSH before 8.7
rejects them, and they are checked at verification time.

### Repository key

1. Generate the new key and add its public half to
   `release/keys/localport-archive-keyring.gpg` and
   `release/keys/RPM-GPG-KEY-localport` alongside the old one. Bump
   `release/keys/VERSION`.
2. Release. The keyring package delivers both keys through apt and dnf.
3. After the keyring has been out for at least one release cycle, switch
   `REPO_GPG_PRIVATE_KEY` to the new key and release again.
4. Remove the old public key in a later release.

A compromised repository key skips the overlap: switch the secret, publish a
keyring holding only the new key, and announce that systems must fetch it
from `pkg.localport.io` again.

### apk key

apk has no keyring package. Ship install scripts with the new `<name>.rsa.pub`
first. Then switch `APK_PRIVATE_KEY`, replace the file in `release/keys`, and
release. Existing Alpine systems fetch the new public key as documented.

### OpenWrt key

The feed has no keyring package either. Publish the new public key beside the
old one under `openwrt/` and document it first, then switch
`OPENWRT_PRIVATE_KEY`, replace `release/keys/localport-openwrt.pem`, and
release. Routers trust the new index once they install the new key in
`/etc/apk/keys/`.

Generate a key with `openssl ecparam -name prime256v1 -genkey -noout` and its
public half with `openssl ec -pubout`.

### macOS signing certificate

Localport has no Apple Developer ID, so the darwin binaries are signed with a
self-signed code-signing certificate. macOS ties a Full Disk Access grant to
the bundle identifier and this certificate, so every release signed with it
keeps the grant. Its PKCS#12 and password are the `macos-signing`
environment secrets (Keys); its certificate is `release/keys/macos-signing.pem`.

A new certificate (expiry, compromise) replaces both secrets and
`release/keys/macos-signing.pem` in one release, with new install scripts.
Devices must grant Full Disk Access to Localport again after that release, and
an MDM profile needs its new code requirement; announce it with that release.

## Maintenance

- Actions are pinned by commit SHA and updated by Dependabot, as are Go
  modules and the images' base.
- Dependabot proposes a version update 7 days after its release. Security
  updates are not delayed.
- Updated by hand: the Debian and Alpine images in the `Makefile`
  (`DEBIAN_IMAGE`, `ALPINE_IMAGE`, pinned by digest), the distributions in
  `scripts/release/repo-test.sh`, the cosign version in `release.yml`, Komac
  (`KOMAC_VERSION`, `KOMAC_SHA256` in `release.yml`), the OpenWrt SDKs (`release` and the
  per-arch SHA-256 list in `packaging/openwrt/sdk.sh`; the feed directory
  follows the release series), the binfmt and BuildKit images the cgo and
  image builds use (digests in `build.yml`, `builder.yml` and
  `release.yml`), crosstool-NG (version and SHA-256 in
  `packaging/build/crosstool/install-ctng.sh`), rcodesign (version and the
  SHA-256 per platform in `scripts/release/rcodesign.sh`; after a bump run
  `make test-macos-sign`), cargo-deny (`CARGO_DENY_VERSION`,
  `CARGO_DENY_SHA256` in `ci.yml`), and the SELinux policy packages
  (`SELINUX_POLICY`, `SELINUX_POLICY_SHA256`, `SELINUX_TARGETED_SHA256` and
  `SELINUX_DEVEL_SHA256` in the `Makefile`; after a bump run
  `make selinux-module` and commit the CIL), with the AlmaLinux images of the
  `selinux-load` job in `ci.yml`.

### Builder images

The Linux builds run on toolchain images built from
`packaging/build/builder.Dockerfile`, without Go: the `glibc` stage holds
crosstool-NG cross toolchains for amd64, arm64 and ARMv6 hard float against
glibc 2.17 (`packaging/build/crosstool/`, every source tarball checked
against crosstool-NG's digests) with the PAM headers in each sysroot; the
`musl` stage is Alpine with gcc, the fortify headers and the PAM headers at
exact package versions. The **Builder** workflow (`builder.yml`) builds each
stage, pushes it to `ghcr.io/localport/builder:<stage>` with an SBOM and
build provenance, and signs it with cosign (keyless, from `main`). It runs on
`main` only: on a push that changes the builder files or the workflow, or by
hand. The GHCR package is public, so release and pull request builds pull it
without credentials.

`packaging/build/Dockerfile` names each image by digest and copies Go from
the official `golang` images; `packaging/build/build.sh` sets the hardening
flags and `packaging/build/check.sh` checks each binary (`make
test-build-check` tests the check). Before any build, `build.yml` runs
`cosign verify` on every builder reference in that file against the identity
`https://github.com/localport/agent/.github/workflows/builder.yml@refs/heads/main`;
an unsigned or foreign image fails the builds. `make builder-image` builds
both stages locally, and `make build-linux GLIBC_BUILDER=localport-builder:glibc
MUSL_BUILDER=localport-builder:musl` uses them.

To update a toolchain (a package version, crosstool-NG, or a base image):

1. Change `packaging/build/builder.Dockerfile` or `packaging/build/crosstool/`
   and merge it to `main`. Alpine keeps one build per package, so a pinned
   `-rN` that Alpine has replaced fails this build until it is updated;
   release builds keep using the pinned image meanwhile.
2. Wait for the **Builder** run on `main`; its job summary lists the new
   digest of each stage.
3. Replace the digests in `packaging/build/Dockerfile` with those digests,
   and let the **CI** workflow's builds and dry run pass before a release.

The cosign version in `build.yml` and `builder.yml` is updated by hand, with
the one in `release.yml`.
