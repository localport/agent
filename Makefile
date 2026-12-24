# Not ?=: an empty VERSION in the environment takes the default too.
VERSION := $(or $(VERSION),$(shell git describe --tags --always --dirty 2>/dev/null || echo dev))
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)

# The build date is the commit time, so builds are reproducible.
SOURCE_DATE_EPOCH ?= $(shell git log -1 --format=%ct 2>/dev/null || date +%s)
DATE := $(shell date -u -d @$(SOURCE_DATE_EPOCH) +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || \
	date -u -r $(SOURCE_DATE_EPOCH) +%Y-%m-%dT%H:%M:%SZ)

# Release builds set BUILDVCS=true to fail without a git checkout.
BUILDVCS ?= auto

LDFLAGS = -s -w \
	-X main.version=$(VERSION) \
	-X main.commit=$(COMMIT) \
	-X main.date=$(DATE)

GO_BUILD = CGO_ENABLED=0 go build -trimpath -buildvcs=$(BUILDVCS) -ldflags "$(LDFLAGS)"

# Release platforms. linux/arm targets ARMv6 and also runs on ARMv7.
PLATFORMS = linux/amd64 linux/arm64 linux/arm darwin/amd64 darwin/arm64 windows/amd64

# The session launcher in localport needs cgo (PAM, shadow, utmp), so Linux
# release builds run in Docker and Localport.app builds on macOS. The darwin CLI
# and Windows need no cgo.
#
# <libc>:<arch>. glibc builds cross compile on linux/amd64 against glibc 2.17.
# musl builds run on the arch's own platform, ARMv6 for arm.
LINUX_BUILDS = glibc:amd64 glibc:arm64 glibc:arm musl:amd64 musl:arm64 musl:arm
LINUX_NAMES = $(foreach e,$(LINUX_BUILDS),localport-linux-$(lastword $(subst :, ,$(e)))$(if $(filter musl:%,$(e)),-musl))
DARWIN_ARCHS = amd64 arm64

# The darwin CLI embeds the signed Localport.app, so the order is
# build-darwin-app, sign-darwin-app, build-darwin-cli, sign-darwin-cli.
DARWIN_NAMES = $(foreach a,$(DARWIN_ARCHS),localport-darwin-$(a))

# A release build (MACOS_RELEASE=1) embeds the SHA-1 fingerprint of the
# macOS release signing certificate, so `localport service install` accepts
# only a Localport.app signed with it (internal/service/launchd_app.go).
MACOS_SIGNING_CERT = release/keys/macos-signing.pem
ifneq ($(MACOS_RELEASE),)
ifeq ($(wildcard $(MACOS_SIGNING_CERT)),)
$(error MACOS_RELEASE needs $(MACOS_SIGNING_CERT), the macOS signing certificate a maintainer creates once (RELEASING.md, Keys))
endif
MACOS_RELEASE_CERT_SHA1 := $(shell openssl x509 -in $(MACOS_SIGNING_CERT) -noout -fingerprint -sha1 | sed 's/^.*=//; s/://g' | tr 'A-F' 'a-f')
ifeq ($(shell printf '%s' '$(MACOS_RELEASE_CERT_SHA1)' | grep -Ex '[0-9a-f]{40}'),)
$(error cannot read the SHA-1 fingerprint of $(MACOS_SIGNING_CERT))
endif
LDFLAGS += -X github.com/localport/agent/internal/service.releaseCertSHA1=$(MACOS_RELEASE_CERT_SHA1)
endif

DIST = dist

.PHONY: app-icon winres check-packaging check-build-context build build-all build-linux builder-image build-darwin build-darwin-app sign-darwin-app build-darwin-cli sign-darwin-cli dist release-sign release-dryrun packages repo repo-apk clean test test-root test-root-pam test-host-mode test-package-hooks test-build-check test-upgrade test-selinux test-selinux-clean test-upgrade-darwin test-macos-sign test-openwrt-upgrade test-openwrt-upgrade-clean test-container-upgrade test-elevate vet-all smoke lint errwrapcheck fmt vet notices notices-check selinux-module selinux-module-check cargo-deny

build:
	$(GO_BUILD) -o bin/localport ./cmd/localport

# Builds PLATFORMS without cgo. Of these only the Windows build is released.
build-all: winres
	@for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; ext=; \
		[ "$$os" = windows ] && ext=.exe; \
		echo "build $$os/$$arch"; \
		GOOS=$$os GOARCH=$$arch GOARM=6 $(GO_BUILD) -o bin/localport-$$os-$$arch$$ext ./cmd/localport || exit 1; \
	done

winres:
	@./scripts/release/winres.sh '$(VERSION)'

# Needs Docker.
check-packaging:
	./scripts/release/check-packaging.sh

# Needs Docker. LINUX_BUILDS picks the builds; GLIBC_BUILDER and MUSL_BUILDER
# replace the published builder images. The build sees tracked files and a fresh
# clone's .git only, so no untracked file or host git config reaches it.
build-linux:
	@ctx="$$(mktemp -d)" || exit 1; \
	trap 'rm -rf "$$ctx"' EXIT; trap 'exit 130' INT; trap 'exit 143' TERM; \
	scripts/release/tracked-context.sh --git "$$ctx" || exit 1; \
	for e in $(LINUX_BUILDS); do \
		libc=$${e%%:*}; arch=$${e#*:}; name=localport-linux-$$arch; platform=linux/amd64; \
		if [ "$$libc" = musl ]; then \
			name=$$name-musl; platform=linux/$$arch; [ "$$arch" = arm ] && platform=linux/arm/v6; \
		fi; \
		echo "build $$name"; \
		docker buildx build --quiet --platform "$$platform" -f "$$ctx/src/packaging/build/Dockerfile" \
			--build-context git="$$ctx/git" --target "$$libc" \
			$(if $(GLIBC_BUILDER),--build-arg GLIBC_BUILDER="$(GLIBC_BUILDER)") \
			$(if $(MUSL_BUILDER),--build-arg MUSL_BUILDER="$(MUSL_BUILDER)") \
			--build-arg ARCH="$$arch" --build-arg BUILDVCS="$(BUILDVCS)" \
			--build-arg NAME="$$name" --build-arg "LDFLAGS=$(LDFLAGS)" \
			--output type=local,dest=bin "$$ctx/src" || exit 1; \
	done

# Local builder images, to test a change with build-linux before builder.yml
# publishes it. Slow: the glibc one builds three cross toolchains.
builder-image:
	docker buildx build --load --platform linux/amd64 --target glibc -t localport-builder:glibc -f packaging/build/builder.Dockerfile packaging/build
	docker buildx build --load --target musl -t localport-builder:musl -f packaging/build/builder.Dockerfile packaging/build

check-build-context:
	./scripts/release/check-build-context.sh

# The executable of Localport.app: localport with cgo and PAM.
build-darwin-app:
	@[ "$$(uname -s)" = Darwin ] || { echo "build-darwin-app needs macOS"; exit 1; }
	@for arch in $(DARWIN_ARCHS); do \
		echo "build localport-app-darwin-$$arch"; \
		MACOSX_DEPLOYMENT_TARGET=15.0 CGO_ENABLED=1 GOOS=darwin GOARCH=$$arch \
			go build -trimpath -buildvcs=$(BUILDVCS) -tags pam -ldflags "$(LDFLAGS)" \
			-o bin/localport-app-darwin-$$arch ./cmd/localport || exit 1; \
	done

# Renders packaging/macos/AppIcon.icns from AppIcon.svg; commit both.
app-icon:
	@./scripts/app-icon.sh

# Signs with the release identity in MACOS_SIGN_P12, else ad-hoc.
sign-darwin-app:
	@VERSION="$(VERSION)" SOURCE_DATE_EPOCH="$(SOURCE_DATE_EPOCH)" ./scripts/release/macos-sign.sh app bin

# The CLI without cgo, with the signed app embedded.
build-darwin-cli:
	@trap 'rm -f internal/macapp/Localport.app.tar.gz' EXIT; \
	for arch in $(DARWIN_ARCHS); do \
		[ -f bin/Localport.app-darwin-$$arch.tar.gz ] || { echo "bin/Localport.app-darwin-$$arch.tar.gz is missing: run make sign-darwin-app"; exit 1; }; \
		cp bin/Localport.app-darwin-$$arch.tar.gz internal/macapp/Localport.app.tar.gz || exit 1; \
		echo "build localport-darwin-$$arch"; \
		GOOS=darwin GOARCH=$$arch CGO_ENABLED=0 go build -trimpath -buildvcs=$(BUILDVCS) -tags embedapp \
			-ldflags "$(LDFLAGS)" -o bin/localport-darwin-$$arch ./cmd/localport || exit 1; \
	done

sign-darwin-cli:
	@VERSION="$(VERSION)" SOURCE_DATE_EPOCH="$(SOURCE_DATE_EPOCH)" ./scripts/release/macos-sign.sh cli bin

build-darwin: build-darwin-app
	@$(MAKE) --no-print-directory sign-darwin-app
	@$(MAKE) --no-print-directory build-darwin-cli
	@$(MAKE) --no-print-directory sign-darwin-cli

# Release signing with a throwaway certificate, checked with codesign. macOS only.
test-macos-sign:
	@./scripts/test-macos-sign.sh

# The release files and checksums.txt. Builds Windows itself and takes the Linux
# and signed darwin binaries from bin/.
dist: notices-check
	@$(MAKE) --no-print-directory build-all PLATFORMS="$(filter-out darwin/% linux/%,$(PLATFORMS))"
	@for f in $(LINUX_NAMES) $(DARWIN_NAMES); do \
		[ -f bin/$$f ] || { echo "bin/$$f is missing"; exit 1; }; \
	done
	rm -rf $(DIST)
	mkdir -p $(DIST)
	cp $(addprefix bin/,$(LINUX_NAMES) $(DARWIN_NAMES)) bin/localport-windows-* LICENSE NOTICE THIRD_PARTY_NOTICES $(DIST)/
	./scripts/release/checksums.sh $(DIST)

# Verifies and signs a draft release. Maintainer only; see RELEASING.md.
release-sign:
	@[ -n "$(TAG)" ] || { echo "usage: make release-sign TAG=vX.Y.Z"; exit 1; }
	./scripts/release/sign.sh "$(TAG)"

release-dryrun:
	./scripts/release/dryrun.sh

packages:
	./scripts/release/packages.sh $(DIST) $(DIST)/packages

DEBIAN_IMAGE = debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2
ALPINE_IMAGE = alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
HOST_IDS := $(shell id -u):$(shell id -g)

repo:
	@[ -s "$(REPO_GPG_KEY_FILE)" ] || { echo "REPO_GPG_KEY_FILE must name the repository signing key"; exit 1; }
	docker run --rm --platform $(DOCKER_HOST_PLATFORM) \
		-v "$(CURDIR):/src" -w /src \
		-v "$(abspath $(dir $(REPO_GPG_KEY_FILE))):/keys:ro" \
		-e REPO_GPG_KEY_FILE=/keys/$(notdir $(REPO_GPG_KEY_FILE)) \
		-e REPO_GPG_PASSPHRASE -e KEEP -e DEBIAN_FRONTEND=noninteractive \
		$(DEBIAN_IMAGE) sh -euc '\
			apt-get update -qq; \
			apt-get install -qq -y --no-install-recommends apt-utils createrepo-c rpm gnupg >/dev/null; \
			trap "chown -R $(HOST_IDS) $(DIST)/repo" EXIT; \
			scripts/release/repo.sh $(DIST)/packages $(DIST)/repo'

repo-apk:
	@[ -s "$(APK_KEY_FILE)" ] || { echo "APK_KEY_FILE must name the apk signing key"; exit 1; }
	docker run --rm --platform $(DOCKER_HOST_PLATFORM) \
		-v "$(CURDIR):/src" -w /src \
		-v "$(abspath $(dir $(APK_KEY_FILE))):/keys:ro" \
		-e APK_KEY_FILE=/keys/$(notdir $(APK_KEY_FILE)) \
		-e KEYS_DIR -e KEEP \
		$(ALPINE_IMAGE) sh -euc '\
			apk add -q --no-cache abuild coreutils; \
			trap "chown -R $(HOST_IDS) $(DIST)/repo" EXIT; \
			scripts/release/repo-apk.sh $(DIST)/packages $(DIST)/repo'

# Run after changing dependencies.
notices:
	PLATFORMS="$(PLATFORMS)" ./scripts/gen-third-party-notices.sh

# A dependency change cannot ship without its attribution.
notices-check:
	@PLATFORMS="$(PLATFORMS)" ./scripts/gen-third-party-notices.sh
	@git --no-pager diff --exit-code -- THIRD_PARTY_NOTICES || { \
		echo "THIRD_PARTY_NOTICES is out of date; run 'make notices' and commit."; \
		exit 1; }

# Run selinux-module after changing localport.te or localport.fc: it compiles them
# into the CIL the binary embeds. All three policy packages must have the same
# version. They come from Fedora's build archive, since the repositories keep only
# the latest build. Archive packages are unsigned, so their SHA-256 is pinned.
SELINUX_POLICY = 45.34-1.fc45
SELINUX_POLICY_URL = https://kojipkgs.fedoraproject.org/packages/selinux-policy/$(subst -,/,$(SELINUX_POLICY))/noarch
SELINUX_POLICY_SHA256 = 4908349a72a73f3048bb57f3a9e6f39aa6d2d9018047e4ee74e83d84431cb429
SELINUX_TARGETED_SHA256 = 80f88bed8bced1710c6db379acefd90771e79957df69f1ae391e16b1c1d8c254
SELINUX_DEVEL_SHA256 = e077f03a6cf00459c528cb6858054470c66046954e7d62609f75ce6d74758294
SELINUX_DIR = internal/service/selinux
selinux-module:
	@out="$$(mktemp -d)" || exit 1; trap 'rm -rf "$$out"' EXIT; \
	$(call selinux_build,$$out) && cp "$$out/localport.cil" $(SELINUX_DIR)/localport.cil

selinux-module-check:
	@out="$$(mktemp -d)" || exit 1; trap 'rm -rf "$$out"' EXIT; \
	$(call selinux_build,$$out) || { echo "the policy module build failed"; exit 1; }; \
	cmp -s "$$out/localport.cil" $(SELINUX_DIR)/localport.cil || { \
		echo "$(SELINUX_DIR)/localport.cil is out of date; run 'make selinux-module' and commit."; \
		exit 1; }

# selinux_build DIR: writes DIR/localport.cil.
selinux_build = docker run --rm --platform $(DOCKER_HOST_PLATFORM) -v "$(CURDIR)/$(SELINUX_DIR):/src:ro" -v "$(1):/out" \
	$(FEDORA_IMAGE) sh -euc '\
		mkdir /rpms && cd /rpms; \
		curl -fsSL --proto "=https" -O $(SELINUX_POLICY_URL)/selinux-policy-$(SELINUX_POLICY).noarch.rpm \
			-O $(SELINUX_POLICY_URL)/selinux-policy-targeted-$(SELINUX_POLICY).noarch.rpm \
			-O $(SELINUX_POLICY_URL)/selinux-policy-devel-$(SELINUX_POLICY).noarch.rpm; \
		echo "$(SELINUX_POLICY_SHA256)  selinux-policy-$(SELINUX_POLICY).noarch.rpm" | sha256sum -c --quiet; \
		echo "$(SELINUX_TARGETED_SHA256)  selinux-policy-targeted-$(SELINUX_POLICY).noarch.rpm" | sha256sum -c --quiet; \
		echo "$(SELINUX_DEVEL_SHA256)  selinux-policy-devel-$(SELINUX_POLICY).noarch.rpm" | sha256sum -c --quiet; \
		log=$$(dnf -y -q install ./*.rpm policycoreutils 2>&1) || { echo "$$log"; exit 1; }; \
		mkdir /build && cp /src/localport.te /src/localport.fc /build && cd /build; \
		make -s -f /usr/share/selinux/devel/Makefile localport.pp >/dev/null; \
		/usr/libexec/selinux/hll/pp localport.pp /out/localport.cil; \
		chown $(HOST_IDS) /out/localport.cil'

clean:
	rm -rf bin/ $(DIST)/

test:
	go test -race ./...
	go -C tools/errwrapcheck test ./...

# The tests that need euid 0. Each is named TestRoot... and skips without root,
# so `test` runs none of them unprivileged. The pam tag needs the libpam
# headers (libpam0g-dev, pam-devel or linux-pam-dev).
TEST_ROOT_TAGS ?= pam
test-root:
	go test -race -count=1 -v -tags "$(TEST_ROOT_TAGS)" -run '^TestRoot' ./...

# The agent-host session path (TestRootHostModeSession) on a glibc and a musl
# host: each privileged container is the host, with PAM and a test login.
# Neither installs a localport PAM service, so sessions open the host's own
# (hostmode.PAMService: login on both).
GO_GLIBC_IMAGE = golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f
GO_MUSL_IMAGE = golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868
# The Docker daemon's own platform (scripts/docker-platform.sh); root and
# syscall tests fail under emulation. Expanded on first use only, so targets
# without Docker never call docker.
DOCKER_HOST_PLATFORM = $(eval DOCKER_HOST_PLATFORM := $(or $(shell sh scripts/docker-platform.sh),$(error no Docker host platform: see the message above)))$(DOCKER_HOST_PLATFORM)
HOST_MODE_TEST = sh packaging/nfpm/postinstall.sh; \
	LOCALPORT_TEST_LOGIN=lptest LOCALPORT_REQUIRE_ROOT_TESTS=1 go test -count=1 -v -tags pam \
		-run "^(TestRootHostModeSession|TestHostSession|TestHostBuildSelection|TestHostLoaderReadsPID1First|TestLoadCheckOnTheRealRoot|TestLoadCheck)$$" ./internal/sessionhelper/
test-host-mode:
	docker run --rm --platform $(DOCKER_HOST_PLATFORM) --privileged -v "$(CURDIR):/src" -w /src -e DEBIAN_FRONTEND=noninteractive $(GO_GLIBC_IMAGE) sh -euc '\
		apt-get update -qq; apt-get install -qq -y --no-install-recommends libpam0g-dev >/dev/null; \
		useradd --create-home --shell /bin/sh lptest; $(HOST_MODE_TEST)'
	docker run --rm --platform $(DOCKER_HOST_PLATFORM) --privileged -v "$(CURDIR):/src" -w /src $(GO_MUSL_IMAGE) sh -euc '\
		apk add -q --no-cache build-base linux-pam-dev util-linux-misc; \
		adduser -D -s /bin/sh lptest; $(HOST_MODE_TEST)'

# The PAM service a binary install writes, in privileged containers that have
# libpam and no localport PAM service:
#   glibc       written, applied to a session, then missing, read-only and restored
#   unknown ID  a distribution without a template gets the direct stack
#   musl        the direct stack opens a session without pam_limits.so
PAM_TEST_NOFILE = 4099
PAM_ABSENT_TEST = rm /etc/pam.d/localport; \
	LOCALPORT_TEST_PAM_MISSING=1 LOCALPORT_REQUIRE_ROOT_TESTS=1 go test -count=1 -timeout=300s -tags pam \
		-run "^TestRootLauncherReportsAMissingPAMService$$" ./internal/cli/; \
	mount --bind /etc/pam.d /etc/pam.d; mount -o remount,bind,ro /etc/pam.d; \
	LOCALPORT_TEST_PAM_READONLY=1 LOCALPORT_REQUIRE_ROOT_TESTS=1 go test -count=1 -timeout=120s -tags pam \
		-run "^TestRootSetupStepWarnsOnAReadOnlyPAMDirectory$$" ./internal/cli/; \
	umount /etc/pam.d; \
	LOCALPORT_TEST_PAM_RUN=1 LOCALPORT_REQUIRE_ROOT_TESTS=1 go test -count=1 -timeout=120s -tags pam \
		-run "^TestRootRunWritesTheMissingPAMService$$" ./internal/cli/; \
	test -f /etc/pam.d/localport
PAM_SETUP_TEST = printf "lptest soft nofile $(PAM_TEST_NOFILE)\nlptest hard nofile 8198\n" > /etc/security/limits.d/lptest.conf; \
	LOCALPORT_TEST_SYSTEM_LAYOUT=1 LOCALPORT_REQUIRE_ROOT_TESTS=1 go test -count=1 -timeout=120s -tags pam \
		-run "^TestRootSystemLayoutWritesThePAMService$$" ./internal/cli/; \
	LOCALPORT_TEST_LOGIN=lptest LOCALPORT_TEST_NOFILE=$(PAM_TEST_NOFILE) LOCALPORT_REQUIRE_ROOT_TESTS=1 go test -count=1 -timeout=120s -tags pam \
		-run "^TestRootHelperKeepsThePAMFileLimit$$" ./internal/sessionhelper/
test-root-pam:
	docker run --rm --platform $(DOCKER_HOST_PLATFORM) --privileged -v "$(CURDIR):/src" -w /src -e DEBIAN_FRONTEND=noninteractive $(GO_GLIBC_IMAGE) sh -euc '\
		apt-get update -qq; apt-get install -qq -y --no-install-recommends libpam0g-dev >/dev/null; \
		useradd --create-home --shell /bin/sh lptest; $(PAM_SETUP_TEST); $(PAM_ABSENT_TEST)'
	docker run --rm --platform $(DOCKER_HOST_PLATFORM) --privileged -v "$(CURDIR):/src" -w /src -e DEBIAN_FRONTEND=noninteractive $(GO_GLIBC_IMAGE) sh -euc '\
		apt-get update -qq; apt-get install -qq -y --no-install-recommends libpam0g-dev >/dev/null; \
		rm -f /etc/os-release; printf "ID=lpunknown\nNAME=\"An unknown distribution\"\n" > /usr/lib/os-release; \
		useradd --create-home --shell /bin/sh lptest; $(PAM_SETUP_TEST); \
		cmp /etc/pam.d/localport internal/pamservice/templates/localport.alpine'
	docker run --rm --platform $(DOCKER_HOST_PLATFORM) --privileged -v "$(CURDIR):/src" -w /src $(GO_MUSL_IMAGE) sh -euc '\
		apk add -q --no-cache build-base linux-pam-dev; \
		adduser -D -s /bin/sh lptest; $(PAM_SETUP_TEST); \
		limits=$$(find /lib /usr/lib -name pam_limits.so); test -n "$$limits"; rm $$limits; \
		LOCALPORT_TEST_LOGIN=lptest LOCALPORT_REQUIRE_ROOT_TESTS=1 go test -count=1 -timeout=120s -tags pam \
			-run "^TestRootHelperRunsAPAMSession$$" ./internal/sessionhelper/'

# BusyBox ash is the shell of Alpine and OpenWrt.
test-package-hooks:
	sh scripts/test-package-hooks.sh sh
	docker run --rm --platform $(DOCKER_HOST_PLATFORM) -v "$(CURDIR):/src:ro" -w /src $(ALPINE_IMAGE) busybox ash scripts/test-package-hooks.sh "busybox ash"

# GCC 13 or later: the hardening flags include -fstrict-flex-arrays.
GO_CHECK_IMAGE = golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c
test-build-check:
	docker run --rm --platform $(DOCKER_HOST_PLATFORM) -v "$(CURDIR):/src:ro" -w /src -e DEBIAN_FRONTEND=noninteractive $(GO_CHECK_IMAGE) sh -euc '\
		apt-get update -qq; apt-get install -qq -y --no-install-recommends libpam0g-dev gcc-mipsel-linux-gnu libc6-dev-mipsel-cross >/dev/null; \
		sh scripts/test-build-check.sh'

# test-upgrade runs privileged containers; UPGRADE_TARGETS picks a subset.
FEDORA_IMAGE = fedora:45@sha256:a7d72ba2745b100a3351087472e5ee7b2450af7cf331e7673007e3817612839c
test-upgrade:
	GO_GLIBC_IMAGE=$(GO_GLIBC_IMAGE) GO_MUSL_IMAGE=$(GO_MUSL_IMAGE) DEBIAN_IMAGE=$(DEBIAN_IMAGE) \
		FEDORA_IMAGE=$(FEDORA_IMAGE) ALPINE_IMAGE=$(ALPINE_IMAGE) ./scripts/test-upgrade.sh

# The rpm steps of test-upgrade in VMs with SELinux enforcing. Needs Docker; slow
# without KVM.
test-selinux:
	GO_GLIBC_IMAGE=$(GO_GLIBC_IMAGE) GO_MUSL_IMAGE=$(GO_MUSL_IMAGE) DEBIAN_IMAGE=$(DEBIAN_IMAGE) \
		FEDORA_IMAGE=$(FEDORA_IMAGE) ALPINE_IMAGE=$(ALPINE_IMAGE) UPGRADE_TARGETS="fedora-selinux alma9-selinux" \
		./scripts/test-upgrade.sh

test-selinux-clean:
	docker volume rm -f localport-selinux-images
	for i in $$(docker images -q --filter reference='localport-selinux-qemu' | sort -u); do docker rmi -f "$$i" || exit 1; done

# Interactive: asks for sudo and one Full Disk Access grant.
test-upgrade-darwin:
	./scripts/test-upgrade-darwin.sh

# Needs Docker; slow without KVM.
test-openwrt-upgrade:
	DEBIAN_IMAGE=$(DEBIAN_IMAGE) ./scripts/test-openwrt-upgrade.sh

test-openwrt-upgrade-clean:
	for v in $$(docker volume ls -q --filter name='^localport-openwrt-sdk-'); do docker volume rm "$$v" || exit 1; done
	for i in $$(docker images -q --filter reference='localport-openwrt-*' | sort -u); do docker rmi -f "$$i" || exit 1; done

# test-container-upgrade needs a running control plane and edge,
# UPGRADE_JOIN_TOKEN and UPGRADE_CA; CONTAINER_UPGRADE_SAVE=<dir> only writes
# the image tarballs.
DIND_IMAGE = docker:29.10.1-dind@sha256:fbbc96e0af32cdc190aff92ba97a1281a115351a723afe21af78879cc55126b0
test-container-upgrade:
	GO_GLIBC_IMAGE=$(GO_GLIBC_IMAGE) GO_MUSL_IMAGE=$(GO_MUSL_IMAGE) DIND_IMAGE=$(DIND_IMAGE) ./scripts/test-container-upgrade.sh

# Elevation through the real sudo and doas. Needs Docker.
test-elevate:
	DEBIAN_IMAGE=$(DEBIAN_IMAGE) ALPINE_IMAGE=$(ALPINE_IMAGE) DOCKER_HOST_PLATFORM=$(DOCKER_HOST_PLATFORM) ./scripts/test-elevate.sh

# `go vet` compiles test files for each platform, which a cross build skips.
vet-all:
	@for p in $(PLATFORMS); do \
		echo "vet $$p"; \
		GOOS=$${p%/*} GOARCH=$${p#*/} GOARM=6 go vet ./... || exit 1; \
	done

# RustSec advisories for the Rust golden generators of the RDP tests, each
# against its own deny.toml. Needs cargo-deny (RELEASING.md "Maintenance").
CARGO_FIXTURES = internal/session/testdata/rdpfilter internal/session/testdata/rdcleanpath
cargo-deny:
	@for d in $(CARGO_FIXTURES); do \
		echo "cargo deny $$d"; \
		cargo deny --manifest-path $$d/Cargo.toml --config $$d/deny.toml check advisories || exit 1; \
	done

# Builds and runs the binary, so it is not part of `test`.
smoke:
	./scripts/smoke.sh

# Cross-OS runs have cgo off, so cgo-only files are linted on their native OS.
lint: errwrapcheck
	@for os in $(sort $(foreach p,$(PLATFORMS),$(firstword $(subst /, ,$(p))))); do \
		echo "golangci-lint GOOS=$$os"; \
		GOOS=$$os golangci-lint run ./... || exit 1; \
	done

# errwrapcheck (tools/errwrapcheck, its own module) runs as a vet tool per
# platform, since build tags select different files.
errwrapcheck:
	go -C tools/errwrapcheck build -o $(CURDIR)/bin/errwrapcheck .
	@for p in $(PLATFORMS); do \
		GOOS=$${p%/*} GOARCH=$${p#*/} GOARM=6 go vet -vettool=$(CURDIR)/bin/errwrapcheck ./... || exit 1; \
	done

fmt:
	go fmt ./...
	goimports -w .

vet:
	go vet ./...
