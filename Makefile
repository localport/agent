VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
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

# localport-session uses cgo (PAM, shadow, utmp), so it is built per platform,
# in CI only (.github/workflows/session.yml): Linux in Docker
# (packaging/session/Dockerfile, buildx with QEMU for non-native platforms),
# 32-bit ARM glibc with the ARMv6 cross toolchain, darwin natively on macOS.
# The agent stays static.
# Docker entries: <docker platform>:<toolchain stage>:<build tags>:<name suffix>.
# glibc builds need glibc 2.28 (amd64, arm64) or 2.36 (ARMv6); musl builds run
# on Alpine (armhf is ARMv6). A pam build loads libpam at run time, so it
# serves hosts with and without libpam (packaging/session/check.sh). A suffix
# ending in _static is linked statically, without PAM (the agent-host image's
# launcher and namespace entry stub, packaging/host/Dockerfile).
SESSION_LINUX = \
	linux/amd64:glibc-el8:pam:linux_amd64 \
	linux/arm64:glibc-el8:pam:linux_arm64 \
	linux/amd64:musl:pam:linux_amd64_musl \
	linux/arm64:musl:pam:linux_arm64_musl \
	linux/arm/v6:musl:pam:linux_arm_musl \
	linux/amd64:musl::linux_amd64_musl_static \
	linux/arm64:musl::linux_arm64_musl_static \
	linux/arm/v6:musl::linux_arm_musl_static
SESSION_DARWIN = amd64 arm64
SESSION_NAMES = $(foreach e,$(SESSION_LINUX),localport-session_$(lastword $(subst :, ,$(e)))) \
	localport-session_linux_arm

# ARMv6 hard-float glibc toolchain and libpam sysroot, made by
# packaging/session/armv6/toolchain.sh.
ARMV6_TOOLCHAIN ?= $(HOME)/x-tools-localport
ARMV6_TARGET = armv6-rpi-linux-gnueabihf
ARMV6_GLIBC_FLOOR = 2.36

# darwin release files: the CLI and the session launcher app, built, signed and
# packed on macOS (`make build-darwin`, then the release workflow's sign job);
# `dist` on Linux takes them from bin/. The bare launcher builds are not shipped.
DARWIN_NAMES = $(foreach a,$(SESSION_DARWIN),localport-darwin-$(a) localport-session-darwin-$(a).tar.gz)

# A release build (MACOS_RELEASE=1) embeds the SHA-1 fingerprint of the
# macOS release signing certificate, so `localport service install` accepts
# only a Localport.app signed with it (internal/service/launchd_app.go).
MACOS_SIGNING_CERT = release/keys/macos-signing.pem
ifneq ($(MACOS_RELEASE),)
ifeq ($(wildcard $(MACOS_SIGNING_CERT)),)
$(error MACOS_RELEASE needs $(MACOS_SIGNING_CERT); see RELEASING.md)
endif
MACOS_RELEASE_CERT_SHA1 := $(shell openssl x509 -in $(MACOS_SIGNING_CERT) -noout -fingerprint -sha1 | sed 's/^.*=//; s/://g' | tr 'A-F' 'a-f')
ifeq ($(shell printf '%s' '$(MACOS_RELEASE_CERT_SHA1)' | grep -Ex '[0-9a-f]{40}'),)
$(error cannot read the SHA-1 fingerprint of $(MACOS_SIGNING_CERT))
endif
LDFLAGS += -X github.com/localport/agent/internal/service.releaseCertSHA1=$(MACOS_RELEASE_CERT_SHA1)
endif

DIST = dist

.PHONY: winres check-packaging check-build-context build build-all build-session-linux build-session-armv6 build-session-darwin build-darwin sign-darwin dist release-sign release-dryrun packages repo repo-apk clean test test-root test-root-pam test-host-mode test-package-hooks test-session-check test-upgrade test-upgrade-darwin test-openwrt-upgrade test-openwrt-upgrade-clean test-container-upgrade vet-all smoke lint errwrapcheck fmt vet notices notices-check cargo-deny

build:
	$(GO_BUILD) -o bin/localport ./cmd/localport

build-all: winres
	@for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; ext=; \
		[ "$$os" = windows ] && ext=.exe; \
		echo "build $$os/$$arch"; \
		GOOS=$$os GOARCH=$$arch GOARM=6 $(GO_BUILD) -o bin/localport-$$os-$$arch$$ext ./cmd/localport || exit 1; \
		if [ "$$os" = windows ]; then \
			GOOS=$$os GOARCH=$$arch $(GO_BUILD) -o bin/localport-session-$$os-$$arch$$ext ./cmd/localport-session || exit 1; \
		fi; \
	done

winres:
	@./scripts/release/winres.sh '$(VERSION)'

# Needs Docker.
check-packaging:
	./scripts/release/check-packaging.sh

# The Docker builds in SESSION_LINUX; CI runs one entry per job by setting
# SESSION_LINUX. scripts/release/tracked-context.sh stages the build context
# from the tracked files and the "git" build context from the .git of a fresh
# clone of HEAD. The Dockerfile mounts the git context only while go build
# stamps the VCS information, so BUILDVCS means the same as for the other
# builds, and no untracked file or host git config reaches the builder.
build-session-linux:
	@ctx="$$(mktemp -d)" || exit 1; \
	trap 'rm -rf "$$ctx"' EXIT; trap 'exit 130' INT; trap 'exit 143' TERM; \
	scripts/release/tracked-context.sh --git "$$ctx" || exit 1; \
	for e in $(SESSION_LINUX); do \
		IFS=:; set -- $$e; IFS=' '; \
		case "$$4" in *_static) static=1 ;; *) static= ;; esac; \
		echo "build localport-session_$$4"; \
		docker buildx build --quiet --platform "$$1" -f "$$ctx/src/packaging/session/Dockerfile" \
			--build-context git="$$ctx/git" \
			--build-arg TOOLCHAIN="$$2" --build-arg TAGS="$$3" --build-arg STATIC="$$static" --build-arg BUILDVCS="$(BUILDVCS)" \
			--build-arg NAME="localport-session_$$4" --build-arg "LDFLAGS=$(LDFLAGS)" \
			--output type=local,dest=bin "$$ctx/src" || exit 1; \
	done

check-build-context:
	./scripts/release/check-build-context.sh

# 32-bit ARM glibc build for ARMv6 hard float (Raspberry Pi OS on Pi Zero and
# Pi 1): Debian's armhf compiler emits ARMv7 code, so it has its own toolchain.
build-session-armv6:
	@cc=$(ARMV6_TOOLCHAIN)/$(ARMV6_TARGET)/bin/$(ARMV6_TARGET)-gcc; pam=$(ARMV6_TOOLCHAIN)/pam; \
	[ -x "$$cc" ] || { echo "no ARMv6 toolchain; run packaging/session/armv6/toolchain.sh $(ARMV6_TOOLCHAIN)"; exit 1; }; \
	echo "build localport-session_linux_arm"; \
	CC="$$cc" CGO_ENABLED=1 GOOS=linux GOARCH=arm GOARM=6 \
		CGO_CFLAGS="-O2 -I$$pam/usr/include" \
		CGO_LDFLAGS="-L$$pam/usr/lib/arm-linux-gnueabihf -Wl,-rpath-link,$$pam/lib/arm-linux-gnueabihf" \
		go build -trimpath -buildvcs=$(BUILDVCS) -tags pam -ldflags "$(LDFLAGS)" \
		-o bin/localport-session_linux_arm ./cmd/localport-session && \
	READELF="$${cc%gcc}readelf" OBJDUMP="$${cc%gcc}objdump" \
		packaging/session/check.sh bin/localport-session_linux_arm pam $(ARMV6_GLIBC_FLOOR) v6

build-session-darwin:
	@[ "$$(uname -s)" = Darwin ] || { echo "build-session-darwin needs macOS"; exit 1; }
	@for arch in $(SESSION_DARWIN); do \
		echo "build localport-session_darwin_$$arch"; \
		MACOSX_DEPLOYMENT_TARGET=13.0 CGO_ENABLED=1 GOOS=darwin GOARCH=$$arch \
			go build -trimpath -buildvcs=$(BUILDVCS) -tags pam -ldflags "$(LDFLAGS)" \
			-o bin/localport-session_darwin_$$arch ./cmd/localport-session || exit 1; \
	done

build-darwin: build-session-darwin
	@$(MAKE) --no-print-directory build-all PLATFORMS="$(filter darwin/%,$(PLATFORMS))"
	@$(MAKE) --no-print-directory sign-darwin

sign-darwin:
	@VERSION="$(VERSION)" SOURCE_DATE_EPOCH="$(SOURCE_DATE_EPOCH)" ./scripts/release/macos-sign.sh bin

# Release set: binaries, license notices and checksums.txt. The release
# workflow builds the localport-session binaries and the signed darwin
# binaries in other jobs and puts them in bin/ first; dist builds the rest.
dist: notices-check
	@$(MAKE) --no-print-directory build-all PLATFORMS="$(filter-out darwin/%,$(PLATFORMS))"
	@for f in $(SESSION_NAMES) $(DARWIN_NAMES); do \
		[ -f bin/$$f ] || { echo "bin/$$f is missing"; exit 1; }; \
	done
	rm -rf $(DIST)
	mkdir -p $(DIST)
	cp bin/localport-* LICENSE NOTICE THIRD_PARTY_NOTICES $(DIST)/
	rm -f $(DIST)/localport-session_darwin_*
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
	./scripts/gen-third-party-notices.sh

# A dependency change cannot ship without its attribution.
notices-check:
	@./scripts/gen-third-party-notices.sh
	@git diff --quiet -- THIRD_PARTY_NOTICES || { \
		echo "THIRD_PARTY_NOTICES is out of date; run 'make notices' and commit."; \
		exit 1; }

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
GO_GLIBC_IMAGE = golang:1.27.4-bookworm@sha256:4fa7c968ba93f1635670522dbb01a2c78150443e1385746924566079f36570ea
GO_MUSL_IMAGE = golang:1.27.4-alpine3.24@sha256:0a5f7fe796599ff487605987432e7619ae45beeb2fba4c2ce0b907879932aebf
# The Docker daemon's own platform. Without --platform, `docker run` of a
# multi-platform image runs whichever variant is stored locally, emulated when
# only another architecture's was pulled; root and syscall tests then fail.
# The daemon is asked, not uname, since DOCKER_HOST may name another machine.
# Expanded on first use only, so targets without Docker never call docker.
docker_platform_of = $(if $(filter x86_64 amd64,$1),linux/amd64,$(if $(filter aarch64 arm64,$1),linux/arm64,$(error docker info -f '{{.Architecture}}' answered "$1"; want x86_64, amd64, aarch64 or arm64 from a running Docker daemon)))
DOCKER_HOST_PLATFORM = $(eval DOCKER_HOST_PLATFORM := $(call docker_platform_of,$(shell docker info -f '{{.Architecture}}' 2>/dev/null)))$(DOCKER_HOST_PLATFORM)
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

# The setup step's PAM service on a binary install, glibc and musl, each in a
# privileged container with libpam and no localport PAM service. The root setup
# step writes /etc/pam.d/localport (TestRootSystemLayoutWritesThePAMService)
# and a terminal session through it gets the login's pam_limits nofile limit
# (TestRootHelperKeepsThePAMFileLimit). The glibc run then deletes the file:
# the launcher reports pam_service_missing and `localport status` prints it
# (TestRootLauncherReportsAMissingPAMService); with /etc/pam.d read-only the
# setup step warns with AG185 and goes on
# (TestRootSetupStepWarnsOnAReadOnlyPAMDirectory); writable again, a root `run`
# writes the file back (TestRootRunWritesTheMissingPAMService). A glibc host
# with an unknown os-release ID gets the direct stack (the alpine template) and
# its sessions get the nofile limit. The Alpine run deletes pam_limits.so and a
# PAM session still opens (TestRootHelperRunsAPAMSession): the direct stack
# skips its optional `-session` line.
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

test-session-check:
	docker run --rm --platform $(DOCKER_HOST_PLATFORM) -v "$(CURDIR):/src:ro" -w /src -e DEBIAN_FRONTEND=noninteractive $(GO_GLIBC_IMAGE) sh -euc '\
		apt-get update -qq; apt-get install -qq -y --no-install-recommends libpam0g-dev >/dev/null; \
		sh scripts/test-session-check.sh'

# test-upgrade runs privileged containers; UPGRADE_TARGETS picks a subset.
FEDORA_IMAGE = fedora:45@sha256:a7d72ba2745b100a3351087472e5ee7b2450af7cf331e7673007e3817612839c
test-upgrade:
	GO_GLIBC_IMAGE=$(GO_GLIBC_IMAGE) GO_MUSL_IMAGE=$(GO_MUSL_IMAGE) DEBIAN_IMAGE=$(DEBIAN_IMAGE) \
		FEDORA_IMAGE=$(FEDORA_IMAGE) ALPINE_IMAGE=$(ALPINE_IMAGE) ./scripts/test-upgrade.sh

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
