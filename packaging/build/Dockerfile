# syntax=docker/dockerfile:1.29.0@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# Builds localport for one Linux target. Run it through `make build-linux`, which
# stages the build contexts (scripts/release/tracked-context.sh) and sets:
#
#   --target    glibc, on linux/amd64 for every ARCH, or musl, on ARCH's platform
#   ARCH        amd64, arm64 or arm
#   NAME        the output file
#   LDFLAGS     added to go build -ldflags
#   BUILDVCS    go build -buildvcs
#
# builder.yml signs the builder images and build.yml verifies them. GLIBC_BUILDER
# and MUSL_BUILDER can name local ones (make builder-image).

ARG GLIBC_BUILDER=ghcr.io/localport/builder:glibc@sha256:a5c089582c77a4bb724b668864c39df26eb1bbb6a92befb0f6d1d3edafbf2d0f
ARG MUSL_BUILDER=ghcr.io/localport/builder:musl@sha256:ac75f2e4b563477080c465f21e8c845cba03e1e64c04ec9fadc74e892fb6de85

FROM golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS go-glibc

FROM golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 AS go-musl

FROM ${GLIBC_BUILDER} AS glibc-base
COPY --from=go-glibc /usr/local/go /usr/local/go
ENV GLIBC_FLOOR=2.17

FROM ${MUSL_BUILDER} AS musl-base
COPY --from=go-musl /usr/local/go /usr/local/go

FROM glibc-base AS glibc-build
ENV PATH=/usr/local/go/bin:$PATH GOTOOLCHAIN=local GOFLAGS=-mod=readonly
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG ARCH
ARG LDFLAGS
ARG BUILDVCS=auto
# .git is mounted for the VCS stamp only, so no layer holds the repository. Its
# files belong to the host user, hence safe.directory.
RUN --mount=type=bind,from=git,target=/src/.git \
	case "$ARCH" in \
	amd64) t=x86_64-unknown-linux-gnu ;; \
	arm64) t=aarch64-unknown-linux-gnu ;; \
	arm) t=armv6-rpi-linux-gnueabihf ;; \
	*) echo "unknown ARCH $ARCH"; exit 2 ;; \
	esac; \
	PATH="/opt/x-tools/$t/bin:$PATH" CC="$t-gcc" READELF="$t-readelf" OBJDUMP="$t-objdump" \
	GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0=/src \
	LDFLAGS="$LDFLAGS" BUILDVCS="$BUILDVCS" packaging/build/build.sh /out/localport glibc "$ARCH"

FROM musl-base AS musl-build
ENV PATH=/usr/local/go/bin:$PATH GOTOOLCHAIN=local GOFLAGS=-mod=readonly
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG ARCH
ARG LDFLAGS
ARG BUILDVCS=auto
RUN --mount=type=bind,from=git,target=/src/.git \
	GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0=/src \
	LDFLAGS="$LDFLAGS" BUILDVCS="$BUILDVCS" packaging/build/build.sh /out/localport musl "$ARCH"

FROM scratch AS glibc
ARG NAME
COPY --from=glibc-build /out/localport /${NAME}

FROM scratch AS musl
ARG NAME
COPY --from=musl-build /out/localport /${NAME}
