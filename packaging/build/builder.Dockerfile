# syntax=docker/dockerfile:1.29.0@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# Toolchain images for the cgo localport builds: compilers, the PAM headers
# and binutils, each at an exact version. Go is not included.
# .github/workflows/builder.yml builds each stage, signs it and pushes it as
# ghcr.io/localport/builder:<stage>. A push to main that changes this
# directory's builder files runs that workflow.
#
# Stages:
#   glibc   linux/amd64: crosstool-NG cross toolchains for amd64, arm64 and
#           ARMv6 hard float, each with glibc 2.17 and the PAM headers in its
#           sysroot, under /opt/x-tools/<tuple>
#   musl    Alpine 3.24, linux/amd64, linux/arm64 and linux/arm/v6

FROM debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2 AS glibc
ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update -qq && apt-get install -qq -y --no-install-recommends \
		build-essential=12.12 \
		autoconf=2.72-3.1 \
		automake=1:1.17-4 \
		bison=2:3.8.2+dfsg-1+b2 \
		flex=2.6.4-8.2+b4 \
		gawk=1:5.2.1-2+b1 \
		gperf=3.2.1-1 \
		help2man=1.49.3 \
		libncurses-dev=6.5+20250216-2 \
		libtool-bin=2.5.4-4 \
		texinfo=7.1.1-1 \
		unzip=6.0-29+deb13u1 \
		wget=1.25.0-2 \
		curl=8.14.1-2+deb13u7 \
		xz-utils=5.8.1-1+deb13u2 \
		bzip2=1.0.8-6 \
		rsync=3.5.0+ds1-0+deb13u2 \
		file=1:5.46-5 \
		patch=2.8-2+deb13u1 \
		python3-dev=3.13.5-1 \
		git=1:2.47.3-0+deb13u1 \
		ca-certificates=20250419+deb13u1 \
		pkg-config=1.8.1-4 \
		libzstd-dev=1.5.7+dfsg-1+deb13u1 \
		zlib1g-dev=1:1.3.dfsg+really1.3.1-1+deb13u1 \
		libpam0g-dev=1.7.0-5 && \
	rm -rf /var/lib/apt/lists/* && \
	useradd --create-home build && install -d -o build /opt/x-tools
COPY --chown=build crosstool /home/build/crosstool
USER build
RUN /home/build/crosstool/install-ctng.sh
RUN /home/build/crosstool/toolchain.sh amd64
RUN /home/build/crosstool/toolchain.sh arm64
RUN /home/build/crosstool/toolchain.sh armv6
USER root
# The PAM binding includes only the headers; libpam loads at run time. The
# headers declare no glibc-version-specific interface.
RUN for s in /opt/x-tools/*/*/sysroot; do cp -R /usr/include/security "$s/usr/include/"; done && \
	rm -rf /home/build/ctng /home/build/src

FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS musl
RUN apk add -q --no-cache \
		gcc=15.2.0-r5 \
		musl-dev=1.2.6-r3 \
		fortify-headers=3.0.1-r2 \
		linux-pam-dev=1.7.1-r2 \
		binutils=2.45.1-r1 \
		git=2.54.1-r0
