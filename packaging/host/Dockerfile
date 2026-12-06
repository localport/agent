# syntax=docker/dockerfile:1.29.0@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
#
# agent-host image: for a device whose host runs only containers, with
# sessions as host accounts in the host's namespaces. Built from the verified
# release binaries, beside packaging/Dockerfile:
#
#   docker buildx build --platform linux/amd64,linux/arm64,linux/arm/v7 \
#     -f packaging/host/Dockerfile --build-context host=packaging/host dist/
#
# Run it privileged in the host's PID and network namespaces, as root:
#
#   docker run --privileged --pid=host --network=host \
#     -v localport-device:/etc/localport-device -v localport-state:/var/lib/localport \
#     -e LOCALPORT_JOIN_TOKEN_FILE=/run/secrets/join ghcr.io/localport/agent-host
#
# The CLI is the root foreground run: the root launcher, the agent child as
# the localport account, and each session helper entering the host's mount,
# UTS and IPC namespaces to run as a host account (internal/hostmode). The
# accounts below have fixed ids, which the preflight refuses to share with a
# host account, group or process.

# The base packaging/Dockerfile pins; this image runs it as root.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:aafe993665bf6200db38a02c11a9351e782a84b6a45e7f33b6695638c88e3931

ARG TARGETARCH
ARG VERSION
ARG REVISION
ARG CREATED

LABEL org.opencontainers.image.title="localport agent-host" \
      org.opencontainers.image.description="Localport agent with sessions on the container host" \
      org.opencontainers.image.url="https://localport.io" \
      org.opencontainers.image.documentation="https://localport.io/docs" \
      org.opencontainers.image.source="https://github.com/localport/agent" \
      org.opencontainers.image.vendor="Localport" \
      org.opencontainers.image.authors="Localport <support@localport.io>" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.created="${CREATED}"

# root, the agent account localport (60706), the session account
# localport-session (60707) and the status group localport-status (60708):
# locked passwords, no login shell, no home. The ids are hostmode.ImageIDs;
# internal/hostmode/ids.go explains the choice.
COPY --from=host --chmod=0644 passwd /etc/passwd
COPY --from=host --chmod=0644 group /etc/group

COPY --chmod=0755 localport-linux-${TARGETARCH} /usr/bin/localport
# The launcher and the namespace entry stub: statically linked, no PAM.
COPY --chmod=0755 localport-session_linux_${TARGETARCH}_musl_static /usr/bin/localport-session
# The host-install builds a session runs from the host's mount namespace
# through the host's loader, with the host's PAM (hostmode.HostBuilds).
COPY --chmod=0755 localport-session_linux_${TARGETARCH} /usr/lib/localport/localport-session-glibc
COPY --chmod=0755 localport-session_linux_${TARGETARCH}_musl /usr/lib/localport/localport-session-musl
COPY LICENSE NOTICE THIRD_PARTY_NOTICES /usr/share/doc/localport/

ENV LOCALPORT_HOST_MODE=1
VOLUME ["/etc/localport-device", "/var/lib/localport"]
USER 0:0
ENTRYPOINT ["/usr/bin/localport"]
CMD ["up", "--foreground"]
