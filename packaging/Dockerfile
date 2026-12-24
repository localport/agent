# syntax=docker/dockerfile:1.29.0@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
#
# Official image, built from the verified release binaries.
#
#   docker buildx build --platform linux/amd64,linux/arm64,linux/arm/v7 \
#     -f packaging/Dockerfile dist/
#
# Credentials are stored in /home/nonroot/.localport.

# The release build needs glibc and no other library (packaging/build/check.sh).
FROM gcr.io/distroless/base-nossl-debian13:nonroot@sha256:a6d287ece9070d33e24682f426e24c95f3ee30ca5a5ffc0826d6be87aba0441b

ARG TARGETARCH
ARG VERSION
ARG REVISION
ARG CREATED

LABEL org.opencontainers.image.title="localport" \
      org.opencontainers.image.description="Localport agent: secure tunnels and remote access" \
      org.opencontainers.image.url="https://localport.io" \
      org.opencontainers.image.documentation="https://localport.io/docs" \
      org.opencontainers.image.source="https://github.com/localport/agent" \
      org.opencontainers.image.vendor="Localport" \
      org.opencontainers.image.authors="Localport <support@localport.io>" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.created="${CREATED}"

COPY --chmod=0755 localport-linux-${TARGETARCH} /usr/bin/localport
COPY LICENSE NOTICE THIRD_PARTY_NOTICES /usr/share/doc/localport/

ENV LOCALPORT_HOME=/home/nonroot/.localport
USER nonroot:nonroot
ENTRYPOINT ["/usr/bin/localport"]
