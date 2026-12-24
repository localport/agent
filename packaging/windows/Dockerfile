# The packaging check image: the manifest schemas at pinned commits and the
# Debian JSON Schema validator. `make check-packaging` builds and runs it.
FROM debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2

ARG WINGET_CLI_COMMIT=dafe5e7795c6b36e2a8cea86aa9fddec898df795
ARG SCOOP_COMMIT=79669717fe3e53ba642ec073a45bbe53acb77b8e

RUN apt-get update -qq \
	&& DEBIAN_FRONTEND=noninteractive apt-get install -qq -y --no-install-recommends \
		ca-certificates curl \
		python3 python3-yaml python3-jsonschema=4.19.2-6 \
	&& rm -rf /var/lib/apt/lists/*

RUN mkdir -p /schemas/winget \
	&& for f in version installer defaultLocale; do \
		curl -fsSL -o "/schemas/winget/manifest.${f}.1.28.0.json" \
			"https://raw.githubusercontent.com/microsoft/winget-cli/${WINGET_CLI_COMMIT}/schemas/JSON/manifests/v1.28.0/manifest.${f}.1.28.0.json"; \
	done \
	&& curl -fsSL -o /schemas/scoop.json \
		"https://raw.githubusercontent.com/ScoopInstaller/Scoop/${SCOOP_COMMIT}/schema.json"

