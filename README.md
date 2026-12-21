<p align="center">
  <img src="https://assets.localport.io/logo/logo-dark@2x.png" alt="Localport" width="96" height="96" />
</p>

<h1 align="center">Localport</h1>

<p align="center"><strong>Secure tunnels and remote access by identity.</strong></p>

<p align="center">
  <a href="https://github.com/localport/agent/actions/workflows/ci.yml"><img src="https://github.com/localport/agent/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI" /></a>
  <a href="https://github.com/localport/agent/actions/workflows/codeql.yml"><img src="https://github.com/localport/agent/actions/workflows/codeql.yml/badge.svg?branch=main" alt="CodeQL" /></a>
  <a href="https://github.com/localport/agent/releases"><img src="https://img.shields.io/github/v/release/localport/agent?color=2eb67d" alt="Latest release" /></a>
  <a href="https://github.com/localport/agent/blob/main/go.mod"><img src="https://img.shields.io/github/go-mod/go-version/localport/agent?color=2eb67d" alt="Go version" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/localport/agent?color=2eb67d" alt="License" /></a>
  <a href="https://localport.io/docs"><img src="https://img.shields.io/badge/docs-localport.io-2eb67d" alt="Documentation" /></a>
</p>

Localport publishes services over secure tunnels and gives identity-based remote access to devices. Tunnels serve HTTP, TCP, and TLS at a public address, with automatic HTTPS for HTTP tunnels and access checks such as IP allow lists, passwords, and webhook signature verification. Fleet devices have no public address and are reached by client certificate over mutual TLS. Both work through NAT, CGNAT, and corporate firewalls without port forwarding, router configuration, or a public IP.

An HTTP tunnel can also switch to fanout delivery, which gives a whole team one permanent URL. Each request, such as a webhook, reaches every teammate's agent, and one designated client returns the response.

This repository contains the Localport agent, the client process that runs on the host machine and maintains tunnel connections to the Localport network. The agent is the only component that runs in your environment, and it is released as open source under the Apache License 2.0. The rest of the platform, including the edge network, control plane, and dashboard, is operated by Localport as a managed service.

Accounts and tunnels are managed at [localport.io](https://localport.io).

<p align="center">
  <img src="docs/assets/terminal.svg" alt="The agent running a TCP tunnel that lists its live connections, then an HTTP tunnel that lists each request with its method, path, status and duration" width="600" />
</p>

## Features

- **Protocols.** HTTP, TCP, and TLS tunnels with automatic, browser-trusted HTTPS.
- **Reserved addresses.** Subdomains and reserved ports persist across sessions, keeping public links and webhook URLs stable.
- **Remote access.** A fleet is a group of devices, each enrolled once with its own single-use join token. Each device gets its own address, stays reachable by name behind CGNAT or cellular networks, and serves the ports allowed for it in the dashboard. A fleet has no public endpoint: consumers reach a device with `localport access <device> -L <local>:<remote>` over mutual TLS with a client certificate.
- **Sessions.** Terminal, file, desktop and SSH sessions on fleet devices, encrypted end to end between the client and the device, with optional [session recording](docs/RECORDING.md).
- **Fanout tunnels.** One permanent URL for the whole team. Each inbound HTTP request is delivered to every connected client and a designated client returns the response, so every developer receives the same webhooks without registering an endpoint of their own.
- **Scoped access.** Each certificate names a stable identity. What an identity may reach is managed server-side and changes without reissuing certificates; narrowing a grant or revoking a certificate closes live connections. Bring your own certificate authority if you prefer: only its public chain is stored.
- **Self-renewing credentials.** `localport setup <TOKEN>` redeems a single-use token, generates its private key locally, and renews itself from then on. No certificate file to copy around and no long-lived secret on the machine.
- **Sign in as yourself.** `localport login` prints a short code; approve it in the dashboard in any browser and a short-lived certificate lands on this machine, also over SSH into a jump box. A sign-in lasts hours and does not renew; run `localport login` again. Removing the person from the team ends their access.
- **Pinned team root.** Login prints the team root fingerprint. Compare it with the dashboard team settings, or pass it as `--fingerprint <hex>` or `LOCALPORT_TEAM_FINGERPRINT` (also read by `localport access --audience`) so the sign-in is refused unless the control plane's root matches. Later sign-ins and session certificates must use the pinned root or a rotation it signed.
- **CI with no secret.** In a pipeline the agent exchanges the platform's workload identity (GitHub Actions out of the box) for a short-lived certificate held in memory. Nothing is stored in the repository, the CI secret store, or on the runner.
- **Access control.** IP allow lists on every tunnel. HTTP tunnels can also require a password, required request headers, or a verified webhook signature (GitHub, Stripe, Shopify, Slack, or HMAC-SHA256), checked on every request.
- **Data privacy.** Traffic is never stored, logged or used for training. HTTP tunnels read only what their access checks need: headers, and the body for a webhook signature. Each tunnel is pinned to a chosen region.
- **Cross-platform.** Releases for macOS 13 or later, Linux with kernel 3.2 or later (including 32-bit ARM), and Windows 10 or later, as binaries, apt/dnf/apk packages, and a container image.

## Installation

```sh
# macOS and Linux (Homebrew)
brew install localport/tap/localport

# macOS and Linux (install script)
curl -fsSL https://localport.io/install.sh | sh
```

```powershell
# Windows (PowerShell). Elevated, it runs the Localport installer; otherwise it
# installs localport.exe for the current user.
irm https://localport.io/install.ps1 | iex
```

```sh
# Container image (linux/amd64, linux/arm64, linux/arm/v7)
docker run --rm ghcr.io/localport/agent:latest version
```

On Debian, Ubuntu, RHEL, Rocky Linux, Amazon Linux, Fedora and Alpine, the install script sets up the signed package repository at `pkg.localport.io`, so upgrades come through `apt`, `dnf` or `apk`. Manual repository setup, direct downloads from the [releases page](https://github.com/localport/agent/releases), and platform-specific notes are in the [installation guide](https://localport.io/docs/installation).

Fleet devices run a service with its own accounts and files ([docs/DEVICES.md](docs/DEVICES.md)). Windows runs one `localport.exe` placed in an admin-only directory ([docs/WINDOWS.md](docs/WINDOWS.md)), and container-only hosts have their own image ([docs/CONTAINERS.md](docs/CONTAINERS.md)).

Every release is signed and carries SLSA build provenance and an SBOM. [SECURITY.md](SECURITY.md) shows how to verify one, and [RELEASING.md](RELEASING.md) describes how releases are built and signed.

## Usage

Create a tunnel in the [dashboard](https://dashboard.localport.io) to obtain its token, or create a fleet device to obtain its join command, then run the agent:

```sh
# Publish a local service
localport http 3000 -t <token>

# Enrol this machine as a fleet device with the join token the dashboard shows,
# and install the device service that runs it at boot. It asks for root once
# (sudo, doas, run0 or su; UAC on Windows). Terminal and files sign in as you
# unless --logins names the accounts.
LOCALPORT_JOIN_TOKEN=<join-token> localport up --enable terminal,files

# A device serving another machine, limited to these ports
# (one machine runs at most 64 devices)
localport up <join-token> --host 192.168.1.100 --allow-ports 502,8000-8100

# Take a device offline until you bring it back; it stays offline across restarts
# (with several devices, name one or give --all)
localport down
localport up

# Change what a device allows; the device service reloads to apply it
# (only that device restarts, and its open sessions end)
sudo localport set plc-01 --enable terminal,files,desktop --vnc

# Install the device service again for the enrolled devices, without a join token
localport service install

# Stop and remove the device service; --purge also deletes the devices
localport service uninstall

# Reach that device's ports
localport access plc-01-factory.ap.localport.dev -L 5020:502 -L 8080:80

# Open a shell on a device with the system ssh, or add it to ~/.ssh/config
# so ssh, scp, sftp and rsync reach it by name
localport ssh pi@gw-01-factory.eu.localport.dev
localport ssh-config gw-01-factory.eu.localport.dev >> ~/.ssh/config

# Run several tunnels from one file
localport up --config localport.yaml
```

Commands show a message and its error code (`[AG###]`); [docs/ERRORS.md](docs/ERRORS.md) says what each code means and what to do. `localport --verbose <command>` also prints the network or service cause the message leaves out.

## How it works

- **Single port.** Every agent and consumer connection goes to the edge on 443. The edge routes by SNI and ALPN, so any network that allows HTTPS allows Localport.
- **Firewall traversal.** The agent tries raw TLS first and falls back to WebSocket, which passes deep packet inspection and TLS-intercepting proxies.
- **Multiplexing.** Each tunnel holds one control connection and one HTTP/2 connection carrying a stream per visitor. If the HTTP/2 connection is unavailable, the agent dials back once per visitor.
- **Network changes.** The agent watches interfaces and detects wake from sleep. After either, it probes the edge and reconnects within seconds when the old connection is gone.
- **Remote access.** `localport access` holds one mutual TLS HTTP/2 connection per device and opens a CONNECT stream per forward. The edge checks the certificate and grant before a stream reaches the device.
- **Sessions.** A device that enables `terminal`, `files` or `desktop` holds a second HTTP/2 connection for browser and CLI sessions. Each session is one SSH connection between the client and the agent's own SSH server; the edge relays bytes it cannot read. The agent admits a client only by an SSH user certificate it verifies itself ([docs/SESSIONS.md](docs/SESSIONS.md)).
- **TLS 1.3 everywhere.** Tunnel, consumer, and control-plane connections all require TLS 1.3. Private keys are generated on the machine and never leave it.

## Documentation

- Product guides at [localport.io/docs](https://localport.io/docs): [quick start](https://localport.io/docs/quick-start), [CLI reference](https://localport.io/docs/cli) (commands, flags and environment variables), tunnel guides by protocol ([HTTP](https://localport.io/docs/http-tunnels), [TCP](https://localport.io/docs/tcp-tunnels), TLS) and delivery mode ([fanout](https://localport.io/docs/fanout)), and remote access ([fleets](https://localport.io/docs/fleets), [`localport access`](https://localport.io/docs/remote-access))
- [docs/DEVICES.md](docs/DEVICES.md): the device service, its accounts and files, status, pause, removal, upgrade and uninstall
- [docs/SESSIONS.md](docs/SESSIONS.md): terminal and file sessions, PAM, the session account, root logins
- [docs/SSH.md](docs/SSH.md): the system `ssh` client and port forwarding
- [docs/RECORDING.md](docs/RECORDING.md): session recording
- [docs/WINDOWS.md](docs/WINDOWS.md): placing localport.exe, the Windows service and Windows logins
- [docs/CONTAINERS.md](docs/CONTAINERS.md): container images and join token files
- [docs/ERRORS.md](docs/ERRORS.md): error codes and what to do
- [docs/PROTOCOL.md](docs/PROTOCOL.md): the wire protocol
- [SECURITY.md](SECURITY.md): reporting vulnerabilities, running the agent safely, verifying a release

## Build from source

Requires Go 1.27 or newer.

```sh
git clone https://github.com/localport/agent.git
cd agent
make build
./bin/localport version
```

`make build-all` cross-compiles every release platform into `bin/`.

## Contributing

Issues and pull requests are welcome. For non-trivial changes, open an issue to discuss the approach before submitting. Run `make test`, `make vet`, and `make lint` before opening a pull request.

Tests that need root or a real account:

- `sudo LOCALPORT_TEST_LOGIN=<account> make test-root` runs a real PAM terminal session through the session helper for that account. The account needs `/bin/sh` as its shell, and the `localport` PAM service must be installed: on Linux from `internal/pamservice/templates/`, which `sudo localport up` or `service install` writes on a binary install; on macOS, `sudo LOCALPORT_TEST_SYSTEM_LAYOUT=1 go test -run '^TestRootPAMServices$' ./internal/service` writes both services on a throwaway host.
- On Windows, `LOCALPORT_TEST_LOGIN=<local account> LOCALPORT_TEST_PASSWORD=<its password> go test -run '^TestRootPasswordLogon$' ./internal/sessionhelper/` checks the session helper's password logon against that account.

## Security

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md). Do not open public issues for security reports.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

The agent bundles open-source dependencies under permissive licenses (BSD, ISC, Apache-2.0); their notices are in [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES), regenerated from the module graph by `make notices`.
