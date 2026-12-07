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

This repository contains the Localport agent, the client process that runs on the host machine and maintains tunnel connections to the Localport network. The agent is the only component that runs in your environment, and it is released as open source under the Apache License 2.0. The remainder of the platform, including the edge network, control plane, and dashboard, is operated by Localport as a managed service.

Accounts and tunnels are managed at [localport.io](https://localport.io).

<p align="center">
  <img src="docs/assets/terminal.svg" alt="The agent running a TCP tunnel that lists its live connections, then an HTTP tunnel that lists each request with its method, path, status and duration" width="600" />
</p>

## Features

- **Protocols.** HTTP, TCP, and TLS tunnels with automatic, browser-trusted HTTPS.
- **Reserved addresses.** Subdomains and reserved ports persist across sessions, keeping public links and webhook URLs stable.
- **Remote access.** A fleet is a group of devices, each enrolled once with its own single-use join token. Each device receives its own address, remains reachable by name behind CGNAT or cellular networks, and serves the ports allowed for it in the dashboard. A fleet has no public endpoint. Consumers reach a device with `localport access <device> -L <local>:<remote>` over one mutual TLS connection, presenting a client certificate.
- **Fanout tunnels.** One permanent URL for the whole team. Each inbound HTTP request is delivered to every connected client and a designated client returns the response, so every developer receives the same webhooks without registering an endpoint of their own.
- **Scoped access.** Each certificate names a stable identity. What an identity may reach is managed server-side and can be changed without reissuing certificates, and narrowing a grant or revoking a certificate closes live connections. Bring your own certificate authority if you prefer, since only its public chain is stored.
- **Self-renewing credentials.** `localport setup <TOKEN>` redeems a single-use token, generates its private key locally, and renews itself from then on. No certificate file to copy around and no long-lived secret on the machine.
- **Sign in as yourself.** `localport login` prints a short code, you approve it in the dashboard in any browser, and a short-lived certificate lands on this machine. It works over SSH into a jump box. A sign-in lasts hours and does not renew; run `localport login` again. Login prints the team root fingerprint; compare it with the dashboard team settings, or pass it as `--fingerprint <hex>` (or `LOCALPORT_TEAM_FINGERPRINT`, also read by `localport access --audience`) so the sign-in is refused unless the control plane's root matches. Later sign-ins and session certificates must use the pinned root or a rotation it signed. Removing the person from the team ends their access.
- **CI with no secret.** In a pipeline the agent exchanges the platform's workload identity (GitHub Actions out of the box) for a short-lived certificate held in memory. Nothing is stored in the repository, the CI secret store, or on the runner.
- **Access control.** IP allow lists on every tunnel. HTTP tunnels can also require a password, required request headers, or a verified webhook signature (GitHub, Stripe, Shopify, Slack, or HMAC-SHA256), checked on every request. Fleets are reached by client certificate.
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

On a host that runs only containers, `ghcr.io/localport/agent-host` runs a device whose sessions log in as host accounts under the host's PAM. It needs `--privileged --pid=host --network=host` on rootful Docker, which gives the container root on the host; the agent inside still runs as an unprivileged account (uid 60706). Two processes keep root: the `localport` parent (`up` or `run`), which holds the run lock, enrols a new device and waits for the agent, and the session launcher. The [installation guide](https://localport.io/docs/installation#sessions-on-the-container-host) covers when to use it, the run and compose forms, and the start-up checks (AG173 to AG179 in [docs/ERRORS.md](docs/ERRORS.md)).

A container enrols from `LOCALPORT_JOIN_TOKEN_FILE` (or `LOCALPORT_JOIN_TOKEN`) once, while its config volume holds no device. On Linux and macOS the file must be a regular file without group or other write permission, owned by root or the account running `localport` (any owner on a read-only mount), and every directory above it must be owned by root or that account, without group or other write permission unless it is on a read-only mount. Docker, Podman and Swarm secrets, Kubernetes Secret volumes and systemd credentials pass as mounted; a Compose `file:` secret is a read-only bind of the host file that keeps its owner and mode, so it passes when the host file has no group or other write permission (`chmod 600` it). Anything else is refused with `AG146` naming the rule.

On Debian, Ubuntu, RHEL, Rocky Linux, Amazon Linux, Fedora and Alpine, the install script sets up the signed package repository at `pkg.localport.io`, so upgrades come through `apt`, `dnf` or `apk`.

The session launcher, which fleet device sessions need, runs on musl or glibc 2.28 or later; on 32-bit ARM it needs glibc 2.36 or later. On an older 32-bit ARM glibc the install script installs no launcher and `localport status` says why (`AG192`); tunnels still work. Upgrade to Raspberry Pi OS 12 (bookworm), Debian 12, Ubuntu 24.04 or Yocto Scarthgap (5.0) or later.

Upgrading on Linux and macOS: a package upgrade (deb, rpm, apk, and the OpenWrt apk package for OpenWrt 25.12 and later; OpenWrt 24.10 and older install the static binary) or a rerun of the install script runs `localport service upgrade`, which points the device service at the new binary and restarts only what was running; a stopped service stays stopped. Live sessions end when the agent restarts. A foreground `localport run` or `up --foreground` of the upgraded copy restarts itself on the new release once the new file is complete; a run of another copy keeps its release. After replacing the binary by hand, run `sudo localport service upgrade`. Removing the package removes the device service and keeps the device identity; `apt purge` also deletes what `sudo localport service uninstall --purge` deletes (the device config and credentials in `/etc/localport-device`, the agent state in `/var/lib/localport` and the logs in `/var/log/localport`), and on other systems running that command before removal does it. Containers upgrade by pulling the new image and recreating the container.

Manual repository setup, direct downloads from the [releases page](https://github.com/localport/agent/releases), and platform-specific notes are in the [installation guide](https://localport.io/docs/installation).

Windows:

- The installer, `localport-setup-<version>-windows-amd64.exe` on the releases page, installs `localport.exe` and `localport-session.exe` for every user in `%ProgramFiles%\Localport` (`/D=<dir>` chooses another directory, which must be writable only by SYSTEM and Administrators; without `/D=` an upgrade stays in the earlier install's directory) and adds that directory to the machine `PATH`. It runs silently with `/S`. It enrols no device: run `localport up <join-token>` from an elevated prompt afterwards. An upgrade stops the device services, replaces every installed file together and starts the services again from the installed path. The install is one transaction: if any step fails, or the installer is interrupted, the machine is put back as it was (on the next run, if interrupted) and the installer exits with its code's number (AG081 to AG093; `AG084` exits 84) ([docs/ERRORS.md](docs/ERRORS.md)); it exits 1618 when another Localport installer or uninstaller is running, 1633 on Windows that is not 64-bit and 1603 when it cannot run a step or take its lock (the Windows Installer codes); `/LOG=<file>` writes each step's output to a file. An old `localport.exe` still running (an open tunnel) keeps running; its old file is deleted by the next install or the next restart of Windows.
- Uninstall from Settings, Apps, or with `"%ProgramFiles%\Localport\uninstall.exe" /S`. It removes the device services, the `PATH` entry and the installed files as one transaction, undone if a step fails, and keeps the devices in `%ProgramData%\localport-device`; `/PURGE` deletes them too, as `localport service uninstall --purge` does. The uninstaller then deletes itself and the directory, also when only the purge failed; run in place with `_?=<dir>`, its file is in use, so Windows deletes both at the next restart. Running it again after an interrupted uninstall finishes this cleanup.
- `localport-windows-amd64.zip` (both executables and the notices) is the package winget's portable install and Scoop use. Those copies run tunnels and `localport access`, but the device service refuses to run from them (`AG013`): the package manager replaces and removes them without stopping the service. Install devices with the installer.
- Code signing: a release signed through SignPath Foundation carries an Authenticode signature on the installer, the uninstaller and both executables, applied by SignPath's service to files this repository's release workflow built, after a maintainer approves the release; the service receives only the release files. An unsigned release's Windows files are verified through the signed `checksums.txt`; SmartScreen shows "Windows protected your PC" (More info, Run anyway), and Smart App Control on Windows 11 may block them: use the install script without elevation.

Every release is signed and carries SLSA build provenance and an SBOM. [SECURITY.md](SECURITY.md) shows how to verify one, and [RELEASING.md](RELEASING.md) describes how releases are built and signed.

## Usage

Create a tunnel in the [dashboard](https://dashboard.localport.io) to obtain its token, or create a fleet device to obtain its join command, then run the agent:

```sh
# Publish a local service
localport http 3000 -t <token>

# Enrol this machine as a fleet device with the join token the dashboard shows,
# and install the device service that runs it at boot. Terminal and files sign
# in as the user who ran sudo unless --logins names the accounts.
sudo localport up <join-token> --enable terminal,files

# A device serving another machine, limited to these ports
# (one machine runs at most 64 devices)
sudo localport up <join-token> --host 192.168.1.100 --allow-ports 502,8000-8100

# Take a device offline until you bring it back; it stays offline across restarts
# (with several devices, name one or give --all)
sudo localport down
sudo localport up

# Change what a device allows; the device service reloads to apply it
# (only that device restarts, and its open sessions end)
sudo localport set plc-01 --enable terminal,files,desktop --vnc

# Install the device service again for the enrolled devices, without a join token
sudo localport service install

# Stop and remove the device service (--purge also deletes the config, device credentials and agent state, such as the recording spool)
sudo localport service uninstall

# Reach that device's ports
localport access plc-01-factory.ap.localport.dev -L 5020:502 -L 8080:80

# Open a shell on a device with the system ssh, or add it to ~/.ssh/config
# so ssh, scp, sftp and rsync reach it by name
localport ssh pi@gw-01-factory.eu.localport.dev
localport ssh-config gw-01-factory.eu.localport.dev >> ~/.ssh/config

# Run several tunnels from one file
localport up --config localport.yaml
```

Device service:

- As root (an elevated Administrator on Windows), `up <join-token>` installs and starts the device service: on Linux the systemd unit `localport-device.service` (the deb and rpm packages ship it and the launcher's units in `/usr/lib/systemd/system`; a binary install writes them to `/usr/local/lib/systemd/system`, or `/etc/systemd/system` when `/usr/local` is read-only; `systemctl mask`, `edit` and `revert` work on them outside that fallback, and a package and a binary install never own the service together, `AG181`), or the OpenRC or OpenWrt procd service `localport-device`; on macOS the launchd daemon `io.localport.device`; on Windows the service `localport-device`. It runs `localport run --service`, which serves every device in the machine-wide local config. `--foreground` runs the devices in the terminal instead: every device in the machine-wide config, on Linux and macOS through `run --system` as the agent account (`--no-mux` is not available there); without root the device always runs in the foreground.
- On Linux and macOS the agent runs as a system account, `localport` on Linux and `_localport` on macOS, with a group of the same name; `up` and `service install` create both, together with the session account `localport-session` (`_localport-session`) in the same shape with its own group, and the status-reader group `localport-status` (`_localport-status`) (the Linux packages and the OpenWrt package create them too). On Linux an existing `localport` account is used only in the shape those tools create: a locked password, a `nologin` or `false` shell, primary group `localport`, a system user id (up to `SYS_UID_MAX` of `/etc/login.defs` where that file exists), a home it cannot write and no membership in `root`, `wheel`, `sudo`, `admin`, `adm`, `shadow`, `disk`, `docker`, `lxd`, `systemd-journal`, `libvirt` or `incus-admin`; any other is refused with `AG147`, never changed. On macOS the account has the shape of Apple's own daemon accounts such as `_www`: hidden, user id in 450-499 (a group it creates also gets an id there; an existing `_localport` group keeps its id), no password, no authentication authority, shell `/usr/bin/false`, home `/var/empty`, and no membership in `admin`, `wheel` or `staff`, so it cannot log in or list users' home directories. An existing `_localport` in any other shape is refused with `AG147`, never changed; a missing one is recreated by `sudo localport service install`, with the user id that owns the agent state directory when it lies in 450-499 and no other account holds it (`AG137` in `docs/ERRORS.md` gives the full rule). The systemd unit adds `NoNewPrivileges`, an empty capability set, `ProtectSystem=strict` with write access only to `run.lock` and the agent state directory, `ProtectHome`, `PrivateTmp`, `PrivateDevices` and a system call filter. A root session launcher, `localport-session` (systemd `localport-session.socket`, launchd `io.localport.session` running `/Library/Application Support/Localport/Localport.app`, OpenRC and procd `localport-session`), starts each terminal session; the agent reaches it over `/run/localport/session.sock` (`/var/run/localport/session.sock` on macOS), which only the agent group can open.
- On Windows the service runs as the virtual account `NT SERVICE\localport-device`, whose token holds only `SeChangeNotifyPrivilege`. A second service, `localport-session`, runs as LocalSystem with only the privileges a logon needs and starts each terminal session; the agent reaches it over the pipe `\\.\pipe\ProtectedPrefix\Administrators\Localport\session`, which only SYSTEM and Administrators can create and only the agent can open. A session logs the login on without a password (S4U), loads its profile and runs `cmd.exe`; a command runs as `cmd.exe /c "<command>"`. Logins are `user` (a local account), `DOMAIN\user` or `user@domain`; an S4U session has no network credentials, so it cannot reach file shares as the user. Logins listed with `--password-logins` (Entra ID accounts, which S4U cannot log on) are asked for their Windows password at each session instead; the agent holds it for that session only. `agent.yaml` belongs to Administrators and the service can only read it; `identity\` holds the credentials and `state\` the recording spool, desktop key pins and session locks.
- Files on Linux and macOS: the device directory (`/etc/localport-device`, `/Library/Application Support/localport-device`) is owned by root with the agent group, mode 0750; `agent.yaml` is root and the agent group, 0640, and only root changes it; the agent group holds only the agent account; `identity/` (device keys, certificates, key sets) is owned by root with mode 0700, and the agent account cannot open it: the session launcher holds the keys and signs for the agent, and root commands (`up <join-token>`, `identity`, `down`, `status`, `service uninstall --purge`) read and write it in process. `up` and `service install` create `identity/` and refuse one owned by another account, a link, or a non-empty one that group or others may write. The agent state directory (the recording spool `recordings/`, desktop key pins, session locks) belongs to the agent account with mode 0700: `/var/lib/localport` on Linux with systemd or OpenRC, `/etc/localport-device/state` on OpenWrt, `/Library/Application Support/localport-device/state` on macOS. `up` and `service install` create it and refuse one owned by another account, open to others, or a link. A root foreground `run` and the desktop pin reset of `set` run as the agent account.
- `localport status` shows the service state and, on Linux and macOS, whether the agent account is safe to run as (`AG137` missing, `AG147` unsafe; on Linux only root reads `/etc/shadow`, so another account sees every rule checked but the password; root runs all of `status` itself); root also sees the devices, each with its settings and state (running, connecting, paused, disconnected by an admin, waiting on a refusal the control plane lifts, stopped after a refusal, removed, or being removed: its open sessions are ending), whether sessions use PAM, and on macOS whether the launcher has Full Disk Access, each with the time the launcher last checked it (at its start, every minute, and on macOS when Full Disk Access changes), and each device's key fingerprint; members of the status group (`localport-status`, `_localport-status` on macOS; add a reader with `sudo usermod -aG localport-status <user>`, or `sudo dseditgroup -o edit -a <user> -t user _localport-status` on macOS) see each device's state only. Live states come from the status endpoint of the root session launcher (`/run/localport/status.sock`, `/var/run/localport/status.sock` on macOS, root and the status group, mode 0660; `\\.\pipe\ProtectedPrefix\Administrators\Localport\device-status` on Windows, SYSTEM, elevated Administrators and the device service), to which the device service publishes. A root foreground run (`up --foreground`, root `run`; an elevated Administrator's on Windows) publishes there too, or serves the endpoint itself until it ends: on Linux and macOS its own launcher does when no device service is installed, on Windows the run does when the device service is not serving the pipe; so `status` shows its devices either way. The client refuses an endpoint root does not own, and tells any other account it may not read the states. With the service stopped, `status` shows the config's states. A launcher whose service units lack the status socket still serves sessions and logs that `sudo localport service install` restores it.
- `sudo localport down [<device> | --all]` sets `paused: true` on the device in `agent.yaml` and makes the process serving the devices reload, which stops its tunnel; the device stays offline across restarts. `sudo localport up [<device> | --all]` clears it, retries a device the agent stopped after a refusal, and makes that process reload, starting the service when it is stopped and no foreground run serves the devices. With one device enrolled neither needs a name; with several, a terminal asks which, and anything else gets the exact commands to run. Both then wait up to 10 s for the new state to be reported.
- The device service keeps running with no device to serve and waits for a reload or a stop. A device refused with a code the control plane lifts on its own (disconnected by an admin, a plan or billing limit, a blocked IP) keeps retrying: each wait is the edge's `retry_after` (60 s) plus a random part below a backoff that starts at 30 s and doubles up to 5 minutes. A device removed in the dashboard or enrolled again elsewhere (`SE018`, `SE041`) stops and shows as removed; it keeps its credential and recordings and retries its registration every 5 minutes, doubling up to 1 hour, until one succeeds; `up <join-token>` enrols it again and `identity remove` deletes it. Any other refusal stops the device until `up`, a reload or a restart.
- One process serves the devices of a config. A second privileged `run` or `up --foreground` is refused when the first still holds the devices after a second, naming the device service when it is installed, and so is a second unprivileged `run` or `up` of the same user config. `localport identity remove` of a device marks its entry `removing: true` in `agent.yaml` and, as root, makes the process serving the devices reload, which ends its sessions and deletes its state; it then deletes the credential and drops the entry. Until then the device is not served, `up <device>`, `down` and `set` refuse it (`AG196`), and running the command again finishes the removal; enrolling the same device again with `up <join-token>` cancels the removal and keeps the new enrolment (`AG197`); for a user device it refuses while a `localport run` of that config is running. A privileged `run` or `up --foreground` serves a control endpoint through which `up`, `down` and `set` make it reload, as the service manager makes the service reload: `/run/localport/control.sock` (`/var/run/localport/control.sock` on macOS), root only with mode 0600, or `\\.\pipe\ProtectedPrefix\Administrators\Localport\control` on Windows, SYSTEM and elevated Administrators only. The run opens it as soon as it holds the devices, so a change made while `up --foreground` still enrols or waits for approval is saved and applied when the run starts serving. Like the service, such a run keeps going with no device to serve, and `sudo localport up <join-token>` beside it enrols the new device into that run instead of installing the service. While a foreground run serves the devices, a started device service waits and takes them over when that run ends; it does not exit or restart in a loop, and `localport status` shows it as waiting. Deleting `run.lock` does not let a second process serve the devices: on Linux and macOS the lock is held on the device config directory, and on Windows `run.lock` cannot be deleted while it is held.
- The service manager starts the `localport` and `localport-session` binaries as root (`localport-session` keeps root; `localport` runs as the account on Linux and macOS), so only root (SYSTEM, Administrators or TrustedInstaller on Windows) may be able to replace them. Install it with the install script as root (`/usr/local/bin`, or `/opt/localport/bin` when `/usr/local/bin` is not root-owned or is read-only) or, on Windows, the installer (`%ProgramFiles%\Localport`), and call it by that absolute path, such as `sudo /usr/local/bin/localport up <join-token>`. A Homebrew, Scoop, winget portable or user-profile install cannot run the device service. Every privileged `run` repeats this check at start, so a service whose binary changed owner keeps restarting with the reason in its log. On macOS the launcher ships as `Localport.app` (the release's `localport-session-darwin-<arch>.tar.gz`), which the install script places beside `localport`; `up` and `service install` copy it to `/Library/Application Support/Localport`, root-owned, verify its code signature (identifier `io.localport.session`, and in a release build the Localport signing certificate; `AG014` otherwise), then swap it in whole, and `service uninstall` removes it.
- Before spending the join token, `up` refuses a service definition under the service's name that it did not write (systemd drop-ins are accepted and listed), another process serving the devices, a binary that fails the check above, and on macOS a `Localport.app` beside it that is missing or not signed by Localport. A privileged foreground run serving the devices is not refused: `up <join-token>` asks it whether it serves, a request that changes nothing in it, then enrols into it and makes it reload, and installs no service, so these service checks do not apply.
- When the install fails after enrolment, `sudo localport service install` installs the service without a new join token.
- `service uninstall` stops and removes the service and the session launcher, and keeps the devices and the recording spool. On systemd it keeps an administrator's masks and `systemctl edit` files, and a package's unit files stay for the package manager; it lists each kept `edit --full` copy and drop-in, which systemd still loads, with the remedy: delete it and run `systemctl daemon-reload`. `--purge` also deletes `agent.yaml`, the device credentials under `identity/` and everything in the agent state directory (recording spool, desktop key pins); machine credentials from `setup` stay. On Linux and macOS, when `identity/` is then empty, it, the agent state directory and `/var/log/localport` are removed too; the agent account and group always stay, and `--purge` prints the commands that remove them. On Windows, while a tool holds a deleted service open, install and purge refuse with `AG044` until that tool closes or Windows restarts.
- Logs: the systemd journal, the OpenWrt system log, and the Event Log sources `localport-device` and `localport-session` on Windows. A Windows service that crashes leaves the Go runtime's report in `%ProgramData%\localport-device\crash\device` or `crash\launcher` (Administrators can read both; the device service can reach only its own); its next start renames it to `<UTC time>.crash`, keeps the five newest and writes an Event Log error naming the file, without the report's text. `service uninstall --purge` deletes both directories. Under launchd and OpenRC the agent writes `/var/log/localport/device.log` and the launcher `/var/log/localport-session.log`, each rotated by the process itself.

Terminal sessions (Linux and macOS):

- The agent hands each terminal session to the root launcher, which checks the request against the root-owned `agent.yaml` (the device must enable the terminal and list the login) and starts a helper, `localport-session helper`, for it. The helper runs the PAM service `localport` (`/etc/pam.d/localport`, installed by the Linux packages; on a Linux binary install `sudo localport up`, `service install`, `service upgrade` and `sudo localport run` write it for the distribution and update it only while unedited, keeping an edited file beside a `.new`; on macOS the same commands write it when it is missing or differs, and macOS then asks once, even under `sudo`, to let the terminal app administer the computer). Without the service the launcher refuses the session (`pam_service_missing`, AG185) rather than let PAM fall back to its `other` service. The service runs account checks, credentials and the session, so `pam_systemd`, `pam_selinux`, `pam_loginuid` and `pam_limits` apply. It takes the account and its groups from the system's account database, the environment from PAM and `/etc/login.defs`, writes utmp and wtmp, opens the pseudo-terminal and starts the login's shell.
- The Linux launcher loads `libpam.so.0` at start, so the same build uses PAM wherever the host has it. On hosts without PAM (Alpine without linux-pam, OpenWrt, Yocto without PAM) the helper applies the checks sshd applies without PAM: `/etc/nologin` is absent (it refuses every account but root), and the account exists, is not locked (`!` in the shadow file) or expired (on or past its expiry day), and has an existing, executable shell. `localport status` and the dashboard show "no PAM".
- Where no usable login exists, `session_account: true` in a device's `agent.yaml` entry runs its terminal, files and forwarding sessions as the session account (`localport-session`, `_localport-session` on macOS). The account has the agent account's shape (locked password, nologin shell). It owns nothing and is in no group but its own and those every account has (on macOS the implicit `everyone` and `localaccounts` and the groups nesting them), so it reaches neither the device keys, the launcher nor the run lock. Its sessions run `/bin/sh` and, where PAM is present, the PAM account and session stacks. On macOS the PAM service is `localport-session-account`, which `up` and `service install` write beside `localport`; its account stage skips only the login-shell check, as Apple's `su` does. `/etc/nologin` refuses these sessions on every build. It has no home: its file sessions start at `/` and reach only what every account may; `--files-root` confines them. The dashboard shows the setting. Windows refuses it (`AG020`), and no device may name the agent or session account as a login. The launcher checks the account's shape again at each session, and refuses the session when the account has changed since, for example when it was added to another group (`AG147`).
- A session refuses a root login (uid 0; on Windows a login whose token holds BUILTIN\Administrators, enabled or deny-only) with `root_login_not_allowed` unless the device sets `--allow-root-login` (`allow_root_login: true` in `agent.yaml`). `--logins root` without it is refused (`AG182`). `localport status` and the dashboard show the setting.
- An agent running as a user (`up --foreground` or `run` without root) serves terminal, command and file sessions only as its own user, and only to the device's owner: the person whose join token enrolled it. A certificate issued to anyone else is refused (`not_owner` in the agent's log). Every certificate is refused when the device certificate names no owner (`no_owner`): the owner had left the team by enrolment or by the last renewal. Enrol again with a join token of your own. Desktop sessions are not limited to the owner. The agent starts each session as `localport __session helper`, its own binary in a hidden mode, without PAM, utmp or a change of identity. Port forwarding needs the root launcher.
- `exit` reports the shell's status.
- A session ends with SIGHUP to its shell and its terminal; 5 s later the helper sends SIGKILL to the session. The helper is the shell's parent and does not reap it before then, so the shell's pid cannot be reused for that signal. The terminal's session leader, when it is not the shell, is held from the end decision: by pidfd on Linux, and on macOS by a kqueue exit watch, signalled only while the watch reports it alive. On Linux without pidfd (before 5.3) it gets no SIGKILL; the kernel's hangup SIGHUP still reaches it. A reconnect of the session mux, like the agent stopping, ends every session; a session also ends when its device's settings change (`config_changed`), when the helper fails (`helper_failed`), or when the launcher cannot be reached (`launcher_unavailable`).
- Sessions are children of the launcher, whose stop or restart leaves them running (systemd `KillMode=process`; OpenWrt procd ends them when the launcher is stopped, not when it restarts in place). A process started in a session that ignores SIGHUP survives in its logind session scope (with `pam_systemd`).
- On macOS, Full Disk Access for the launcher is opt-in, granted to **Localport** in System Settings or by a configuration profile (`Identifier` `io.localport.session`, `IdentifierType` `bundleID`, `CodeRequirement` from `codesign -dr -` of the installed app). The grant is keyed to the bundle identifier and the release signing certificate, so it survives upgrades. Without it no session raises a privacy dialog on the Mac: files sessions stay in `files_root` or the login's home and never open the folders macOS protects, and a shell starts as its own responsible process. A session started with the grant ends when the grant is removed. [docs/PROTOCOL.md](docs/PROTOCOL.md) gives the rules.
- `sudo localport service install`, `service upgrade`, `service uninstall`, a `sudo localport up` that installs the service (not `--foreground`), and the root commands that make the service reload (`down`, `up` without a join token, `set`, `identity remove`) run from a terminal session ignore SIGHUP and SIGPIPE, so ending the session they restart, stop or reload does not stop them halfway, and they write their outcome to the system log under the tag `localport`. The `up` record names only the command and whether it completed or failed, never the join token. Runs without root write no record, and a host with no system log daemon listening gets none.

SSH clients:

- `localport ssh-config <device-host>...` prints an `ssh_config` block per device: ssh runs `localport ssh-cert` while it reads the config, which mints a 5-minute certificate for a per-device client key when the stored one has under a minute left, and `localport ssh-proxy` carries the connection to the device's edge. `localport ssh [login@]<device-host>` does the same in one command and runs the system `ssh`.
- The client key, certificate and edge URL live under `<state root>/ssh/<credential>/`, one set per device and login (`<login>@<device-host>`), so two logins never replace each other's certificate, and the device host keys in that credential's `known_hosts` beside them, which each mint rewrites from the control plane's answer; ssh accepts exactly that key (`StrictHostKeyChecking yes`).
- A login with a shell character (``' ` " ; & < > | ( ) { } $``) or a leading `-` is refused, and so are `\\` and a trailing `\`. On Windows `\`, `*` and `?` are refused, so a domain account is named in its UPN form: `localport ssh alice@corp.example@<device-host>`. With an OpenSSH client older than 9.6 on `PATH`, `ssh-config` warns that ssh passes command-line user and host names to these commands unfiltered (CVE-2023-51385).
- The device's SSH server serves shells, commands, `sftp` (and so `scp` and `rsync`) and `LANG`/`LC_*` environment variables. Agent forwarding and X11 are refused. OpenSSH 9.9 or later negotiates post-quantum key exchange; older clients use `curve25519-sha256`.
- Port forwarding (`ssh -L`, `-W`, `-R`, and the forwards VS Code Remote SSH opens) needs `forwarding` enabled on the device (`--enable terminal,forwarding`; it requires `terminal` and is refused with `--host`) and a grant that permits the direction (local or remote) for the person or machine. Local forwards may reach any destination the login can except link-local and cloud metadata addresses; `--permit-open` (`permit_open` in `agent.yaml`: `host:port`, `CIDR:lo-hi`, `*:port`, `*:*`) limits them to its entries, checked on every resolved address, and a refused destination answers `administratively prohibited`. Remote forwards listen on the device's loopback only. Unix-socket forwards work on Linux and macOS; Windows serves TCP forwards only. Every dial and listen runs as the login, in one helper process per SSH connection. A connection holds at most 32 open forwards and 8 remote listeners, and a device at most 64 open forwards across its connections. A recorded connection records each forward's open and close (address, result, byte counts), never the forwarded data.

Session recording (terminal, SSH and file sessions, set by the team's recording policy):

- A recorded session's certificate names the policy; each shell, command or file session on a connection is its own recording. Commands and file operations (read, write, rename, remove and the rest, with paths and byte counts) are recorded as file activity events beside the output. A recorded shell or command first prints `localport: this session is recorded`.
- The agent encrypts the recording on the device under a key of its own, wrapped to the team's recording key, and uploads it in segments over the session mux. It never holds the team's private key, so it cannot decrypt other recordings. It clears its copy of a recording's key when the recording ends; copies inside the cipher and the Go runtime stay in process memory until the runtime reuses it.
- `best_effort`: the session starts at once. When the agent cannot deliver or store the recording, recording stops, the recording is marked incomplete, and the session continues.
- `strict`: the agent opens the recording before the shell, command or file session starts, and refuses it with the retryable `recording_unavailable` when it cannot; other sessions on the connection are unaffected. One whose recording can no longer be kept ends with `recording_failed`.
- A segment not acknowledged within 5 s, or produced while the agent is offline, is kept in the spool `recordings/` in the agent state directory (the one above for the device service, `$LOCALPORT_HOME/state` or `~/.localport/state` for a manual run as a user) until it is uploaded. The spool holds at most 32 MiB in total and stops taking writes when its filesystem has under 64 MiB free. An agent restart resumes the uploads; an entry older than 24 h, or of a device the local config does not serve, is deleted.

The machine-wide config directory (`/etc/localport-device`, `/Library/Application Support/localport-device` or `%ProgramData%\localport-device`) holds `agent.yaml` and under `identity/` each device's private key. Keep it out of backups and configuration management. The agent state directory holds the recording spool and desktop key pins, and no keys.

Security notes:

- `--allow-ports` is the only port limit enforced on the device. Without it the agent serves any port the dashboard allows on that host. Plain mode (`--noui` or no TTY) logs a warning at startup and the TUI shows `Limit  none` in the device header.
- `localport access -L` listens on 127.0.0.1, so any local user can use the forward with your identity, as with `ssh -L`. Avoid `--local-addr 0.0.0.0` on shared hosts. Use a `0600` Unix socket instead, `-L unix:/run/user/1000/plc.sock:502` (not on Windows).
- `${VAR}` in a config file is expanded from the environment before parsing, so a config can send any environment variable to Localport. Only run trusted config files.

Complete command, flag, configuration, and protocol documentation is maintained on the documentation site:

- [Quick start](https://localport.io/docs/quick-start): first-tunnel walkthrough
- [CLI reference](https://localport.io/docs/cli): commands, flags, and environment variables
- Tunnel guides, by protocol ([HTTP](https://localport.io/docs/http-tunnels), [TCP](https://localport.io/docs/tcp-tunnels), TLS) and delivery mode ([fanout](https://localport.io/docs/fanout))
- Remote access guides ([fleets](https://localport.io/docs/fleets), [`localport access`](https://localport.io/docs/remote-access))

## Build from source

Requires Go 1.27 or newer.

```sh
git clone https://github.com/localport/agent.git
cd agent
make build
./bin/localport version
```

`make build-all` cross-compiles every release platform into `bin/`.

## Documentation

- Product and guides: [localport.io/docs](https://localport.io/docs)
- Wire protocol: [docs/PROTOCOL.md](docs/PROTOCOL.md)
- Error codes (`[AG###]`) and what to do: [docs/ERRORS.md](docs/ERRORS.md). Commands show a message and its codes; `localport --verbose <command>` also prints the network or service cause they leave out.

## How it works

- **Single port.** Every agent and consumer connection goes to the edge on 443. The edge routes by SNI and ALPN, so any network that allows HTTPS allows Localport.
- **Firewall traversal.** The agent tries raw TLS first and falls back to WebSocket, which passes deep packet inspection and TLS-intercepting proxies.
- **Multiplexing.** Each tunnel holds one control connection and one HTTP/2 connection carrying a stream per visitor. If the HTTP/2 connection is unavailable, the agent dials back once per visitor.
- **Network changes.** The agent watches interfaces and detects wake from sleep. After either, it probes the edge and reconnects within seconds when the old connection is gone.
- **Remote access.** `localport access` holds one mutual TLS HTTP/2 connection per device and opens a CONNECT stream per forward. The edge checks the certificate and grant before a stream reaches the device.
- **Sessions.** A device that enables `terminal`, `files` or `desktop` holds a second HTTP/2 connection for browser and CLI sessions. Each session is one SSH connection, end to end between the client and the agent's own SSH server (the edge relays bytes it cannot read; the device key is the host key). The agent admits a client only by an SSH user certificate it verifies itself (signed by a session CA key it pins, valid, for this device, for the serial the edge admitted) and applies its local `enable` and `logins`. At most 8 connections run at once; one idle for its certificate's idle timeout (the fleet's idle setting) is closed. A `terminal` connection is one login shell for the certificate's login (see Terminal sessions above); an `ssh` connection also runs commands (`exec`). A `vnc` connection carries one channel that the agent relays to the device's configured VNC target (`--vnc`), whatever address the client names; it runs no login and is never recorded.
- **TLS 1.3 everywhere.** Tunnel, consumer, and control-plane connections all require TLS 1.3. Private keys are generated on the machine and never leave it.

## Contributing

Issues and pull requests are welcome. For non-trivial changes, open an issue to discuss the approach before submitting. Run `make test`, `make vet`, and `make lint` before opening a pull request. `sudo LOCALPORT_TEST_LOGIN=<account> make test-root` runs the tests that need root: a real PAM terminal session started by the session helper for that test account, which needs `/bin/sh` as its shell and the `localport` PAM service file installed (`internal/pamservice/templates/`). On Windows, `LOCALPORT_TEST_LOGIN=<local account> LOCALPORT_TEST_PASSWORD=<its password> go test -run '^TestRootPasswordLogon$' ./internal/sessionhelper/` checks the session helper's password logon against that account.

## Security

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md). Do not open public issues for security reports.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

The agent bundles open-source dependencies under permissive licenses (BSD, ISC,
Apache-2.0); their notices are reproduced in
[THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES), regenerated from the module graph by
`make notices`.
