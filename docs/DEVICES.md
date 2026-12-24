# Devices

A device is a machine enrolled in a fleet with a single-use join token. This page covers the device service, its accounts and files, and the commands that manage devices. [SESSIONS.md](SESSIONS.md) covers terminal and file sessions, and [WINDOWS.md](WINDOWS.md) what differs on Windows.

## Device service

`localport up <join-token>` enrols the device, then installs and starts the device service, as root (an elevated Administrator on Windows). Run without it, `up` asks for it once ([Elevation](#elevation)):

| Platform | Service |
|---|---|
| Linux, systemd | unit `localport-device.service` |
| Linux, OpenRC or OpenWrt procd | service `localport-device` |
| macOS | launchd daemon `io.localport.device` |
| Windows | service `localport-device` |

The service runs `localport run --service`, which serves every device in the machine-wide config. When the install fails after enrolment, `sudo localport service install` installs the service without a new join token.

`--foreground` runs the devices in the terminal instead: as root every device in the machine-wide config, on Linux and macOS through `run --system` as the agent account (`--no-mux` is not available there); without root the devices of your own config, as you.

The service keeps running with no device to serve and waits for a reload or a stop.

### Elevation

Run without root (an elevated Administrator on Windows), `up <join-token>`, `up [<device> | --all]`, `down` and `service install|upgrade|uninstall` check their flags, print one line saying why they need it, and start the same command again as root. `up --foreground`, `up --config`, `run`, `set`, `identity` and `setup` never elevate.

| Platform | Asks through | Join token |
|---|---|---|
| Linux | `sudo`, else `doas`, else `run0`, else `su` when stdin and stdout are a terminal | over a socket in a 0700 directory of yours under the temporary directory |
| macOS | `sudo` | the same |
| Windows | UAC; the elevated copy runs in a hidden window and its output appears in your terminal | over a named pipe only you and Administrators can open |

The first tool found is used; when it refuses, nothing else is tried. The elevated program is the file you started, by its resolved path. Without a terminal (on Windows, without an interactive desktop) or any of those tools, the command stops before anything runs (`AG198`, exit status 77): run it as root, from an elevated prompt, or with `up --foreground`.

The join token never reaches the elevated command's arguments, environment or disk, or the sudo log. The elevated `up` asks for it over the channel only after every check passed and the binary is installed, right before it spends it, and `localport` sends it only to a peer the kernel reports as root (on Windows, the exact process UAC started). The elevated side accepts only a channel owned by the starting account, with the same account as its peer. A token given on the command line is visible to other local users until it is spent; `LOCALPORT_JOIN_TOKEN=<token> localport up` is not. `up` treats a token in `LOCALPORT_JOIN_TOKEN`, or in the file `LOCALPORT_JOIN_TOKEN_FILE` names, as it treats the argument. Only `up --foreground` leaves it unused while the machine holds a device.

`Ctrl-C` before the token is sent cancels without spending it (exit status 130); after, the elevated command finishes on its own as a root `up` does. On Windows a command without a token (`down`, `service`) also finishes once it is approved. Terminal and files sessions of a device `up` enrols default to the account running `localport`, as the kernel reports it, never root, `$SUDO_USER` or the Administrator approving the prompt. On Windows `localport` sends its login, accepted only when that account owns the pipe. With several devices and none named, `up` and `down` ask which on Linux and macOS; on Windows they list the exact commands (`AG150`).

### systemd units

The deb and rpm packages ship the device and launcher units in `/usr/lib/systemd/system`. A binary install writes them to `/usr/local/lib/systemd/system`, or `/etc/systemd/system` when `/usr/local` is read-only. `systemctl mask`, `edit` and `revert` work on them outside that fallback. A package and a binary install never own the service together (`AG181`).

The device unit sets `NoNewPrivileges`, an empty capability set, `ProtectSystem=strict` with write access only to `run.lock` and the agent state directory, `ProtectHome`, `PrivateTmp`, `PrivateDevices` and a system call filter.

### Session launcher

A root session launcher starts each terminal session. It is the same `localport` binary, run by the service manager as `localport __launcher`:

| Platform | Launcher |
|---|---|
| systemd | `localport-session.socket` and `localport-session.service` |
| macOS | launchd `io.localport.session`, running `/Library/Application Support/Localport/Localport.app` |
| OpenRC, procd | `localport-session` |

The agent reaches it over `/run/localport/session.sock` (`/var/run/localport/session.sock` on macOS), which only the agent group can open.

Each Linux release has two builds per architecture: `localport-linux-<arch>` for glibc 2.17 or later and `localport-linux-<arch>-musl` for musl (Alpine, OpenWrt). A glibc build on a musl system fails to start with the shell's "not found", as its loader is missing; use the musl build there. Both load libpam when the host has it and run without it otherwise.

## Where the binary lives

The service manager runs `localport` as root for the launcher and as the agent account for the agent (on Windows as `NT SERVICE\localport-device`), from its installed path, so only root (SYSTEM, Administrators or TrustedInstaller on Windows) may be able to replace it.

`up` and `service install` see to that. They can run from any copy, a download or a Homebrew, Scoop or winget install included, and the service then runs:

| Case | Binary |
|---|---|
| a deb, rpm, apk or opkg package is installed | the package's `/usr/bin/localport`, which localport never writes |
| Linux | a copy in `/usr/local/bin`, or in `/opt/bin` when `/usr/local/bin` is read-only or not root's alone |
| macOS | a copy in `/usr/local/bin`, or in `/Library/Application Support/Localport/bin` when `/usr/local/bin` is read-only or not root's alone, as with Homebrew on Intel |
| Windows | a copy in `%ProgramFiles%\Localport` |

A root-only `localport` you put in one of those Linux or macOS directories is used where it is when you run it, and upgraded there when you run a newer copy; in a read-only directory it has to be upgraded by hand. With no safe directory `up` refuses (`AG203`).

The copy's path, release and SHA-256 are recorded in `install.json` in `/var/lib/localport-install` (`/etc/localport-install` on OpenWrt, `/Library/Application Support/Localport` on macOS), which every user can read and only root can write. `intent.json` in the same directory records that `up` or `service install` asked for the device service, so `service upgrade` brings the service back after a failed install, also for a binary used in place. `service uninstall` removes both.

Every privileged `run` repeats this check at start, so a service whose binary changed owner keeps restarting with the reason in its log.

On macOS the launcher runs from `Localport.app`, which is embedded in the release `localport`. `up` and `service install` write it to `/Library/Application Support/Localport`, root-owned, verify its code signature (identifier `io.localport.session`, and in a release build the Localport signing certificate; `AG014` otherwise), then swap it in whole. They also write a copy to `/Applications`, the one to choose when granting Full Disk Access; nothing runs from it, an app or file of another origin with that name is left alone with a warning, and the service works without it. `service uninstall` removes both. A root foreground run writes its own copy beside that path and removes it when the run ends. Full Disk Access is keyed to the app's signature, so a grant survives upgrades.

Before spending the join token, `up` refuses:

- a service definition under the service's name that it did not write (systemd drop-ins are accepted and listed);
- another process serving the devices;
- an installed copy that is newer (`AG201`), or the same release with other content (`AG202`);
- on macOS, a build without a `Localport.app` signed by Localport.

A privileged foreground run serving the devices is not refused. `up <join-token>` asks it whether it serves, a request that changes nothing in it, then enrols into it, makes it reload and installs no service, so the service checks do not apply.

## Accounts (Linux and macOS)

| Account and group | Linux | macOS |
|---|---|---|
| Agent | `localport` | `_localport` |
| Session account | `localport-session` | `_localport-session` |
| Status readers (group only) | `localport-status` | `_localport-status` |

`up` and `service install` create them; the Linux packages and the OpenWrt package do too.

On Linux an existing `localport` account is used only in the shape these tools create:

- a locked password and a `nologin` or `false` shell;
- primary group `localport`;
- a system user id (up to `SYS_UID_MAX` of `/etc/login.defs` where that file exists);
- a home it cannot write;
- no membership in `root`, `wheel`, `sudo`, `admin`, `adm`, `shadow`, `disk`, `docker`, `lxd`, `systemd-journal`, `libvirt` or `incus-admin`.

On macOS the account has the shape of Apple's own daemon accounts such as `_www`: hidden, a user id in 450-499, no password, no authentication authority, shell `/usr/bin/false`, home `/var/empty`, and no membership in `admin`, `wheel` or `staff`, so it cannot log in or list users' home directories. A group it creates also gets an id in 450-499; an existing `_localport` group keeps its id.

An existing account in any other shape is refused with `AG147` and never changed. A missing one is recreated by `sudo localport service install`; on macOS it reuses the user id owning the agent state directory when the id is free and in 450-499 (`AG137` in [ERRORS.md](ERRORS.md) gives the full rule).

## Files (Linux and macOS)

The device directory, `/etc/localport-device` or `/Library/Application Support/localport-device`:

- The directory is owned by root with the agent group, mode 0750.
- `agent.yaml` is root and the agent group, mode 0640, and only root changes it. The agent group holds only the agent account.
- `identity/` holds device keys, certificates and key sets. It is owned by root, mode 0700, and the agent account cannot open it: the session launcher holds the keys and signs for the agent. Root commands (`up <join-token>`, `identity`, `down`, `status`, `service uninstall --purge`) read and write it in process. `up` and `service install` create `identity/`. They refuse an existing one owned by another account, a link, or a non-empty directory writable by group or others.

Keep the device directory out of backups and configuration management; it holds every device's private key.

The agent state directory holds the recording spool `recordings/`, desktop key pins and session locks, and no keys. It belongs to the agent account, mode 0700:

| System | Agent state directory |
|---|---|
| Linux with systemd or OpenRC | `/var/lib/localport` |
| OpenWrt | `/etc/localport-device/state` |
| macOS | `/Library/Application Support/localport-device/state` |

`up` and `service install` create it and refuse one owned by another account, open to others, or a link. A root foreground `run` and the desktop pin reset of `set` run as the agent account.

## Status

`localport status` shows the service state and, on Linux and macOS, whether the agent account is safe to run as (`AG137` missing, `AG147` unsafe). On Linux only root reads `/etc/shadow`, so another account sees every rule checked but the password; root runs all of `status` itself.

Root also sees each device with:

- its settings and its key fingerprint;
- its state: running, connecting, paused, disconnected by an admin, waiting on a refusal the control plane lifts or on the edge's reconnect back-off, stopped after a refusal, removed, or being removed (its open sessions are ending);
- whether sessions use PAM and, on macOS, whether the launcher has Full Disk Access, each with the time the launcher last checked it (at its start, every minute, and on macOS when Full Disk Access changes).

Members of the status group see each device's state only. Add a reader with `sudo usermod -aG localport-status <user>`, or `sudo dseditgroup -o edit -a <user> -t user _localport-status` on macOS.

Live states come from the status endpoint of the root session launcher, to which the device service publishes:

| Platform | Endpoint | Access |
|---|---|---|
| Linux | `/run/localport/status.sock` | root and the status group, mode 0660 |
| macOS | `/var/run/localport/status.sock` | root and the status group, mode 0660 |
| Windows | `\\.\pipe\ProtectedPrefix\Administrators\Localport\device-status` | SYSTEM, elevated Administrators and the device service |

A root foreground run (`up --foreground` or root `run`; an elevated Administrator's on Windows) publishes there too, or serves the endpoint itself until it ends: on Linux and macOS its own launcher does when no device service is installed, on Windows the run does when the device service is not serving the pipe. Either way `status` shows its devices.

The client refuses an endpoint root does not own, and tells any other account it may not read the states. With the service stopped, `status` shows the states from the config. A launcher whose service units lack the status socket still serves sessions and logs that `sudo localport service install` restores it.

## Pause and resume

`sudo localport down [<device> | --all]` sets `paused: true` on the device in `agent.yaml` and makes the process serving the devices reload, which stops its tunnel. The device stays offline across restarts.

`sudo localport up [<device> | --all]` clears it, retries a device the agent stopped after a refusal, and makes that process reload. It starts the service when the service is stopped and no foreground run serves the devices.

With one device enrolled neither command needs a name. With several, a terminal asks which; without a terminal the command prints the exact commands to run. Both wait up to 10 s for the new state to be reported.

`sudo localport set <device> ...` changes what a device allows. The serving process reloads to apply it; only that device restarts, and its open sessions end.

## Refusals and retries

A device refused with a code the control plane lifts on its own (disconnected by an admin, a plan or billing limit, a blocked IP) keeps retrying. Each wait is the edge's `retry_after` (60 s) plus a random part below a backoff that starts at 30 s and doubles up to 5 minutes. A device or tunnel whose sessions keep ending, or being replaced, within a minute of starting without serving a visitor is refused with `TU014` and waits the same way, with `retry_after` the edge's remaining back-off. The edge also caps starts, whatever they carry: 20 per tunnel, fan-out client or device, one more each minute, and for a fan-out tunnel twice its client cap across all its clients; past it the refusal is `TU014` too, with `retry_after` the time to the next start.

A device removed in the dashboard or enrolled again elsewhere (`SE018`, `SE041`) stops and shows as removed. It keeps its credential and recordings and retries its registration every 5 minutes, doubling up to 1 hour, until one succeeds. `up <join-token>` enrols it again and `identity remove` deletes it.

Any other refusal stops the device until `up`, a reload or a restart.

## One process per config

One process serves the devices of a config. A second privileged `run` or `up --foreground` is refused when the first still holds the devices after a second, naming the device service when it is installed. A second unprivileged `run` or `up` of the same user config is refused the same way.

Deleting `run.lock` does not let a second process serve the devices: on Linux and macOS the lock is held on the device config directory, and on Windows `run.lock` cannot be deleted while it is held.

A privileged `run` or `up --foreground` serves a control endpoint through which `up`, `down` and `set` make it reload, as the service manager makes the service reload:

| Platform | Control endpoint | Access |
|---|---|---|
| Linux | `/run/localport/control.sock` | root only, mode 0600 |
| macOS | `/var/run/localport/control.sock` | root only, mode 0600 |
| Windows | `\\.\pipe\ProtectedPrefix\Administrators\Localport\control` | SYSTEM and elevated Administrators |

The run opens it as soon as it holds the devices, so a change made while `up --foreground` still enrols or waits for approval is saved and applied when the run starts serving. Like the service, such a run keeps going with no device to serve, and `sudo localport up <join-token>` beside it enrols the new device into that run instead of installing the service.

While a foreground run serves the devices, a started device service waits and takes them over when that run ends. It does not exit or restart in a loop, and `localport status` shows it as waiting.

## Removing a device

`localport identity remove <device>` marks its entry `removing: true` in `agent.yaml`. As root it then makes the process serving the devices reload, which ends the device's sessions and deletes its state; it deletes the credential and drops the entry last.

Until the removal finishes:

- the device is not served;
- `up <device>`, `down` and `set` refuse it (`AG196`);
- running `identity remove` again finishes the removal;
- enrolling the same device again with `up <join-token>` cancels the removal and keeps the new enrolment (`AG197`).

For a user device, `identity remove` refuses while a `localport run` of that config is running.

## Upgrade

A package upgrade restarts the package's device service on the new release by itself. Packages: deb, rpm, apk, and the OpenWrt apk package for OpenWrt 25.12 and later; OpenWrt 24.10 and older install the musl build.

Elsewhere run `<new localport> service upgrade` from the new release, or enrol with it: `up` upgrades an older copy too. It replaces the installed copy and restarts only what was running; a stopped service stays stopped. A copy `up` installed whose service is missing, as after a failed service install, is upgraded and gets its service back when the machine has enrolled devices. Live sessions end when the agent restarts. The same file changes nothing, and an older release is refused (`AG201`).

On Linux and macOS the agent must then stay up for 10 seconds within a minute. Otherwise the previous release is put back and restarted, and the command fails with the cause. The next `up` or `service` command undoes an interrupted upgrade.

Any command run from a copy newer than the installed one prints a line naming the upgrade command.

A foreground `localport run` or `up --foreground` of the upgraded copy restarts itself on the new release once the new file is complete. A run of another copy keeps its release.

## Uninstall

`sudo localport service uninstall` stops and removes the service, the session launcher and the copy `up` installed, and keeps the devices and the recording spool. A package's binary stays, as does one root placed by hand or changed since; a changed one is named.

On systemd it keeps an administrator's masks and `systemctl edit` files, and a package's unit files stay for the package manager. It lists each kept `edit --full` copy and drop-in, which systemd still loads, with the remedy: delete it and run `systemctl daemon-reload`.

`--purge` also deletes `agent.yaml`, the device credentials under `identity/` and everything in the agent state directory (recording spool, desktop key pins). Machine credentials from `setup` stay. On Linux and macOS, when `identity/` is then empty, it, the agent state directory and `/var/log/localport` are removed too. The agent account and group always stay; `--purge` prints the commands that remove them.

Removing the package removes its device service and keeps the device identity; the service of a binary install stays. `apt purge` also deletes the whole device directory `/etc/localport-device` (setup and sign-in credentials included), the agent state in `/var/lib/localport` and the logs in `/var/log/localport`. When a binary install's device service uses the same directories, `apt purge` deletes nothing and says why. On other systems, run `sudo localport service uninstall --purge` before removing the package.

## Logs

| System | Logs |
|---|---|
| systemd | the journal |
| OpenWrt | the system log |
| launchd, OpenRC | `/var/log/localport/device.log` (agent) and `/var/log/localport-session.log` (launcher), each rotated by the process itself |
| Windows | Event Log sources `localport-device` and `localport-session` ([WINDOWS.md](WINDOWS.md#device-service)) |

Root commands that restart, stop or reload the service, run from a terminal session, write their outcome to the system log under the tag `localport` ([SESSIONS.md](SESSIONS.md#commands-run-from-a-session)).
