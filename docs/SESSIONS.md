# Sessions

A device that enables `terminal`, `files` or `desktop` serves browser and CLI sessions. Each session is one SSH connection, end to end between the client and the agent's own SSH server; the edge relays bytes it cannot read, and the device key is the host key. [SSH.md](SSH.md) covers the system `ssh` client, [RECORDING.md](RECORDING.md) session recording, and [WINDOWS.md](WINDOWS.md#sessions) Windows logins.

## Admission

The agent admits a client only by an SSH user certificate it verifies itself: signed by a session CA key it pins, valid, for this device, and for the serial the edge admitted. It then applies the device's local `enable` and `logins`.

At most 8 connections run at once. A connection idle for its certificate's idle timeout (the fleet's idle setting) is closed.

- A `terminal` connection is one login shell for the certificate's login.
- An `ssh` connection also runs commands (`exec`).
- A `vnc` connection carries one channel that the agent relays to the device's configured VNC target (`--vnc`), whatever address the client names. It runs no login and is never recorded.

## Terminal sessions (Linux and macOS)

The agent hands each terminal session to the root launcher, which checks the request against the root-owned `agent.yaml` (the device must enable the terminal and list the login) and starts a helper, `localport __helper`, for it.

The helper runs the PAM service `localport` (`/etc/pam.d/localport`):

- The Linux packages install it.
- On a Linux binary install, `sudo localport up`, `service install`, `service upgrade` and `sudo localport run` write it for the distribution, and update it only while it is unedited; an edited file is kept and the update goes beside it as `.new`.
- On macOS the same commands write it when it is missing or differs. macOS then asks once, even under `sudo`, to let the terminal app administer the computer.

Without the service the launcher refuses the session (`pam_service_missing`, `AG185`) rather than let PAM fall back to its `other` service.

The service runs account checks, credentials and the session, so `pam_systemd`, `pam_selinux`, `pam_loginuid` and `pam_limits` apply. The helper takes the account and its groups from the system's account database and the environment from PAM and `/etc/login.defs`, writes utmp and wtmp where the host has them (Ubuntu 26.04 records the session through `pam_systemd` instead), opens the pseudo-terminal and starts the login's shell. `exit` reports the shell's status.

### Hosts without PAM

The Linux launcher loads `libpam.so.0` at start, so the same build uses PAM wherever the host has it. On hosts without PAM (Alpine without linux-pam, OpenWrt, Yocto without PAM) the helper applies the checks sshd applies without PAM:

- `/etc/nologin` is absent; while it exists, every account but root is refused;
- the account exists;
- it is not locked (`!` in the shadow file) and not expired (on or past its expiry day);
- its shell exists and is executable.

`localport status` and the dashboard show "no PAM".

### Session end

A session ends with SIGHUP to its shell and its terminal; 5 s later the helper sends SIGKILL to the session. The helper is the shell's parent and does not reap it before then, so the shell's pid cannot be reused for that signal.

The terminal's session leader, when it is not the shell, is held from the end decision: by pidfd on Linux, and on macOS by a kqueue exit watch, which allows the signal only while it reports the leader alive. On Linux without pidfd (before 5.3) it gets no SIGKILL; the kernel's hangup SIGHUP still reaches it.

A reconnect of the session mux, like the agent stopping, ends every session. A session also ends when:

- its device's settings change (`config_changed`);
- the helper fails (`helper_failed`);
- the launcher cannot be reached (`launcher_unavailable`).

Sessions are children of the launcher, whose stop or restart leaves them running (systemd `KillMode=process`; OpenWrt procd ends them when the launcher is stopped, not when it restarts in place). A process started in a session that ignores SIGHUP survives in its logind session scope (with `pam_systemd`).

## Session account

Where no usable login exists, `session_account: true` in a device's `agent.yaml` entry runs its terminal, files and forwarding sessions as the session account (`localport-session`, `_localport-session` on macOS).

The account has the agent account's shape (locked password, nologin shell). It owns nothing and is in no group but its own and those every account has (on macOS the implicit `everyone` and `localaccounts` and the groups nesting them), so it reaches neither the device keys, the launcher nor the run lock.

Its sessions run `/bin/sh` and, where PAM is present, the PAM account and session stacks. On macOS the PAM service is `localport-session-account`, which `up` and `service install` write beside `localport`; its account stage skips only the login-shell check, as Apple's `su` does. `/etc/nologin` refuses these sessions on every build.

It has no home: its file sessions start at `/` and reach only what every account may; `--files-root` confines them. The dashboard shows the setting.

Rules:

- Linux and macOS only (`AG020`).
- The device lists no logins (`AG029`).
- No device may name the agent or session account as a login.
- The launcher checks the account's shape again at each session, and refuses the session when the account has changed since, for example when it was added to another group (`AG147`).

## Root logins

A session refuses a root login (uid 0; on Windows a login whose token holds BUILTIN\Administrators, enabled or deny-only) with `root_login_not_allowed` unless the device names it in `--admin-logins` (`admin_logins` in `agent.yaml`), whose entries must also be in `--logins`. `--logins root` without `--admin-logins root` is refused (`AG182`). `--admin-logins=` stores an empty list, which refuses every root login. `localport status` lists them; the dashboard shows whether a device has any.

## Agent running as a user

An agent running as a user (`up --foreground` or `run` without root) serves terminal, command and file sessions only as its own user, and only to the device's owner: the person whose join token enrolled it.

- A certificate issued to anyone else is refused with `not_owner`.
- Every certificate is refused when the device certificate names no owner (`no_owner`): the owner had left the team by enrolment or by the last renewal. Enrol again with a join token of your own.
- Desktop sessions are not limited to the owner.

The agent starts each session as `localport __session helper`, its own binary in a hidden mode, without PAM, utmp or a change of identity. Port forwarding needs the root launcher.

## Full Disk Access (macOS)

Full Disk Access for the launcher is opt-in. Grant it in System Settings > Privacy & Security > Full Disk Access: click **+** and choose **Localport** in Applications. A managed Mac takes a configuration profile: `Identifier` `io.localport.session`, `IdentifierType` `bundleID`, and `CodeRequirement` from `codesign -dr -` of the installed app. The grant is keyed to the bundle identifier and the release signing certificate, so it survives upgrades.

Without it no session raises a privacy dialog on the Mac: files sessions stay in `files_root` or the login's home and never open the folders macOS protects, and a shell starts as its own responsible process. A session started with the grant ends when the grant is removed. [PROTOCOL.md](PROTOCOL.md) gives the rules.

## Commands run from a session

These root commands, run from a terminal session, ignore SIGHUP and SIGPIPE, so ending the session they restart, stop or reload does not stop them halfway:

- `sudo localport service install`, `service upgrade` and `service uninstall`;
- `sudo localport up` when it installs the service (not `--foreground`);
- the commands that make the service reload: `down`, `up` without a join token, `set` and `identity remove`.

They write their outcome to the system log under the tag `localport`. The `up` record names only the command and whether it completed or failed, never the join token. Runs without root write no record, and a host with no system log daemon listening gets none.
