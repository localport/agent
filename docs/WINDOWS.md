# Windows

Windows 10 or later, 64-bit. Devices run as Windows services; [DEVICES.md](DEVICES.md) covers what is common to every platform.

## Installer

`localport-setup-<version>-windows-amd64.exe` on the [releases page](https://github.com/localport/agent/releases) installs `localport.exe` and `localport-session.exe` for every user in `%ProgramFiles%\Localport` and adds that directory to the machine `PATH`.

- `/S` runs it silently.
- `/D=<dir>` chooses another directory, which must be writable only by SYSTEM and Administrators. Without `/D=`, an upgrade stays in the earlier install's directory.
- `/LOG=<file>` writes each step's output to a file.

The installer enrols no device. Run `localport up <join-token>` from an elevated prompt afterwards.

An upgrade stops the device services, replaces every installed file together and starts the services again from the installed path. An old `localport.exe` that is still running (an open tunnel) keeps running; its old file is deleted by the next install or the next restart of Windows.

The install is one transaction. If any step fails, or the installer is interrupted, the machine is put back as it was (on the next run, if interrupted). Exit codes, with 1603 and up taken from Windows Installer:

| Code | Meaning |
|---|---|
| 81 to 93 | The step that failed: `AG081` to `AG093` in [ERRORS.md](ERRORS.md) (`AG084` exits 84) |
| 1603 | A step could not run, or the installer could not take its lock |
| 1618 | Another Localport installer or uninstaller is running |
| 1633 | Windows is not 64-bit |

## Uninstall

Uninstall from Settings, Apps, or with `"%ProgramFiles%\Localport\uninstall.exe" /S`.

The uninstaller removes the device services, the `PATH` entry and the installed files as one transaction, undone if a step fails. It keeps the devices in `%ProgramData%\localport-device`; `/PURGE` deletes them too, as `localport service uninstall --purge` does.

It then deletes itself and the install directory, also when only the purge failed. Run in place with `_?=<dir>`, its file is in use, so Windows deletes both at the next restart. Running it again after an interrupted uninstall finishes this cleanup.

While a tool holds a deleted service open, install and purge refuse with `AG044` until that tool closes or Windows restarts.

## Zip package

`localport-windows-amd64.zip` holds both executables and the notices; winget's portable install and Scoop use it. Those copies run tunnels and `localport access`, but the device service refuses to run from them (`AG013`), because the package manager replaces and removes them without stopping the service. Install devices with the installer.

## Code signing

A release signed through SignPath Foundation carries an Authenticode signature on the installer, the uninstaller and both executables. SignPath's service applies it to files this repository's release workflow built, after a maintainer approves the release, and receives only the release files.

An unsigned release's Windows files are verified through the signed `checksums.txt` ([SECURITY.md](../SECURITY.md)). SmartScreen shows "Windows protected your PC" (More info, Run anyway), and Smart App Control on Windows 11 may block them; use the install script without elevation instead.

## Device service

The service `localport-device` runs as the virtual account `NT SERVICE\localport-device`, whose token holds only `SeChangeNotifyPrivilege`.

A second service, `localport-session`, runs as LocalSystem with only the privileges a logon needs and starts each terminal session. The agent reaches it over the pipe `\\.\pipe\ProtectedPrefix\Administrators\Localport\session`, which only SYSTEM and Administrators can create and only the agent can open.

Files under `%ProgramData%\localport-device`:

- `agent.yaml` belongs to Administrators; the service can only read it.
- `identity\` holds the device credentials.
- `state\` holds the recording spool, desktop key pins and session locks.

Logs go to the Event Log sources `localport-device` and `localport-session`. A service that crashes leaves the Go runtime's report in `%ProgramData%\localport-device\crash\device` or `crash\launcher`. Administrators can read both; the device service can reach only its own. The next start renames the report to `<UTC time>.crash`, keeps the five newest and writes an Event Log error naming the file, without the report's text. `service uninstall --purge` deletes both directories.

## Sessions

A session logs the login on without a password (S4U), loads its profile and runs `cmd.exe`. A command runs as `cmd.exe /c "<command>"`.

Logins are `user` (a local account), `DOMAIN\user` or `user@domain`. An S4U session has no network credentials, so it cannot reach file shares as the user.

Logins listed with `--password-logins` are asked for their Windows password at each session instead. Use it for Entra ID accounts, which S4U cannot log on. The agent holds the password for that session only.

A login whose token holds BUILTIN\Administrators, enabled or deny-only, counts as a root login ([SESSIONS.md](SESSIONS.md#root-logins)). Windows serves TCP forwards only, and `session_account` is refused (`AG020`).
