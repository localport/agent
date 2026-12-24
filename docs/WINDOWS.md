# Windows

Windows 10 or later, 64-bit. Devices run as Windows services; [DEVICES.md](DEVICES.md) covers what is common to every platform.

## Install

`localport-windows-amd64.exe` on the [releases page](https://github.com/localport/agent/releases) is the whole program; `localport-windows-amd64.zip` holds it with the license notices.

To run devices as a Windows service, run `localport up <join-token>` from wherever `localport.exe` is. Without an elevated prompt it asks through UAC, runs the elevated copy in a hidden window and shows its output in your terminal ([DEVICES.md](DEVICES.md#elevation)); `up`, `down` and `service` all do. It installs a copy in `%ProgramFiles%\Localport`, writable only by SYSTEM and Administrators, adds the directory to the machine `Path` and the program to the list of installed apps, and runs the services from the copy. If a step fails, all of them are undone; the next `up` or `service` command undoes an interrupted install.

The [install script](https://localport.io/docs/installation) run from an elevated prompt installs the same copy, `Path` entry and app entry without a device or a service. `localport up` later adds the service.

To upgrade, run `localport service upgrade` from the new `localport.exe`. It replaces the installed copy and restarts the running services. If the device service set up by `up` or `service install` is missing, it is installed again when the machine has enrolled devices, except after `service uninstall`. An older release is refused (`AG201`). winget's portable install and Scoop use the zip and upgrade only their own copy: run `localport service upgrade` after them.

## Uninstall

`localport service uninstall`, from a prompt or the list of installed apps, stops and removes both device services, the installed copy, its `Path` entry and its entry in the list. A `localport.exe` still running is deleted at the next restart. It keeps the devices in `%ProgramData%\localport-device`; `--purge` deletes them too.

While a tool holds a deleted service open, install and purge refuse with `AG044` until that tool closes or Windows restarts.

## Code signing

The Windows files carry no Authenticode signature. They are verified through `checksums.txt`, signed with the release key and with Sigstore ([SECURITY.md](../SECURITY.md)). SmartScreen shows "Windows protected your PC" (More info, Run anyway), and Smart App Control on Windows 11 may block them; use the install script without elevation instead.

## Device service

The service `localport-device` runs as the virtual account `NT SERVICE\localport-device`, whose token holds only `SeChangeNotifyPrivilege`.

A second service, `localport-session`, runs `localport.exe __launcher` as LocalSystem with only the privileges a logon needs and starts each terminal session. The agent reaches it over the pipe `\\.\pipe\ProtectedPrefix\Administrators\Localport\session`, which only SYSTEM and Administrators can create and only the agent can open.

Files under `%ProgramData%\localport-device`:

- `agent.yaml` belongs to Administrators; the service can only read it.
- `identity\` holds the device credentials.
- `state\` holds the recording spool, desktop key pins and session locks.

Logs go to the Event Log sources `localport-device` and `localport-session`. A service that crashes leaves the Go runtime's report in `%ProgramData%\localport-device\crash\device` or `crash\launcher`. Administrators can read both; the device service can reach only its own. The next start renames the report to `<UTC time>.crash`, keeps the five newest and writes an Event Log error naming the file, without the report's text. `service uninstall --purge` deletes both directories.

## Sessions

A session logs the login on without a password (S4U), loads its profile and runs `cmd.exe`. A command runs as `cmd.exe /c "<command>"`.

Logins are `user` (a local account), `DOMAIN\user` or `user@domain`. An S4U session has no network credentials, so it cannot reach file shares as the user.

Logins listed with `--password-logins` are asked for their Windows password at each session instead. Use it for Entra ID accounts, which S4U cannot log on. The agent holds the password for that session only.

A login whose token holds BUILTIN\Administrators, enabled or deny-only, counts as a root login ([SESSIONS.md](SESSIONS.md#root-logins)). When an Administrator runs `up` or `set`, elevated or through UAC, and its own account is one of the logins, by default or through `--logins`, it is added to `admin_logins`. Its sessions have full administrator rights with no UAC prompt. Name any other Administrator login, and an Entra ID account, in `--admin-logins`. `--admin-logins=` refuses them all until it is changed. Windows serves TCP forwards only, and `session_account` is refused (`AG020`).
