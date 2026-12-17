# SSH clients

The system `ssh`, `scp`, `sftp` and `rsync` reach a device by name through the agent.

```sh
# Open a shell on a device
localport ssh pi@gw-01-factory.eu.localport.dev

# Or add the device to ~/.ssh/config so every ssh tool reaches it by name
localport ssh-config gw-01-factory.eu.localport.dev >> ~/.ssh/config
```

## How it connects

`localport ssh-config <device-host>...` prints an `ssh_config` block per device. While ssh reads the config it runs `localport ssh-cert`, which mints a 5-minute certificate for a per-device client key when the stored one has under 2 minutes left; `localport ssh-proxy` then carries the connection to the device's edge. `localport ssh [login@]<device-host>` does the same in one command and runs the system `ssh`.

The client key, certificate and edge URL live in `ssh/` inside the credential's directory (`identity/<team>/<kind>-<identity>/ssh/`), one set per device and login (`<login>@<device-host>`), so two logins never replace each other's certificate. Each device's host key is in `<device-host>.known_hosts` beside them, written from the control plane's answer when it changes; ssh accepts only that key (`StrictHostKeyChecking yes`). A failed renewal keeps a stored certificate with a minute or more left, with a warning: on Windows, ssh reading a file blocks its replacement. `localport identity remove` deletes these files with the credential; if one cannot be deleted, it keeps the credential and fails with AG105. A running `ssh-proxy` keeps its connection.

## Logins

A login with a shell character (``' ` " ; & < > | ( ) { } $``) or a leading `-` is refused, and so are `\\` and a trailing `\`. On Windows `\`, `*` and `?` are refused too, so a domain account is named in its UPN form: `localport ssh alice@corp.example@<device-host>`.

With an OpenSSH client older than 9.6 on `PATH`, `ssh-config` warns that ssh passes command-line user and host names to these commands unfiltered (CVE-2023-51385).

## What the device serves

The device's SSH server serves shells, commands, `sftp` (and so `scp` and `rsync`) and `LANG`/`LC_*` environment variables. Agent forwarding and X11 are refused. OpenSSH 9.9 or later negotiates post-quantum key exchange; older clients use `curve25519-sha256`.

## Port forwarding

`ssh -L`, `-W`, `-R`, and the forwards VS Code Remote SSH opens need `forwarding` enabled on the device (`--enable terminal,forwarding`; it requires `terminal` and is refused with `--host`) and a grant that permits the direction, local or remote, for the person or machine.

- Local forwards may reach any destination the login can, except link-local and cloud metadata addresses. `--permit-open` (`permit_open` in `agent.yaml`: `host:port`, `CIDR:lo-hi`, `*:port`, `*:*`) limits them to its entries, checked on every resolved address. A refused destination answers `administratively prohibited`.
- Remote forwards listen on the device's loopback only.
- Unix-socket forwards work on Linux and macOS; Windows serves TCP forwards only.

Every dial and listen runs as the login, in one helper process per SSH connection. A connection holds at most 32 open forwards and 8 remote listeners, and a device at most 64 open forwards across its connections.

A recorded connection records each forward's open and close (address, result, byte counts), never the forwarded data.
