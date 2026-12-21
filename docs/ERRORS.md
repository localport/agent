# Agent error codes

When a command fails, localport prints what went wrong, the local detail you
can act on (a path or a value) and a code such as `[AG021]`. When there is a
fix, it follows on the next line. A failure caused by another lists both
codes, innermost first. Include every code when you contact support.

Refusals from the control plane or an edge show that service's own message
and code, such as `[SE031]`; those codes are not listed here. A refused
argument, flag or config value names the value and carries AG164, AG165 or
AG166. Flag syntax errors carry no code.

Network, TLS and service causes are left out of the message. Run the command
again with `--verbose` (`localport --verbose <command>`) to see them. The
agent that runs tunnels and devices (`run`, `up`, the tunnel form) writes full
causes to its log.

| Code | Title | What to do |
|---|---|---|
| AG001 | Renewed device certificate lost | The credential store lost the device's renewed certificate. Create a new join command in the dashboard and run it on this machine. |
| AG002 | Device credential used to reach devices | A device credential only registers its own device. Sign in with `localport login`, or run `localport setup <TOKEN>`, for a credential that reaches devices. |
| AG003 | No session key set | The control plane sent no session keys for the device. Retry later; contact support if it persists. |
| AG004 | Session keys unreadable | `ticket_keys.json` beside the device credential cannot be read or is open to other accounts. Make it a regular file owned by the account running the agent, mode 0600. |
| AG005 | Session keys busy | Another localport process is writing the device's session keys. Retry, or stop that process. |
| AG006 | Renewal in progress | Another localport process is renewing this credential. Retry when it finishes. |
| AG007 | Credential does not renew | This credential expires instead of renewing. Sign in again with `localport login`, or run `localport setup` with a new setup token. A CI job requests a new credential with a fresh identity token. |
| AG008 | Desktop target keys unreadable | `desktop_pins.json` in the agent state directory cannot be read, is open to other accounts or is invalid. Make it a regular file owned by the account running the agent, mode 0600, or delete it with `localport set <device> --rdp-reset-pin` (or `--vnc-reset-pin`); the next browser connection asks to trust the server key again. A session started before the device was enrolled again reports this until the device restarts. |
| AG009 | Desktop target keys busy | Another localport process is changing the device's desktop target keys. Retry. |
| AG010 | Device credential not saved | The device credential was issued but not saved; the message says why. The join token is spent: fix the cause, then create a new join command in the dashboard and run it. |
| AG011 | Unsafe service executable | The device service runs only a `localport` that root alone can replace (SYSTEM, Administrators or TrustedInstaller on Windows). Give the path the message names to root (Administrators on Windows) and let nobody else write it. `sudo localport service install` (elevated on Windows) makes a safe copy and runs the devices from it. |
| AG012 | Untrusted path | The credential, state or system path the message names is a link, has the wrong owner, or is open to other accounts. Linux and macOS: credential and state paths belong to the account running the agent, mode 0700 for directories and 0600 for files; the machine-wide `identity` directory belongs to root, mode 0700. The device config directory and `agent.yaml` belong to root with the agent group (`localport`, `_localport` on macOS), modes 0750 and 0640 or stricter. Windows: the owner is that account, SYSTEM or Administrators, and no other account may write a directory or read a file; the device service account `NT SERVICE\localport-device` may also read the device config and use the machine-wide `state` directory. A file named by a `*_FILE` variable follows AG146. |
| AG014 | Session app invalid | macOS: this `localport` carries no `Localport.app` (only release builds do), or the app it carries holds something other than plain files and folders or is not signed by Localport. Install a release build with the install script or Homebrew, then run the command again. |
| AG020 | session_account on Windows | Windows sessions log on as the login itself. Remove `session_account` from the device in `agent.yaml` and list the logins with `--logins`. |
| AG021 | Devices already running | Another localport process serves these devices: the device service, `localport run` or `up --foreground`. Stop it, or let it serve them; for the device service the message gives the stop command. |
| AG022 | Sessions need the device service | On Windows, terminal, files and forwarding sessions run only under the device service. A foreground run with desktop enabled keeps serving desktop sessions and reports this when it starts the device. Install the service with `localport service install` from an elevated prompt. |
| AG023 | Terminal, files or forwarding with a host | Terminal, files and forwarding act on the machine running the agent. Remove the host, or disable them. |
| AG024 | Logins without terminal or files | Enable terminal or files, or remove the logins. |
| AG025 | Terminal or files without logins | Name at least one login with `--logins`. |
| AG026 | Desktop without target | Give desktop a target with `--rdp` or `--vnc`. |
| AG027 | Files root missing | The files root the message names must be an existing directory the agent can read. Create or mount it, or change it with `localport set`. |
| AG028 | Invalid local config | `agent.yaml` failed validation on the field the message names. Every command refuses it, `localport set` included, so fix the file by hand: in `$LOCALPORT_HOME` (default `~/.localport`), or as root in the machine-wide config directory. |
| AG029 | Logins with session_account | Sessions of a device with `session_account: true` run as the session account (`localport-session`, `_localport-session` on macOS), so it takes no logins. Remove `--logins`, or remove `session_account` from the device in `agent.yaml` and list the logins. |
| AG030 | Forwarding without terminal | SSH forwarding needs terminal on the same device. Enable both, for example `--enable terminal,forwarding`. |
| AG031 | No enrolled device | Enrol a device with `sudo localport up <join-token>` (on Windows, from an elevated prompt). |
| AG032 | No device can start | Every enrolled device is paused, being removed, or lacks a usable credential; the lines above name each. Resume a paused device with `sudo localport up <device>`. For a device without a credential, create a new join command in the dashboard and run it. |
| AG033 | Device service installed | The devices cannot be deleted while the device service is installed, for example when another command installed it during the purge. Run `sudo localport service uninstall --purge` again once that command finishes. |
| AG034 | Flags conflict with stored settings | A repeated `up <join-token>` gave flags that differ from the device's settings. Change the settings with `localport set`, or leave the conflicting flags out. |
| AG035 | Unexpected argument | `up` takes one join token or device name, `down` and `set` one device name, and `run`, `service` and `status` none. Put flags before that argument or right after it. |
| AG036 | No default login | The account running the command cannot be a login: root, or on Windows SYSTEM, a service account, or an Entra ID or domain account whose sign-in name cannot be read. Name logins with `--logins`, and an Entra ID account also with `--password-logins`. |
| AG037 | Agent account step failed | Part of this command runs as the agent account (`localport`, `_localport` on macOS) and failed. Its own error, printed above, says why. |
| AG038 | Agent account step not started | Check that the agent account exists (`id localport`, on macOS `id _localport`). Reinstall localport if it does not, or if the executable is damaged. |
| AG039 | Internal command | `__agent` is run only by localport itself. Run the command you meant without it. |
| AG041 | Foreign service definition | A service definition under the device service's name, or on macOS `/etc/pam.d/localport` or `/etc/pam.d/localport-session-account`, was not written by localport. Remove it as the message says, then retry. On systemd, unmask a masked unit first, and revert an `edit --full` copy that runs another binary with `systemctl revert <unit>`. |
| AG042 | Device service not installed | No device service is installed, so there is nothing to remove. |
| AG043 | No supported service manager | This machine has none of systemd, OpenRC, OpenWrt procd, launchd or the Windows service manager. Run the devices with `localport run` under your own supervisor. |
| AG044 | Windows service marked for deletion | Windows keeps a deleted service until every handle to it closes. Close the Services console, Event Viewer and any other tool showing it, or restart Windows, then retry. |
| AG045 | Device credentials not purged | The service was removed, but deleting the device credentials or agent state failed at the path the message names. Fix its owner or mode, then run `sudo localport service uninstall --purge` again. |
| AG053 | Device sessions locked | Another localport process serves this device's sessions. Stop it. |
| AG054 | Logins disabled | `/etc/nologin` exists, so sessions run only as root. Remove it when maintenance is over. |
| AG055 | Session launcher from another release | The running session launcher and the agent come from different releases, as when one of them has not restarted after an upgrade. Run `sudo localport service install` (elevated on Windows). |
| AG061 | Recording spool full | Recordings stop until uploads free space in the spool. Check that the device reaches the edge on TCP 443. |
| AG062 | Disk space low for recordings | The disk holding the recording spool is nearly full. Free disk space. |
| AG063 | Recording unavailable | A recording could not start for the reason the message gives. A strict session is refused and a best-effort one runs unrecorded. Retry; contact support if it persists. |
| AG071 | No transport | Check that this machine reaches the edge on TCP 443 and that no firewall or proxy blocks it. |
| AG072 | Registration failed | The connection to the edge broke during registration. localport retries on its own; contact support with the agent log if it persists. |
| AG073 | Redirect to an untrusted host | The agent refused to follow a redirect outside the Localport service. localport retries on its own; contact support. |
| AG074 | Too many redirects | localport retries on its own; contact support if it persists. |
| AG075 | Too many inbound connections | More inbound connections were opening at once than the agent accepts. Visitors can retry; if it persists, the local service is too slow to accept connections. |
| AG076 | Data connection failed | Check that this machine reaches the edge on TCP 443. |
| AG077 | Local service unreachable | Check that the service runs and listens on the address the message names. |
| AG078 | Port not allowed | The port is not in the device's port list or is outside its `--allow-ports`. Add the port to the device in the dashboard, or widen `--allow-ports`. |
| AG079 | Connection broke while relaying | A connection ended with an error from the visitor or the local service. One is harmless; if many break, check the local service and the network. |
| AG082 | Install directory unsafe | Windows: `%ProgramFiles%\Localport` or a directory above it is owned or writable by an account other than SYSTEM and Administrators. Fix the owner and permissions the message names, then run the command again. |
| AG083 | Device services did not stop | Windows: the device services did not stop in time, so the previous install was restored. Stop them (`sc.exe stop localport-device`, `sc.exe stop localport-session`), then run the command again. |
| AG084 | Install not committed | Windows: `localport.exe` could not be replaced, often because another program holds a file open; the message names it. The previous install was restored. Close that program and run the command again. |
| AG085 | Device services not re-registered | Windows: registering or starting the device services failed, so the previous install was restored. Fix the cause the message names, then run the command again. |
| AG086 | Foreign service in the install directory | Windows: a service localport did not create runs a program in `%ProgramFiles%\Localport`; nothing changed. Remove or move that service, then uninstall again. |
| AG087 | Machine PATH not updated | Windows: the install directory could not be added to the machine `Path`, so the previous install was restored. Fix the cause the message names, then run the command again. |
| AG089 | Uninstall not prepared | Windows: a step of the uninstall failed, so the install was restored. Fix the cause the message names, for example by closing a tool that holds a service open or restarting Windows, then uninstall again. |
| AG090 | Install rollback failed | Windows: an install or uninstall failed and could not be fully undone; the message names the step. Run the command again, which finishes the undo first. If the message says a device service was removed instead of restored, run `localport service install` as an Administrator. |
| AG091 | Service configuration busy | Another `localport up`, `localport service` command or package script is changing the device services. Wait and run the command again. |
| AG092 | Uninstall entry not written | Windows: the Add/Remove Programs entry could not be written, so the previous install was restored. Fix the cause the message names, then run the command again. |
| AG101 | No session certificate | `ssh-proxy` found no session certificate for this credential, login and device. Run the `localport ssh-cert` command the message names, or connect with `localport ssh`. |
| AG102 | SSH client files busy | Another `localport ssh-cert` or `identity remove` has held this credential's client files for over 30 seconds. Retry; if it persists, end the stuck process. |
| AG103 | Login refused for SSH | The login holds a character ssh_config cannot pass safely: a shell character, a leading `-`, a backslash, or on Windows `*` or `?`. Name a Windows domain account in its UPN form, such as `alice@corp.example`. |
| AG104 | Path unusable in ssh_config | The localport path or `LOCALPORT_HOME` holds a quote, `$`, `` ` ``, a line break or, outside Windows, `\`. Move it to a path without them. |
| AG105 | SSH client files unusable | A file in the credential's `ssh/` directory cannot be read, written or deleted; the error shows the path. Make the file owned by your account and readable only by you, or delete the file: the next `localport ssh-cert` writes a new one. When `identity remove` fails with AG105, the credential is kept: close every ssh session that uses the credential and run `identity remove` again. |
| AG106 | Session certificate answer refused | The certificate is for another key or login, has expired, or lacks a host key or URL. Check this machine's clock; contact support if it persists. |
| AG107 | Session certificate not issued | The control plane refused or did not answer; its own code follows when it refused. Check the login and your access to the device, or run with `--verbose` for the cause. |
| AG108 | Session connection failed | Check this machine's network; run with `--verbose` for the cause. |
| AG109 | Session ended | The edge ended the session for the reason shown. Connect again; contact support if the reason persists. |
| AG110 | Device enrolled, config not written | The join token is spent and the device holds its credential, but `agent.yaml` was not written. Fix the cause the message names, then create a new join command in the dashboard. |
| AG111 | Credential expired | An expired certificate cannot be renewed. Sign in again with `localport login`, or run `localport setup` with a new setup token. |
| AG112 | localport path unknown | Run localport by its full path. |
| AG113 | Current user unknown | Name the login (`login@host`, or `--logins`). When `up` or `set` reports it, run the command with sudo or from an elevated prompt. |
| AG114 | OpenSSH client unavailable | Install the OpenSSH client and make sure `ssh` is on `PATH`. |
| AG115 | Credential not saved | The credential was issued but not saved. Fix the credential directory's owner or mode, then run the command the message names. |
| AG116 | Settings saved but not applied | The settings are saved, but the device service or foreground run did not apply them. Apply them with the command the message names. If the message says the control endpoint is not a foreground run's, remove whatever created `/run/localport/control.sock` (`/var/run/localport/control.sock` on macOS) or the Windows pipe. |
| AG117 | Desktop key not forgotten | `set --rdp-reset-pin` or `--vnc-reset-pin` could not change `desktop_pins.json`; its own code follows. Retry, and fix the file's owner or mode if it persists. |
| AG118 | Device name ambiguous | Use the device's full identity from the local config. |
| AG119 | Device enrolled, service not installed | Fix the cause the message names, then run the `localport service install` command it shows. The join token is not needed again. |
| AG120 | Device not found | Check the spelling, or use the full identity from the local config. |
| AG121 | Client certificate unusable | The certificate or key from `--pem`, `--p12`, the access config or the store cannot be read, is invalid, or is outside its validity period. Check the file and this machine's clock, or get a new credential. |
| AG122 | Invalid access config | Fix the entry the message names. |
| AG123 | Local forward not opened | A `-L` address or socket path is in use or is not a socket. Choose another, or stop the process holding it. |
| AG124 | Device refused the connection | The device or its edge refused this certificate, identity or port; the message says which and what to do. |
| AG125 | Device unreachable | The device is offline, its address is unknown, or it does not answer as Localport. Check the address and that the device is connected. |
| AG126 | Control plane unreachable | Check the network and the `--api` address; `--verbose` prints the cause. A retry never spends a token twice. |
| AG127 | Control plane answer unusable | Run the command again; contact support with the code if it repeats. |
| AG128 | No credential | Run `localport login`, or `localport setup <TOKEN>`. |
| AG129 | No matching credential | Pick one of the credentials the message lists with `--identity`. |
| AG130 | Several credentials match | Narrow the choice with `--identity`; the message lists the matches. |
| AG131 | Credential unreadable | The stored credential the message names is unreadable or inconsistent. Fix that file, or remove the credential and get a new one. |
| AG132 | Credential store unusable | The credential directory cannot be created, read or changed, or there is no home directory. Fix the path the message names, or set `LOCALPORT_HOME`. |
| AG133 | CI token unavailable | No workload identity is available, or the CI platform refused the token. On GitHub Actions, add `permissions: { id-token: write }` to the job, or set `LOCALPORT_OIDC_TOKEN`. |
| AG134 | Sign-in expired | Run `localport login` again and approve the sign-in before it expires. |
| AG135 | Service manager failed | The service manager step the message names failed; `--verbose` prints its output. Check the service manager's log, then run the command again. |
| AG136 | Service definition not written | Fix the permissions or free space at the path the message names. |
| AG137 | System account missing | Run `sudo localport service install`, which creates the account the message names. On macOS, an agent state directory that does not fit the new account is refused with AG012: move it aside and run the command again. |
| AG138 | System account not changed | The message names the account or group and the step. On a host without `useradd` or `adduser`, install the localport package, which creates them. |
| AG139 | Needs root | Run the command with sudo, or from an elevated prompt on Windows. |
| AG140 | System group missing | Run `sudo localport service install`, which creates the group the message names. |
| AG141 | Local config unusable | Fix the path the message names, or set `LOCALPORT_HOME` when there is no home directory. |
| AG142 | Local config busy | Another localport command is changing `agent.yaml`. Run the command again when it finishes. |
| AG143 | Local config not written | Fix the permissions or free space of the directory the message names. |
| AG144 | Invalid tunnel config | The `--config` file cannot be read, or holds an invalid entry or an unset `${VAR}`. Fix the entry the message names. |
| AG145 | Log file unusable | `run --log-file` cannot open the path: it is a link, a directory, or not writable. Fix the path; the service manager's log holds this message. |
| AG146 | Token file unreadable | The file a `*_FILE` variable names cannot be read, exceeds 64 KiB, or could have been planted or changed by another account; the message names the variable and the rule. Linux and macOS: the file and each directory on its path must be owned by root or the account running `localport` and writable only by the owner; on a read-only mount, such as a Docker, Podman or Kubernetes secret, the file may have any owner. Windows: the file follows the AG012 credential file rule. |
| AG147 | System account unsafe | The agent or session account the message names can log in or has more access than it needs, and localport does not change an existing account. Sessions that run as the session account are refused until it is fixed. Linux: remove it with `sudo userdel <account>`, and `sudo groupdel <account>` when the message names the group. macOS: remove it with `sudo dscl . -delete /Users/<account>`, remove it from each group the message names with `sudo dseditgroup -o edit -d <account> -t user <group>`, and when it names the primary group, also run `sudo dscl . -delete /Groups/<account>`. Then run `sudo localport service install`. |
| AG148 | Unknown command | `localport help` lists the commands; a device enrols with `localport up <join-token>`. |
| AG149 | Credential store busy | `localport service uninstall --purge` is deleting the device credentials. Retry when it finishes. |
| AG150 | Device not named | Name one of the devices the message lists, or give `--all`. |
| AG151 | No device chosen | The input ended before a device was chosen. Nothing changed. |
| AG153 | Not a join token | Nothing was sent. A join token starts with `lpj_`; when it comes from `LOCALPORT_JOIN_TOKEN` or `LOCALPORT_JOIN_TOKEN_FILE`, set that to the token the dashboard shows. To resume a paused device, run `sudo localport up <device>` without enrolment flags. |
| AG154 | Device limit reached | One machine runs at most 64 devices, and the token was not spent. Remove a device from this machine in the dashboard, then run `up` again. |
| AG155 | Join token with --config | Run `up <join-token>` and `up --config <file>` separately. |
| AG156 | Join token required | Create the device in the dashboard and run the command it shows. |
| AG157 | --no-mux not available as root | A device enrolled as root keeps the multiplexed connection that sessions need. Leave the flag out, or enrol the device as an ordinary user. |
| AG158 | No credential chosen | The input ended before a credential was chosen. Choose one with `--identity`. |
| AG159 | System run needs root | Run `sudo localport run`, or on Windows `localport run` from an elevated prompt. |
| AG160 | Control endpoint unavailable | The control endpoint of a foreground run (`localport run`, `up --foreground`) failed. If the message says it is not a foreground run's, remove what created `/run/localport/control.sock` (`/var/run/localport/control.sock` on macOS) or the Windows pipe, then start the run again. Otherwise restart the foreground run, and contact support with the output of `localport --verbose run` if it does not start. A refused `up <join-token>` did not spend the token. |
| AG161 | Service install busy | Another `localport service install` or `uninstall` is changing Localport.app on macOS. Run the command again when it finishes. |
| AG162 | Unexpected error | Run the command again with `--verbose`, and contact support with the output if it fails again. |
| AG163 | Network failure | Check the network, proxy and firewall, then retry. `--verbose` shows the cause. |
| AG164 | Invalid argument | Correct the argument or flag the message names and run the command again. |
| AG165 | Invalid config value | Correct the value the message names and run the command again. |
| AG166 | Not supported on this OS | Leave out the flag or setting the message names. |
| AG168 | Signed answer invalid | Nothing from the answer was stored. Check this machine's clock and retry. If it repeats, something on the network may be rewriting traffic, such as a TLS-inspecting proxy: contact your network administrator and support. A join token used during enrolment may be spent: create a new join command. |
| AG169 | Team signing root not trusted | Nothing was stored. Compare the fingerprint in the dashboard team settings with the one localport printed. If they match, accept it with `localport login --fingerprint <fingerprint>`; a device or setup-token credential needs a new join command or setup token instead. If they differ, treat it as an attack on the connection and contact support. |
| AG170 | Key set older than stored | The device keeps its stored key set. Contact support if it repeats. |
| AG171 | Agent state unusable | The agent state directory cannot be created, read or removed: `/var/lib/localport` on Linux, `/etc/localport-device/state` on OpenWrt, `/Library/Application Support/localport-device/state` on macOS, `%ProgramData%\localport-device\state` on Windows, or `$LOCALPORT_HOME/state` for an unprivileged agent. Fix the path the message names; move a system directory with the wrong owner or permissions aside, then run `sudo localport service install`. |
| AG172 | Run launcher stopped | The session launcher of a root foreground run could not start or exited; its error is printed above. Reinstall localport if the error names a damaged or replaced file. |
| AG173 | Host mode under a user namespace | Rootless Docker or user namespace remapping is in use, so sessions cannot become host accounts. Run the image on rootful Docker without remapping, or use `ghcr.io/localport/agent`. Nothing was enrolled. |
| AG174 | Host mode without host namespaces | Run it with `--pid=host --network=host` (compose: `pid: host`, `network_mode: host`). Nothing was enrolled. |
| AG175 | Host mode without privileges | Run it with `--privileged` (compose: `privileged: true`). Nothing was enrolled. |
| AG176 | Host mode account ids in use | The image reserves uid and gid 60706 and 60707 and gid 60708 for its own accounts, and the host account, group or process the message names uses one of them. Give it another id on the host. At start nothing is enrolled; later, sessions are refused until the id is free. |
| AG177 | session_account in the agent-host image | Name host logins with `--logins`, or remove `session_account` from the device in `/etc/localport-device/agent.yaml`. |
| AG178 | Host view unreadable | The image could not read a host file its start check needs; the message names it. Run it with the flags in AG174 and AG175. |
| AG179 | Host PAM service missing | Set `LOCALPORT_HOST_PAM_SERVICE` to a PAM service the host defines. Without it the image tries `localport`, `sshd` and `login`. |
| AG180 | Binary replaced by an upgrade | A foreground run restarts after an upgrade, but the installed file was missing or not executable. Reinstall localport and start the run again. On macOS a session started during the upgrade is refused; retry once the run or the device service restarts. |
| AG181 | Device service owned by another install | A system package and a binary install of localport cannot both own the device service; the one that set it up keeps it. Remove the other install as the message says, then retry. |
| AG182 | Root login without allow_root_login | Sessions as root, or on Windows as an Administrator, need an opt-in. Add `--allow-root-login` to `up` or `set` (`allow_root_login: true` in `agent.yaml`), or name another login. |
| AG183 | Session launcher connection limit | Logged when the session launcher refused a connection because too many were open without a request. The session start fails and the client may retry. If it repeats, a process in the agent account opens connections without using them; check the agent log. |
| AG184 | Run status not published | Logged by a root foreground run. The run serves its devices, but `localport status` shows only the config until the run restarts. For a missing status group or agent account, run `sudo localport service install`, then restart the run. |
| AG185 | PAM service missing | Sessions are refused until the `localport` PAM service is defined. Run `sudo localport service install`, or restart `sudo localport run`. Where `/etc` is read-only, ship `/etc/pam.d/localport` with the content the warning printed; on NixOS define `security.pam.services.localport`. A host with only `/etc/pam.conf` needs a `localport` entry there. |
| AG186 | Starting foreground run unknown | `up`, `down`, `set` or `identity remove` could not tell whether a foreground run is starting. The message says what was left: an `up` that would enrol a device changed nothing and did not use the join token; otherwise nothing reached the running devices, and a change already saved in `agent.yaml` applies at the run's next reload or start. `service upgrade` finishes and prints it as a warning. Retry; if it persists, fix the cause the message names, such as a service manager that does not answer. |
| AG187 | Device credential names no enrolment | The device's stored credential names no valid enrolment, so the device serves no sessions. Create a new join command in the dashboard and enrol the device again. |
| AG188 | Certificate expired, renewal refused | The device stopped and `localport status` shows it expired. Create a new join command in the dashboard and enrol the device again with `sudo localport up <join-token>`; its recordings are kept. |
| AG189 | Status endpoint untrusted | The status socket or pipe is not the session launcher's, so `localport status` did not read it. Stop the process that created the path, remove it, and restart the device service with `sudo localport service install` (elevated on Windows). |
| AG190 | Status reply malformed | `localport status` shows only the config. Restart the device service with `sudo localport service install` (elevated on Windows); if it persists, the launcher and the agent are from different releases. |
| AG191 | PAM unavailable | The host uses PAM, so sessions are refused without it. Install or repair libpam (Debian, Ubuntu: `libpam0g`; Fedora, RHEL: `pam`; Alpine: `linux-pam`), then restart the device service. Hosts without a PAM configuration, such as OpenWrt, are not affected. |
| AG193 | Signing root chain too long | Nothing from the answer was used. Retry later; contact support if it persists. |
| AG194 | Session refused by the device | The device's settings refused the session; the detail names why, such as `login_not_allowed` or `kind_disabled`. Change the device's settings with `localport set` on the device, or use a login it allows. |
| AG195 | PAM configuration unreadable | `/etc/pam.d`, `/usr/lib/pam.d` or `/etc/pam.conf` exists but cannot be read, so sessions are refused. Make them readable by root, then restart the device service. |
| AG196 | Device removal pending | The device is offline until its removal finishes: it accepts no session, and `up <device>`, `down` and `set` refuse it. Run `localport identity remove` for it again. If a session is still open, first restart the device service (the message prints the command) or the `localport run` serving it, which ends every session on the machine. To keep the device, enrol it again with `up <join-token>`. |
| AG197 | Device enrolled again during removal | `up <join-token>` enrolled the device again while it was being removed, and the new enrolment is kept. To remove the device, run `localport identity remove` again. |
| AG198 | Cannot ask for administrator rights | `up`, `down` or `service` started without root (an Administrator on Windows) asks for it through sudo, doas, run0 or su (UAC on Windows), and none could ask here: no terminal (no interactive desktop on Windows), or none of those tools is installed. Nothing ran and no join token was used; the exit status is 77. Run the command as root or from an elevated prompt, or serve the device in this terminal with `localport up --foreground <join-token>`. |
| AG199 | Elevation did not start | The password or the administrator prompt was refused or cancelled, or the elevation tool failed before the elevated `localport` connected. No join token was sent. Run the command again, or run it as root or from an elevated prompt. |
| AG200 | Elevation hand-off failed | The channel between `localport` and the copy it started as root (or elevated) failed a check: the peer was not root or not the started process, the socket or pipe was not the invoking user's, or a message was malformed. No join token was sent to a peer that failed a check. Run the command again; if it repeats, run it as root or from an elevated prompt. |
| AG201 | Installed copy is newer | The device service runs a newer release than this `localport`; nothing changed and no join token was used. Use the installed copy. To go back to an older release, run `sudo localport service uninstall` (it keeps the devices), then `up` or `service install` from the older release (elevated on Windows). |
| AG202 | Installed copy differs | This `localport` and the installed one name the same release but are different files; nothing changed. Download the release again and compare it with `checksums.txt`. To replace the installed copy anyway, run `sudo localport service uninstall` first (elevated on Windows). |
| AG203 | No safe install directory | Linux and macOS: every directory the device service can run from can be changed by an account other than root, or is read-only; the message names each reason. Make one of them and the directories above it owned by root and writable only by root: `/usr/local/bin` or `/opt/bin` on Linux, `/usr/local/bin` or `/Library/Application Support/Localport/bin` on macOS. Windows: the system did not return the Program Files folder; the message names the error. Check that `[Environment]::GetFolderPath('ProgramFiles')` in PowerShell returns the folder, then run the command again. |
| AG204 | Install copy failed | The copy of `localport` the device service runs could not be installed or upgraded. When an upgraded release did not keep the service running, the previous release was put back, as the message says. Fix the cause the message names, then run the command again. |
