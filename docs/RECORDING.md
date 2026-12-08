# Session recording

The team's recording policy decides which terminal, SSH and file sessions are recorded. A recorded session's certificate names the policy, and each shell, command or file session on a connection is its own recording.

## What is recorded

A recording holds the session output, and commands and file operations as file activity events: read, write, rename, remove and the rest, with paths and byte counts. A recorded shell or command first prints `localport: this session is recorded`. Desktop (`vnc`) sessions are never recorded, and forwards record only their open and close ([SSH.md](SSH.md#port-forwarding)).

## Encryption

The agent encrypts each recording on the device under a key of its own, wrapped to the team's recording key, and uploads it in segments over the session mux. It never holds the team's private key, so it cannot decrypt other recordings.

The agent clears its copy of a recording's key when the recording ends. Copies inside the cipher and the Go runtime stay in process memory until the runtime reuses it.

## Modes

- `best_effort`: the session starts at once. When the agent cannot deliver or store the recording, recording stops, the recording is marked incomplete, and the session continues.
- `strict`: the agent opens the recording before the shell, command or file session starts, and refuses the session with the retryable `recording_unavailable` when it cannot. Other sessions on the connection are unaffected. A session whose recording fails after it started ends with `recording_failed`.

## Spool

A segment not acknowledged within 5 s, or produced while the agent is offline, is kept in the spool `recordings/` in the agent state directory until it is uploaded. For the device service that is the directory in [DEVICES.md](DEVICES.md#files-linux-and-macos); for a manual run as a user, `$LOCALPORT_HOME/state` or `~/.localport/state`.

The spool holds at most 32 MiB in total and stops taking writes when its filesystem has under 64 MiB free. An agent restart resumes the uploads. An entry with no accepted upload for 24 h, or of a device the local config does not serve (removed, or being removed), is deleted.
