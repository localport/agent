# Containers

The agent image `ghcr.io/localport/agent` (linux/amd64, linux/arm64, linux/arm/v7) runs tunnels and devices. Containers upgrade by pulling the new image and recreating the container.

## Sessions on a container-only host

On a host that runs only containers, `ghcr.io/localport/agent-host` runs a device whose sessions log in as host accounts under the host's PAM.

It needs `--privileged --pid=host --network=host` on rootful Docker, which gives the container root on the host. The agent inside still runs as an unprivileged account (uid 60706). Two processes keep root:

- the `localport` parent (`up` or `run`), which holds the run lock, enrols a new device and waits for the agent;
- the session launcher.

The [installation guide](https://localport.io/docs/installation#sessions-on-the-container-host) covers when to use the image, the run and compose forms, and the start-up checks (AG173 to AG179 in [ERRORS.md](ERRORS.md)).

## Join token

A container runs `up --foreground`, which enrols once, while its config volume holds no device, from `LOCALPORT_JOIN_TOKEN_FILE` or `LOCALPORT_JOIN_TOKEN`. A restarted container serves the device it holds and leaves the token unused.

On Linux and macOS the token file must pass these checks:

- It is a regular file without group or other write permission.
- It is owned by root or the account running `localport`. Any owner is accepted on a read-only mount.
- Every directory above it is owned by root or that account, without group or other write permission unless it is on a read-only mount.

Docker, Podman and Swarm secrets, Kubernetes Secret volumes and systemd credentials pass as mounted. A Compose `file:` secret is a read-only bind of the host file that keeps its owner and mode, so it passes when the host file has no group or other write permission (`chmod 600` it). Anything else is refused with `AG146` naming the rule.
