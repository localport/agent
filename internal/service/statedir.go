package service

// stateDirName is the agent state directory's name inside the device
// directory, where the platform keeps no separate variable-state tree for
// the service (macOS, Windows, OpenWrt).
const stateDirName = "state"

// varLibStateDir is the agent state directory under systemd and OpenRC: the
// FHS state location, which the systemd unit's StateDirectory= names.
const varLibStateDir = "/var/lib/localport"
