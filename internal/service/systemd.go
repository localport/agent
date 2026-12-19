package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/localport/agent/internal/agentaccount"
	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/launcher"
	"github.com/localport/agent/internal/security"
)

// SystemdUnit is the device service's systemd unit name.
const SystemdUnit = "localport-device.service"

// The session launcher's units: two sockets systemd binds and the root
// service it starts on the first connection to either.
const (
	SystemdLauncherSocket  = "localport-session.socket"
	SystemdStatusSocket    = "localport-status.socket"
	SystemdLauncherService = "localport-session.service"
)

// systemdUnitNames are the four units, the agent first.
var systemdUnitNames = []string{SystemdUnit, SystemdLauncherSocket, SystemdStatusSocket, SystemdLauncherService}

// PackageExecutable is the agent binary the deb and rpm packages install and
// their units run.
const PackageExecutable = "/usr/bin/localport"

// Unit directories in systemd's search order: administrator overrides, local
// installs, distribution packages.
const (
	systemdEtcDir    = "/etc/systemd/system"
	systemdLocalDir  = "/usr/local/lib/systemd/system"
	systemdVendorDir = "/usr/lib/systemd/system"
)

// systemdDirs are the unit directories; tests point them at temporary ones.
type systemdDirs struct{ etc, local, vendor string }

// systemdDeviceDir is the device directory the agent unit names.
var systemdDeviceDir = filepath.Join("/etc", security.DeviceDirName)

// systemd manages the device service and the session launcher as systemd
// units. In package mode the deb or rpm package owns the units in dirs.vendor
// and the manager only enables, starts and stops them. In tarball mode the
// manager writes and removes the units itself (tarballDir). In dirs.etc it
// touches only its own fallback units and enablement links; masks, drop-ins
// and `systemctl edit --full` copies are the administrator's.
type systemd struct {
	dirs      systemdDirs
	pkg       bool
	systemctl string
	run       runner
	// deviceDir holds the SocketDigestName record.
	deviceDir string
}

// detectSystemd builds the manager: package mode when dirs.vendor holds an
// agent unit of ours (unitOurs), tarball mode otherwise.
func detectSystemd(dirs systemdDirs, systemctl string, run runner) (systemd, error) {
	_, pkg, err := unitOurs(filepath.Join(dirs.vendor, SystemdUnit))
	if err != nil {
		return systemd{}, err
	}
	return systemd{dirs: dirs, pkg: pkg, systemctl: systemctl, run: run, deviceDir: systemdDeviceDir}, nil
}

func (s systemd) Name() string { return SystemdUnit }

func (s systemd) StopCommand() string { return "systemctl stop " + SystemdUnit }

func (s systemd) RestartCommand() string { return "systemctl restart " + SystemdUnit }

// unitPaths are the paths of the four units in dir, in systemdUnitNames order.
func unitPaths(dir string) []string {
	paths := make([]string, len(systemdUnitNames))
	for i, name := range systemdUnitNames {
		paths[i] = filepath.Join(dir, name)
	}
	return paths
}

// tarballDir is the directory holding the tarball install's units: dirs.local
// when any unit of ours is there, else dirs.etc (the fallback when /usr/local
// is read-only), else "". A foreign agent unit in dirs.local is
// ErrForeignUnit, since systemd would load it instead of ours.
func (s systemd) tarballDir() (string, error) {
	exists, err := unitOwned(filepath.Join(s.dirs.local, SystemdUnit))
	if err != nil {
		return "", err
	}
	if exists {
		return s.dirs.local, nil
	}
	for _, dir := range []string{s.dirs.local, s.dirs.etc} {
		path, err := installUnit(dir)
		if err != nil {
			return "", err
		}
		if path != "" {
			return dir, nil
		}
	}
	return "", nil
}

// installUnit is the first of the four units in dir that is ours, or "".
func installUnit(dir string) (string, error) {
	for _, path := range unitPaths(dir) {
		_, ours, err := unitOurs(path)
		if err != nil {
			return "", err
		}
		if ours {
			return path, nil
		}
	}
	return "", nil
}

// installBinary is the agent binary the units of ours in dir run: the agent
// unit's program, or, when that unit is masked, the one beside the launcher
// service's program; "" when neither names one.
func installBinary(dir string) (string, error) {
	for _, name := range []string{SystemdUnit, SystemdLauncherService} {
		path := filepath.Join(dir, name)
		_, ours, err := unitOurs(path)
		if err != nil {
			return "", err
		}
		if !ours {
			continue
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return "", errDefinition.With(err, "read "+path)
		}
		program := unitExecStart(content)
		if program == "" {
			continue
		}
		if name == SystemdLauncherService {
			program = filepath.Join(filepath.Dir(program), "localport")
		}
		return program, nil
	}
	return "", nil
}

// unitOurs reports whether the unit file at path exists and is ours: it
// carries the marker and the unitDirLine of its own directory. A mask counts
// as no file.
func unitOurs(path string) (exists, ours bool, err error) {
	if isMask(path) {
		return false, false, nil
	}
	content, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, false, nil
	}
	if err != nil {
		return false, false, errDefinition.With(err, "read "+path)
	}
	return true, hasLine(content, systemdMarker) && hasLine(content, unitDirLine(filepath.Dir(path))), nil
}

// unitOwned reports whether the unit file at path exists. A file localport did
// not write is ErrForeignUnit.
func unitOwned(path string) (bool, error) {
	exists, ours, err := unitOurs(path)
	if err == nil && exists && !ours {
		err = ErrForeignUnit.With(nil, fmt.Sprintf("%s; move it aside or remove it, then run the command again", path))
	}
	return exists, err
}

// isMask reports whether path is a mask as systemd defines one: a link to
// /dev/null or an empty file.
func isMask(path string) bool {
	fi, err := os.Stat(path)
	if err != nil {
		return false
	}
	if fi.Mode().IsRegular() {
		return fi.Size() == 0
	}
	null, err := os.Stat(os.DevNull)
	return err == nil && os.SameFile(fi, null)
}

// unitDir is the directory of the mode's units: dirs.vendor in package mode,
// tarballDir in tarball mode ("" before an install).
func (s systemd) unitDir() (string, error) {
	if s.pkg {
		return s.dirs.vendor, nil
	}
	return s.tarballDir()
}

// checkFiles refuses a foreign unit file in the mode's directory, or in
// dirs.local before a tarball install, where Install writes.
func (s systemd) checkFiles() error {
	dir, err := s.unitDir()
	if err != nil {
		return err
	}
	if dir == "" {
		dir = s.dirs.local
	}
	return checkUnitFiles(dir)
}

// checkUnitFiles refuses, before anything is written, when any of the four
// unit files in dir exists and is not ours, so no write leaves a partial set.
func checkUnitFiles(dir string) error {
	for _, path := range unitPaths(dir) {
		if _, err := unitOwned(path); err != nil {
			return err
		}
	}
	return nil
}

// ErrOtherInstall refuses to act on a device service another install owns.
var ErrOtherInstall = errcode.New(errcode.OtherInstall)

// tarballService returns the first unit of ours in dirs.local or dirs.etc and
// the agent binary it runs. Checking all four units keeps a masked agent unit
// from hiding a binary install beside the package.
func (s systemd) tarballService() (path, binary string, err error) {
	for _, dir := range []string{s.dirs.local, s.dirs.etc} {
		path, err := installUnit(dir)
		if err != nil {
			return "", "", err
		}
		if path == "" {
			continue
		}
		binary, err := installBinary(dir)
		if err != nil {
			return "", "", err
		}
		if binary == "" {
			binary = "the binary of that install"
		}
		return path, binary, nil
	}
	return "", "", nil
}

// checkOwner returns ErrOtherInstall in package mode when a binary install's
// device service exists or the services are to run an exe not the package's.
func (s systemd) checkOwner(exe string) error {
	if err := s.checkNoBinaryInstall(); err != nil {
		return err
	}
	if s.pkg && exe != PackageExecutable {
		return errcode.WithRemedy(ErrOtherInstall.With(nil, fmt.Sprintf("the deb or rpm package installed the device service, which runs %s, not %s", PackageExecutable, exe)),
			"use "+PackageExecutable+", or remove the localport package before installing the service from another binary")
	}
	return nil
}

// checkNoBinaryInstall returns ErrOtherInstall in package mode when a binary
// install's device service exists beside the package's units.
func (s systemd) checkNoBinaryInstall() error {
	if !s.pkg {
		return nil
	}
	path, binary, err := s.tarballService()
	if err != nil {
		return err
	}
	if path != "" {
		uninstaller := binary
		if binaryGone(binary) {
			uninstaller = PackageExecutable
		}
		return errcode.WithRemedy(ErrOtherInstall.With(nil, fmt.Sprintf("the deb or rpm package is installed, and %s runs %s", path, binary)),
			fmt.Sprintf("remove one install: run sudo %s service uninstall, or remove the localport package", uninstaller))
	}
	return nil
}

// unitExecStart is the program of content's first ExecStart= line, "" when
// it has none.
func unitExecStart(content []byte) string {
	for line := range bytes.Lines(content) {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(string(line)), "ExecStart="); ok {
			if fields := strings.Fields(rest); len(fields) > 0 {
				return fields[0]
			}
		}
	}
	return ""
}

// Check refuses a foreign unit file and a unit systemd loads from a file other
// than ours, and returns the drop-ins and `edit --full` copies to list. A copy
// for another binary than exe is refused as stale (ErrStaleOverride). Masked
// units alone give ErrForeignUnit caused by ErrMaskedUnit, which Upgrade
// accepts. In package mode it checks ownership first (ErrOtherInstall).
func (s systemd) Check(exe string) (dropIns []string, err error) {
	if err := s.checkOwner(exe); err != nil {
		return nil, err
	}
	if err := s.checkFiles(); err != nil {
		return nil, err
	}
	dir, err := s.unitDir()
	if err != nil {
		return nil, err
	}
	var masked []string
	for _, name := range systemdUnitNames {
		out, err := s.run(context.Background(), s.systemctl, "show", "-p", "LoadState,FragmentPath,DropInPaths", name)
		if err != nil {
			return nil, err
		}
		// systemctl prints the properties in its own order: read all, then decide.
		props := map[string]string{}
		for line := range strings.SplitSeq(out, "\n") {
			key, value, _ := strings.Cut(strings.TrimSpace(line), "=")
			props[key] = value
		}
		dropIns = append(dropIns, strings.Fields(props["DropInPaths"])...)
		// A masked unit's FragmentPath is its /etc link to /dev/null.
		if props["LoadState"] == "masked" {
			masked = append(masked, name)
			continue
		}
		if fragment := props["FragmentPath"]; fragment != "" && !sameFile(fragment, dir, name) {
			override, err := s.fullCopy(dir, name, fragment, exe)
			if err != nil {
				return nil, err
			}
			if override == "" {
				return nil, ErrForeignUnit.With(nil, fmt.Sprintf("systemd loads %s from %s; remove or unmask that unit and run systemctl daemon-reload, then run the command again", name, fragment))
			}
			dropIns = append(dropIns, override)
		}
	}
	if len(masked) > 0 {
		return dropIns, ErrForeignUnit.With(ErrMaskedUnit, fmt.Sprintf("%s masked; unmask with systemctl unmask and run systemctl daemon-reload, then run the command again", strings.Join(masked, ", ")))
	}
	return dropIns, nil
}

// sameFile reports whether fragment is the unit name in dir, by file
// identity; false when dir is "" or either file cannot be read.
func sameFile(fragment, dir, name string) bool {
	if dir == "" {
		return false
	}
	a, err := os.Stat(fragment)
	if err != nil {
		return false
	}
	b, err := os.Stat(filepath.Join(dir, name))
	return err == nil && os.SameFile(a, b)
}

// fullCopy recognises fragment as an `edit --full` copy in dirs.etc: it
// carries our marker but names another directory. It returns the line Check
// lists for it, or "" when it is not one, and refuses a copy for another binary
// than exe, since systemd would keep running it.
func (s systemd) fullCopy(dir, name, fragment, exe string) (string, error) {
	if filepath.Dir(fragment) != s.dirs.etc {
		return "", nil
	}
	content, err := os.ReadFile(fragment)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", errDefinition.With(err, "read "+fragment)
	}
	if !hasLine(content, systemdMarker) || hasLine(content, unitDirLine(s.dirs.etc)) {
		return "", nil
	}
	// systemctl revert removes the copy only while a vendor unit exists.
	remove := "systemctl revert " + name
	if dir == "" {
		remove = "delete it and run systemctl daemon-reload"
	}
	if binary := unitExecStart(content); binary != "" && binary != exe {
		return "", ErrForeignUnit.With(ErrStaleOverride, fmt.Sprintf("%s is a systemctl edit --full copy of %s that runs %s, not %s; %s, or set its ExecStart with systemctl edit --full %s, then run the command again", fragment, name, binary, exe, remove, name))
	}
	return fragment + " (a systemctl edit --full copy that replaces the unit; " + remove + " to remove it)", nil
}

// Installed reports whether the device service is set up: our units in
// tarball mode; in package mode, where the units are always on disk, an
// enablement link or a running unit.
func (s systemd) Installed() (bool, error) {
	if !s.pkg {
		dir, err := s.tarballDir()
		return dir != "", err
	}
	if err := s.checkNoBinaryInstall(); err != nil {
		return false, err
	}
	return s.enabledOrRunning(context.Background())
}

// StatusPathOwned is Installed: the agent and the launcher install together.
func (s systemd) StatusPathOwned() (bool, error) { return s.Installed() }

// enabledOrRunning reports whether any of the four units has an enablement
// link or runs.
func (s systemd) enabledOrRunning(ctx context.Context) (bool, error) {
	links, err := s.enablementLinks()
	if err != nil || len(links) > 0 {
		return len(links) > 0, err
	}
	running, _, err := s.unitStates(ctx)
	if err != nil {
		return false, err
	}
	for _, name := range systemdUnitNames {
		if running[name] {
			return true, nil
		}
	}
	return false, nil
}

// enablementLinks are the symlinks named after one of the four units in a
// *.wants or *.requires directory of dirs.etc. They are found on disk because
// a mask hides them from is-enabled and `disable` leaves them.
func (s systemd) enablementLinks() ([]string, error) {
	entries, err := os.ReadDir(s.dirs.etc)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, errDefinition.With(err, "read "+s.dirs.etc)
	}
	var links []string
	for _, e := range entries {
		if !e.IsDir() || !strings.HasSuffix(e.Name(), ".wants") && !strings.HasSuffix(e.Name(), ".requires") {
			continue
		}
		for _, name := range systemdUnitNames {
			link := filepath.Join(s.dirs.etc, e.Name(), name)
			fi, err := os.Lstat(link)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, errDefinition.With(err, "read "+link)
			}
			if fi.Mode()&fs.ModeSymlink != 0 {
				links = append(links, link)
			}
		}
	}
	return links, nil
}

// removeEnablementLinks removes the enablement links `disable` leaves for a masked unit.
func (s systemd) removeEnablementLinks() error {
	links, err := s.enablementLinks()
	if err != nil {
		return err
	}
	for _, link := range links {
		if err := os.Remove(link); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return errDefinition.With(err, "remove "+link)
		}
	}
	return nil
}

// MainPID returns the agent's process id, or 0 unless the unit is active.
func (s systemd) MainPID(ctx context.Context) (int, error) {
	out, err := s.run(ctx, s.systemctl, "show", "-p", "MainPID,ActiveState", SystemdUnit)
	if err != nil {
		return 0, err
	}
	pid, active := 0, false
	for line := range strings.SplitSeq(out, "\n") {
		key, value, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch key {
		case "ActiveState":
			active = value == "active"
		case "MainPID":
			if pid, err = strconv.Atoi(value); err != nil {
				return 0, errManager.With(err, fmt.Sprintf("systemctl show %s: MainPID %q", SystemdUnit, value))
			}
		}
	}
	if !active {
		return 0, nil
	}
	return pid, nil
}

// Install writes the units (tarball mode only), then enables and (re)starts
// the launcher sockets and the agent. Active sockets whose definition differs
// from the recorded digest are stopped and started again, since
// `enable --now` would leave them on the old one. A running launcher restarts
// in place and its sessions survive (KillMode=process). While a launcher unit
// is masked the sockets are not restarted, and a stale record is removed so
// the next Upgrade restarts them.
func (s systemd) Install(ctx context.Context, exe string) error {
	if err := s.checkOwner(exe); err != nil {
		return err
	}
	if err := s.checkFiles(); err != nil {
		return err
	}
	if !s.pkg {
		if err := s.writeUnits(exe); err != nil {
			return err
		}
	}
	running, masked, err := s.unitStates(ctx)
	if err != nil {
		return err
	}
	if err := s.sequence(ctx, []string{"daemon-reload"}); err != nil {
		return err
	}
	sockets := activeSockets(running)
	launcherMasked := slices.ContainsFunc([]string{SystemdLauncherSocket, SystemdStatusSocket, SystemdLauncherService}, func(u string) bool { return masked[u] })
	if len(sockets) > 0 && !launcherMasked {
		digest, digestErr := s.socketDigest(ctx)
		if digestErr == nil && digest == s.recordedSocketDigest() {
			return s.sequence(ctx, installSteps()...)
		}
		var steps [][]string
		if running[SystemdUnit] {
			steps = append(steps, []string{"stop", SystemdUnit})
		}
		steps = append(steps,
			append([]string{"stop"}, sockets...),
			[]string{"enable", SystemdLauncherSocket, SystemdStatusSocket},
			[]string{"start", SystemdLauncherSocket, SystemdStatusSocket, SystemdLauncherService},
			[]string{"enable", SystemdUnit},
			[]string{"start", SystemdUnit},
		)
		if err := s.sequence(ctx, steps...); err != nil {
			return err
		}
		if digestErr != nil {
			return digestErr
		}
		return s.recordSocketDigest(digest)
	}
	if err := s.sequence(ctx, installSteps()...); err != nil {
		return err
	}
	digest, err := s.socketDigest(ctx)
	if err != nil {
		return err
	}
	if len(sockets) > 0 && digest != s.recordedSocketDigest() {
		return s.removeSocketDigest()
	}
	return s.recordSocketDigest(digest)
}

// installSteps start inactive launcher sockets, restart a running launcher
// and (re)start the agent; an active socket keeps its definition.
func installSteps() [][]string {
	return [][]string{
		{"enable", "--now", SystemdLauncherSocket, SystemdStatusSocket},
		{"try-restart", SystemdLauncherService},
		{"enable", SystemdUnit},
		// restart starts a stopped unit and restarts a running one, so a
		// reinstall or an upgrade runs the new definition and binary.
		{"restart", SystemdUnit},
	}
}

// activeSockets names the running launcher sockets, in a fixed order.
func activeSockets(running map[string]bool) []string {
	var sockets []string
	for _, u := range []string{SystemdLauncherSocket, SystemdStatusSocket} {
		if running[u] {
			sockets = append(sockets, u)
		}
	}
	return sockets
}

// SocketDigestName records the digest of the running launcher sockets'
// definition in the device directory (root, 0600), so Upgrade restarts them
// only when it changes. It is kept out of the agent-owned StateDirectory: a
// forged record would skip a socket change.
const SocketDigestName = "launcher-sockets.sha256"

// socketDigest is the SHA-256 of the sockets' effective definitions,
// drop-ins included. Call it after daemon-reload.
func (s systemd) socketDigest(ctx context.Context) (string, error) {
	out, err := s.run(ctx, s.systemctl, "cat", SystemdLauncherSocket, SystemdStatusSocket)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(out))
	return hex.EncodeToString(sum[:]), nil
}

func (s systemd) socketDigestPath() string { return filepath.Join(s.deviceDir, SocketDigestName) }

// recordSocketDigest replaces the record with digest. Without a device
// directory nothing is recorded, and the next Upgrade restarts the sockets.
// The caller holds the service-definition lock.
func (s systemd) recordSocketDigest(digest string) error {
	if _, err := os.Lstat(s.deviceDir); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err := security.WritePrivateFileAtomic(s.socketDigestPath(), []byte(digest+"\n")); err != nil {
		return errDefinition.With(err, "record the launcher socket definitions")
	}
	return nil
}

// recordedSocketDigest is the recorded digest, or "" when there is none or it
// cannot be read, which makes Upgrade restart the sockets.
func (s systemd) recordedSocketDigest() string {
	b, err := security.ReadPrivateFile(s.socketDigestPath())
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// removeSocketDigest removes the record; a missing one is not an error.
func (s systemd) removeSocketDigest() error {
	if err := os.Remove(s.socketDigestPath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return errDefinition.With(err, "remove "+s.socketDigestPath())
	}
	return nil
}

// writeUnit writes one unit file; tests replace it to fail a write.
var writeUnit = writeOwned

// writeUnits writes the units for exe into tarballDir, else dirs.local, or
// dirs.etc when /usr/local is read-only.
func (s systemd) writeUnits(exe string) error {
	dir, err := s.tarballDir()
	if err != nil {
		return err
	}
	if dir == "" {
		err := writeUnitFiles(s.dirs.local, exe)
		if !errors.Is(err, syscall.EROFS) {
			return err
		}
		dir = s.dirs.etc
	}
	return writeUnitFiles(dir, exe)
}

// writeUnitFiles writes the four units into dir, creating it when missing. It
// refuses before the first write when any unit there is foreign, and leaves
// masks in place.
func writeUnitFiles(dir, exe string) error {
	files, err := systemdUnits(dir, exe)
	if err != nil {
		return err
	}
	if err := checkUnitFiles(dir); err != nil {
		return err
	}
	if err := mkdirAllMode(dir, 0o755); err != nil {
		return errDefinition.With(err, "create "+dir)
	}
	for i, path := range unitPaths(dir) {
		if isMask(path) {
			continue
		}
		if err := writeUnit(path, unitDirLine(dir), files[systemdUnitNames[i]]); err != nil {
			return err
		}
	}
	return nil
}

// mkdirAllMode creates dir and its missing parents with mode, whatever the
// umask; an existing directory is left as it is.
func mkdirAllMode(dir string, mode os.FileMode) error {
	fi, err := os.Stat(dir)
	if err == nil {
		if !fi.IsDir() {
			return &fs.PathError{Op: "mkdir", Path: dir, Err: syscall.ENOTDIR}
		}
		return nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := mkdirAllMode(filepath.Dir(dir), mode); err != nil {
		return err
	}
	if err := os.Mkdir(dir, mode); err != nil {
		return err
	}
	return os.Chmod(dir, mode)
}

// Running names the running units, masked ones left out. Like Upgrade, it
// refuses another install's units before it asks systemd.
func (s systemd) Running(ctx context.Context) ([]string, error) {
	if err := s.checkNoBinaryInstall(); err != nil {
		return nil, err
	}
	running, _, err := s.unitStates(ctx)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(slices.Clone(systemdUnitNames), func(u string) bool { return !running[u] }), nil
}

// Upgrade writes the units (tarball mode only), reloads systemd and restarts the
// units in names, masked ones left out: the agent stops, the launcher restarts,
// the agent starts. With unchanged socket definitions only the launcher service
// restarts and the sockets keep queueing connections; otherwise the running
// sockets stop and one start brings them and the launcher back. Restarting
// each socket instead would start the launcher once per unit on systemd
// before 262 and hit its start rate limit. While any launcher unit is masked
// none of them is touched, since the launcher Requires both sockets.
func (s systemd) Upgrade(ctx context.Context, exe string, names []string) error {
	if err := s.checkOwner(exe); err != nil {
		return err
	}
	if err := s.checkFiles(); err != nil {
		return err
	}
	_, masked, err := s.unitStates(ctx)
	if err != nil {
		return err
	}
	running := map[string]bool{}
	for _, name := range names {
		running[name] = !masked[name]
	}
	if !s.pkg {
		if err := s.writeUnits(exe); err != nil {
			return err
		}
	}
	steps := [][]string{{"daemon-reload"}}
	if running[SystemdUnit] {
		steps = append(steps, []string{"stop", SystemdUnit})
	}
	if err := s.sequence(ctx, steps...); err != nil {
		return err
	}
	launcherUnits := []string{SystemdLauncherSocket, SystemdStatusSocket, SystemdLauncherService}
	// Launcher and digest failures leave the old record or none, which the
	// next Upgrade handles; they are reported after the agent starts again.
	var launcherErr error
	if !slices.ContainsFunc(launcherUnits, func(u string) bool { return masked[u] }) {
		digest, err := s.socketDigest(ctx)
		unchanged := err == nil && digest == s.recordedSocketDigest()
		launcherErr = s.sequence(ctx, launcherRestart(running, unchanged)...)
		switch {
		case launcherErr != nil:
		case err != nil:
			launcherErr = err
		default:
			launcherErr = s.recordSocketDigest(digest)
		}
	}
	if running[SystemdUnit] {
		if err := s.sequence(ctx, []string{"start", SystemdUnit}); err != nil {
			return errors.Join(err, launcherErr)
		}
	}
	return launcherErr
}

// launcherRestart returns the steps that restart the running launcher units,
// starting the launcher at most once. Stopping the sockets also stops the
// service through Requires=.
func launcherRestart(running map[string]bool, socketsUnchanged bool) [][]string {
	sockets := activeSockets(running)
	service := running[SystemdLauncherService]
	switch {
	case socketsUnchanged || len(sockets) == 0:
		if service {
			return [][]string{{"restart", SystemdLauncherService}}
		}
		return nil
	case service:
		return [][]string{append([]string{"stop"}, sockets...), append(append([]string{"start"}, sockets...), SystemdLauncherService)}
	default:
		return [][]string{append([]string{"stop"}, sockets...), append([]string{"start"}, sockets...)}
	}
}

// systemdRunning are the ActiveState values of a unit Upgrade restarts:
// activating covers a start in progress and a unit waiting to restart after
// a crash (SubState auto-restart). deactivating is a stop someone asked for.
var systemdRunning = []string{"active", "activating", "reloading"}

// unitStates reads the active and load state of the four units in one
// systemctl show. A masked unit is never reported running, since systemctl
// refuses to start or restart it.
func (s systemd) unitStates(ctx context.Context) (running, masked map[string]bool, err error) {
	names := []string{SystemdUnit, SystemdLauncherSocket, SystemdStatusSocket, SystemdLauncherService}
	out, err := s.run(ctx, s.systemctl, append([]string{"show", "-p", "Id,ActiveState,LoadState"}, names...)...)
	if err != nil {
		return nil, nil, err
	}
	running, masked = map[string]bool{}, map[string]bool{}
	seen := 0
	for block := range strings.SplitSeq(strings.TrimSpace(out), "\n\n") {
		id, state, load := "", "", ""
		for line := range strings.SplitSeq(block, "\n") {
			key, value, _ := strings.Cut(strings.TrimSpace(line), "=")
			switch key {
			case "Id":
				id = value
			case "ActiveState":
				state = value
			case "LoadState":
				load = value
			}
		}
		if !slices.Contains(names, id) || state == "" || load == "" {
			return nil, nil, errManager.With(nil, fmt.Sprintf("systemctl show: unexpected block %q", block))
		}
		masked[id] = load == "masked"
		running[id] = !masked[id] && slices.Contains(systemdRunning, state)
		seen++
	}
	if seen != len(names) {
		return nil, nil, errManager.With(nil, fmt.Sprintf("systemctl show: %d unit blocks, want %d", seen, len(names)))
	}
	return running, masked, nil
}

func (s systemd) Restart(ctx context.Context) error {
	_, err := s.run(ctx, s.systemctl, "restart", SystemdUnit)
	return err
}

// Reload makes the agent re-read its config (ExecReload sends SIGHUP).
func (s systemd) Reload(ctx context.Context) error {
	_, err := s.run(ctx, s.systemctl, "reload", SystemdUnit)
	return err
}

// KeptOverrides lists the administrator's files in dirs.etc that Uninstall
// leaves and systemd keeps loading: foreign units under the four names, such
// as `edit --full` copies, and their drop-ins. Masks are left out.
func (s systemd) KeptOverrides() ([]string, error) {
	var kept []string
	for _, name := range systemdUnitNames {
		path := filepath.Join(s.dirs.etc, name)
		exists, ours, err := unitOurs(path)
		if err != nil {
			return nil, err
		}
		if exists && !ours {
			kept = append(kept, path)
		}
		dropIns, err := filepath.Glob(filepath.Join(s.dirs.etc, name+".d", "*.conf"))
		if err != nil {
			return nil, errDefinition.With(err, "list "+path+".d")
		}
		kept = append(kept, dropIns...)
	}
	return kept, nil
}

// Uninstall stops and disables the agent and the launcher, removes the
// enablement links a mask leaves, and in tarball mode removes the units; the
// package's units stay for the package manager, and administrator overrides
// stay (KeptOverrides). Running sessions end with the agent. In package mode,
// while a binary install's service exists, it changes nothing, since systemctl
// would stop that service by name, and returns ErrNotInstalled caused by
// ErrOtherInstall; a service whose binary is gone is removed.
func (s systemd) Uninstall(ctx context.Context) error {
	if s.pkg {
		path, binary, err := s.tarballService()
		if err != nil {
			return err
		}
		if path != "" && binaryGone(binary) {
			return s.UninstallBinary(ctx)
		}
		if path != "" {
			return leftToBinary(path, binary)
		}
	}
	if err := s.checkFiles(); err != nil {
		return err
	}
	dir, err := s.unitDir()
	if err != nil {
		return err
	}
	installed := dir != ""
	if s.pkg {
		installed, err = s.enabledOrRunning(ctx)
		if err != nil {
			return err
		}
	}
	if !installed {
		return ErrNotInstalled
	}
	if err := s.sequence(ctx,
		[]string{"disable", "--now", SystemdUnit},
		[]string{"disable", "--now", SystemdLauncherSocket, SystemdStatusSocket},
		[]string{"stop", SystemdLauncherService},
	); err != nil {
		return err
	}
	if err := s.removeEnablementLinks(); err != nil {
		return err
	}
	if err := s.removeSocketDigest(); err != nil {
		return err
	}
	if !s.pkg {
		for _, path := range unitPaths(dir) {
			if isMask(path) {
				continue
			}
			if err := removeOwned(path, unitDirLine(dir)); err != nil && !errors.Is(err, ErrNotInstalled) {
				return err
			}
		}
	}
	_, err = s.run(ctx, s.systemctl, "daemon-reload")
	return err
}

// UninstallBinary is Uninstall for a binary install's service beside the
// package: its units go, and the package's stay disabled.
func (s systemd) UninstallBinary(ctx context.Context) error {
	s.pkg = false
	return s.Uninstall(ctx)
}

func (s systemd) sequence(ctx context.Context, steps ...[]string) error {
	for _, args := range steps {
		if _, err := s.run(ctx, s.systemctl, args...); err != nil {
			return err
		}
	}
	return nil
}

// systemdSafePath is what ExecStart carries unquoted: no whitespace, quotes,
// backslashes, or the % and $ systemd expands.
var systemdSafePath = regexp.MustCompile(`^/[A-Za-z0-9._+@/-]+$`)

// launcherSELinuxContext is the launcher unit's SELinuxContext=: the session
// domain with the full range the helper needs to enter user domains, as
// sshd runs (internal/service/selinux/localport.cil).
const launcherSELinuxContext = "-system_u:system_r:localport_session_t:s0-s0:c0.c1023"

// unitDirLine marks a unit file written for dir as ours. An `edit --full`
// copy keeps the line of the directory it was copied from.
func unitDirLine(dir string) string { return "X-Localport-Unit-Dir=" + dir }

// systemdUnits are the four unit files, written for dir, for the agent and
// the launcher at exe, by unit name.
func systemdUnits(dir, exe string) (map[string][]byte, error) {
	if !systemdSafePath.MatchString(exe) {
		return nil, ErrUnsafeExecutable.With(nil, fmt.Sprintf("%q (systemd needs an absolute path of letters, digits and ._+@/-)", exe))
	}
	header := systemdMarker + "\n" + unitDirLine(dir)
	identityDir := filepath.Join(systemdDeviceDir, "identity")
	runLock := filepath.Join(systemdDeviceDir, "run.lock")
	return map[string][]byte{
		SystemdUnit: fmt.Appendf(nil, `# localport service uninstall stops and disables this service.
# Configure the devices with localport set; %[2]s/agent.yaml
# holds their settings and %[3]s their private keys,
# so keep that directory out of backups and configuration management.

[Unit]
%[1]s
Description=Localport fleet device agent
Documentation=https://localport.io/docs
After=network-online.target %[6]s
Wants=network-online.target %[6]s

[Service]
User=%[7]s
Group=%[7]s
ExecStart=%[4]s run --service
# localport set changes the config and reloads; the agent applies the
# changed devices only.
ExecReload=/bin/kill -HUP $MAINPID
Restart=always
RestartSec=5
TimeoutStopSec=%[8]d
UMask=0077

# A core dump would hold TLS session keys and session traffic.
LimitCORE=0
# Each forwarded port and session holds descriptors; the system call filter
# below keeps Go from raising its own soft limit.
LimitNOFILE=%[9]d
# The agent starts no session itself: the root launcher behind
# %[6]s does, outside this sandbox.
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
# "-": a path that does not exist yet does not fail the start. The
# identity directory is root's: the agent reaches its keys only through
# the launcher.
ReadWritePaths=-%[5]s
# The agent state directory %[10]s (recording spool, desktop key
# pins, sessions locks), created owned by the agent account.
StateDirectory=%[11]s
StateDirectoryMode=0700
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
PrivateIPC=yes
RemoveIPC=yes
ProtectProc=invisible
ProcSubset=pid
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
LockPersonality=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
RestrictNamespaces=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
SystemCallErrorNumber=EPERM

[Install]
WantedBy=multi-user.target
`, header, systemdDeviceDir, identityDir, exe, runLock, SystemdLauncherSocket, agentaccount.Linux, stopBudgetSeconds, agentOpenFiles,
			varLibStateDir, filepath.Base(varLibStateDir)),

		SystemdLauncherSocket: fmt.Appendf(nil, `# localport service uninstall stops and disables this socket.

[Unit]
%[1]s
Description=Localport session launcher socket
Documentation=https://localport.io/docs

[Socket]
ListenStream=%[2]s
FileDescriptorName=session
SocketUser=root
SocketGroup=%[3]s
SocketMode=0660
# The directory systemd creates is root:root; the socket's mode and group
# are the access control.
DirectoryMode=0755
# A stopped socket leaves no file behind (uninstall, upgrade restart).
RemoveOnStop=yes

[Install]
WantedBy=sockets.target
`, header, launcher.LinuxSocketPath, agentaccount.Linux),

		SystemdStatusSocket: fmt.Appendf(nil, `# localport service uninstall stops and disables this socket.

[Unit]
%[1]s
Description=Localport device status socket
Documentation=https://localport.io/docs

[Socket]
ListenStream=%[2]s
FileDescriptorName=status
SocketUser=root
SocketGroup=%[3]s
SocketMode=0660
DirectoryMode=0755
# A stopped socket leaves no file behind (uninstall, upgrade restart).
RemoveOnStop=yes
Service=%[4]s

[Install]
WantedBy=sockets.target
`, header, launcher.LinuxStatusSocketPath, agentaccount.StatusLinux, SystemdLauncherService),

		SystemdLauncherService: fmt.Appendf(nil, `# localport service uninstall stops and disables this service.

[Unit]
%[1]s
Description=Localport session launcher
Documentation=https://localport.io/docs
Requires=%[3]s %[4]s
After=%[3]s %[4]s

[Service]
ExecStart=%[2]s %[5]s
# The agent and the launcher are one file, whose SELinux transition from
# init_t is the agent's domain; the launcher runs in its own. The leading -
# ignores a host whose policy lacks the localport module.
SELinuxContext=%[6]s
# Both sockets are passed whichever one starts the launcher; it tells them
# apart by FileDescriptorName.
Sockets=%[3]s %[4]s
Restart=on-failure
# Sessions are children of the launcher; a stop or restart leaves them
# running, each with its own channel to the agent.
KillMode=process
# No sandboxing: every session inherits the launcher's, and a session must
# reach the network, devices and setuid programs as a login does.
`, header, exe, SystemdLauncherSocket, SystemdStatusSocket, launcher.LauncherMode, launcherSELinuxContext),
	}, nil
}
