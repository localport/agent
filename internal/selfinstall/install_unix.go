//go:build !windows

package selfinstall

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/security"
	"github.com/localport/agent/internal/service"
)

const (
	binaryName = "localport"
	// previousName is a hard link to the replaced binary, kept until the
	// services run on the new one.
	previousName = ".localport-previous"
	stagedPrefix = ".localport-staged-"
)

var (
	errNoInstallDir = errcode.New(errcode.NoInstallDir)
	errCopyFailed   = errcode.New(errcode.InstallCopyFailed)
)

// Installer installs, upgrades and removes the localport binary the services
// run. Methods that change files need root and the service-definition lock.
type Installer struct {
	// packagePath is where a system package puts the binary, "" on macOS.
	packagePath string
	// dirs are the install directories in order of preference.
	dirs []string
	// recordDir holds the install record and the upgrade journal.
	recordDir   string
	gid         int // of every file written
	checkBinary func(path string) error
	checkDir    func(dir string) error
	// self is the resolved path of the running binary, openSelf its content.
	self     func() (string, error)
	openSelf func() (*os.File, error)
	version  func(ctx context.Context, exe string) string
	// createLabelled runs create with the binary's SELinux label in force.
	createLabelled func(create func() (*os.File, error)) (*os.File, error)
	// at is called after each step of replace, for tests.
	at func(step string)
}

// Default returns the installer of this platform.
func Default() Installer {
	i := Installer{
		packagePath: service.PackageExecutable,
		dirs:        []string{"/usr/local/bin", "/opt/bin"},
		recordDir:   service.InstallRecordDir(),
		checkBinary: security.CheckServiceBinary, checkDir: security.CheckServiceDir,
		self: service.Executable, openSelf: openSelf,
		version: ReportedVersion, createLabelled: createLabelled,
		at: func(string) {},
	}
	if runtime.GOOS == "darwin" {
		i.packagePath = ""
		i.dirs = []string{"/usr/local/bin", filepath.Join(i.recordDir, "bin")}
	}
	return i
}

// Services are the caller's steps in an install.
type Services struct {
	// Check refuses a host whose services cannot run exe. It runs before the
	// policy or the binary changes.
	Check func(exe string) error
	// Policy installs this release's SELinux policy, which defines the label
	// the copy is created with.
	Policy func(ctx context.Context) error
	// PolicyOf runs exe, another release, to install its own policy.
	PolicyOf func(ctx context.Context, exe string) error
	// Running lists the running service jobs.
	Running func(ctx context.Context) ([]string, error)
	// Upgrade points the installed services at exe and restarts running. It
	// fails unless they stay up.
	Upgrade func(ctx context.Context, exe string, running []string) error
	// Restore runs exe, another release, to rewrite its own service
	// definitions and restart running.
	Restore func(ctx context.Context, exe string, running []string) error
}

// Place installs or upgrades the services' binary to the running one, whose
// release is version. A package's binary, and a root-only binary run from an
// install directory, are used in place. When the services do not come back on
// the new binary, the old one is restored. An interrupted upgrade is settled first.
func (i Installer) Place(ctx context.Context, version string, s Services) (Placement, error) {
	open, err := i.undoInterrupted()
	if err != nil {
		return Placement{}, err
	}
	p, done, err := i.place(ctx, version, open, s)
	if open == nil || done {
		return p, err
	}
	return p, errors.Join(err, i.finish(ctx, open, s))
}

// place is Place with the interrupted upgrade open, nil if none. done reports
// that open needs nothing more from this command: its jobs run, a newer journal
// lists them, or the refusal leaves it for the next command.
func (i Installer) place(ctx context.Context, version string, open *journal, s Services) (p Placement, done bool, err error) {
	self, err := i.self()
	if err != nil {
		return p, false, err
	}
	rec, err := i.readRecord()
	if err != nil {
		return p, false, err
	}
	ready := func(exe string) error {
		if err := s.Check(exe); err != nil {
			return err
		}
		return s.Policy(ctx)
	}
	if i.packagePath != "" && i.checkBinary(i.packagePath) == nil {
		p = Placement{Exe: i.packagePath, Package: true, Version: version, Running: self == i.packagePath}
		if !p.Running {
			p.Version = i.version(ctx, p.Exe)
		}
		if err := s.Check(p.Exe); err != nil {
			// ErrOtherInstall: the jobs belong to the binary install, so they
			// still have to restart.
			return p, !errors.Is(err, service.ErrOtherInstall), err
		}
		if open != nil && len(open.Running) == 0 {
			// No job to restart on the copy.
			if err := i.closeJournal(*open); err != nil {
				return p, true, err
			}
			open = nil
		}
		if p.Running {
			err = s.Policy(ctx)
		} else {
			err = s.PolicyOf(ctx, p.Exe)
		}
		return p, open == nil, err
	}
	if rec == nil && i.isCandidate(self) && i.checkBinary(self) == nil {
		p = Placement{Exe: self, Version: version, Running: true}
		return p, false, ready(p.Exe)
	}

	exe, err := i.target(rec)
	if err != nil {
		return p, false, err
	}
	src, err := i.openSelf()
	if err != nil {
		return p, false, errCopyFailed.With(err, "open the running binary")
	}
	defer src.Close()
	next := Build{Version: version}
	if next.SHA256, err = sumOf(src); err != nil {
		return p, false, errCopyFailed.With(err, "read the running binary")
	}
	installed, err := i.installedBuild(ctx, exe, rec)
	if err != nil {
		return p, false, err
	}
	p = Placement{Exe: exe, Version: version}
	replace := true
	if installed != nil {
		if replace, err = ShouldReplace(next, *installed); err != nil {
			return p, false, err
		}
	}
	if !replace {
		if err := ready(exe); err != nil {
			return p, false, err
		}
		if rec == nil || rec.SHA256 == next.SHA256 {
			return p, false, nil
		}
		// This release was copied there by hand, and the services may still run
		// the old one.
		jobs, err := s.Running(ctx)
		if err != nil {
			return p, false, err
		}
		if err := s.Upgrade(ctx, exe, jobs); err != nil {
			return p, false, err
		}
		p.Replaced = true
		return p, false, i.writeRecord(record{Path: exe, Build: next})
	}
	if err := s.Check(exe); err != nil {
		return p, false, err
	}
	journaled := false
	if err = s.Policy(ctx); err == nil {
		var jobs []string
		if jobs, err = runningWith(ctx, open, s); err == nil {
			journaled, err = i.replace(ctx, src, journal{Path: exe, Previous: installed, Next: next, Running: jobs}, s)
		}
	}
	if err != nil && !journaled && installed != nil {
		// The old binary stays, so its policy has to as well.
		err = errors.Join(err, s.PolicyOf(ctx, exe))
	}
	p.Replaced = err == nil
	return p, journaled, err
}

// runningWith returns the running jobs plus those open still has to restart.
func runningWith(ctx context.Context, open *journal, s Services) ([]string, error) {
	jobs, err := s.Running(ctx)
	if err != nil || open == nil {
		return jobs, err
	}
	for _, job := range open.Running {
		if !slices.Contains(jobs, job) {
			jobs = append(jobs, job)
		}
	}
	return jobs, nil
}

// replace puts src at j.Path and restarts the services on it, or puts the
// previous binary back. journaled reports that j was written.
func (i Installer) replace(ctx context.Context, src *os.File, j journal, s Services) (journaled bool, err error) {
	dir := filepath.Dir(j.Path)
	if err := i.ensureDir(dir); err != nil {
		return false, err
	}
	removeStaged(dir)
	staged, err := i.stage(src, dir, j.Next.SHA256)
	if err != nil {
		return false, err
	}
	defer os.Remove(staged)
	link := filepath.Join(dir, previousName)
	if err := removeFile(link); err != nil {
		return false, errCopyFailed.With(err, "")
	}
	if j.Previous != nil {
		if err := os.Link(j.Path, link); err != nil {
			return false, errCopyFailed.With(err, "keep the previous binary")
		}
	}
	i.at("linked")
	if err := i.writeJournal(j); err != nil {
		return false, err
	}
	i.at("journaled")
	if j.Previous == nil {
		if err := i.writeRecord(record{Path: j.Path, Build: j.Next}); err != nil {
			return true, err
		}
	}
	if err := os.Rename(staged, j.Path); err != nil {
		err = errCopyFailed.With(err, "")
		if j.Previous == nil {
			return true, err
		}
		return true, i.undo(ctx, j, s, err)
	}
	security.SyncDir(dir)
	i.at("renamed")
	if err := i.checkBinary(j.Path); err != nil {
		return true, i.undo(ctx, j, s, err)
	}
	if err := s.Upgrade(ctx, j.Path, j.Running); err != nil {
		return true, i.undo(ctx, j, s, err)
	}
	i.at("restarted")
	if j.Previous != nil {
		if err := i.writeRecord(record{Path: j.Path, Build: j.Next}); err != nil {
			return true, i.undo(ctx, j, s, err)
		}
	}
	i.at("committed")
	return true, i.closeJournal(j)
}

// undo restores the previous binary, restarts the jobs of j on it and returns
// cause with any error of its own. Without a previous binary the new one and the
// journal stay, and the next command restarts the jobs.
func (i Installer) undo(ctx context.Context, j journal, s Services, cause error) error {
	if j.Previous == nil {
		return errCopyFailed.With(cause, fmt.Sprintf("%s is in place, but the device services did not start on it", j.Path))
	}
	if err := i.putBack(j); err != nil {
		return errors.Join(errCopyFailed.With(cause, fmt.Sprintf("release %s", j.Next.Version)), err)
	}
	failed := errCopyFailed.With(cause, fmt.Sprintf("release %s was undone and %s is installed again", j.Next.Version, j.Previous.Version))
	return errors.Join(failed, i.finish(ctx, &j, s))
}

// putBack moves the previous binary back to j.Path unless it is still there.
func (i Installer) putBack(j journal) error {
	sum, err := FileSum(j.Path)
	if err != nil {
		return errCopyFailed.With(err, "")
	}
	if sum == j.Previous.SHA256 {
		return nil
	}
	link := filepath.Join(filepath.Dir(j.Path), previousName)
	kept, err := FileSum(link)
	if err != nil {
		return errCopyFailed.With(err, "")
	}
	if kept != j.Previous.SHA256 {
		return errCopyFailed.With(nil, fmt.Sprintf("an upgrade of %s did not finish, and %s is not the previous binary; delete %s to keep the binary in place, then run the command again", j.Path, link, i.journalPath()))
	}
	if err := os.Rename(link, j.Path); err != nil {
		return errCopyFailed.With(err, "put the previous binary back")
	}
	security.SyncDir(filepath.Dir(j.Path))
	return nil
}

// finish restarts the jobs of j on the binary at its path and closes j. On
// failure j stays open for the next command.
func (i Installer) finish(ctx context.Context, j *journal, s Services) error {
	sum, err := FileSum(j.Path)
	if err != nil {
		return errCopyFailed.With(err, "")
	}
	if sum != "" {
		if err := i.checkBinary(j.Path); err != nil {
			return err
		}
		if err := s.Restore(ctx, j.Path, j.Running); err != nil {
			return errCopyFailed.With(err, "restart the device services on "+j.Path)
		}
	}
	return i.closeJournal(*j)
}

// undoInterrupted restores the previous binary of an interrupted upgrade and
// returns its journal, whose jobs the caller restarts. It returns nil when no
// upgrade was interrupted, or when only closing the journal was left.
func (i Installer) undoInterrupted() (*journal, error) {
	j, err := i.readJournal()
	if err != nil {
		return nil, err
	}
	if j == nil {
		i.sweep()
		return nil, nil
	}
	if !i.isCandidate(j.Path) {
		return nil, errCopyFailed.With(nil, fmt.Sprintf("%s names %s, which is in no install directory; delete it, then run the command again", i.journalPath(), j.Path))
	}
	if j.Previous == nil {
		return j, nil
	}
	rec, err := i.readRecord()
	if err != nil {
		return nil, err
	}
	sum, err := FileSum(j.Path)
	if err != nil {
		return nil, errCopyFailed.With(err, "")
	}
	switch {
	case rec != nil && *rec == (record{Path: j.Path, Build: j.Next}):
		return nil, i.closeJournal(*j)
	case sum == "" || sum == j.Next.SHA256:
		return j, i.putBack(*j)
	}
	// The previous binary, or one put there by hand since.
	return j, nil
}

// Recover restores the binary of an interrupted upgrade without restarting its
// jobs. An uninstall calls it first.
func (i Installer) Recover() error {
	_, err := i.undoInterrupted()
	return err
}

// Remove deletes the copy Place made and every file beside it. It returns the
// path removed, or the path kept when the file there is not the one Place
// wrote or is outside the install directories. A binary used in place has no
// record and stays. Call Remove after Recover, once the services are gone.
func (i Installer) Remove() (removed, kept string, err error) {
	rec, err := i.readRecord()
	if err != nil && !errors.Is(err, security.ErrUntrustedPath) {
		return "", "", err
	}
	if rec != nil {
		ours, found, err := i.holdsCopy(*rec)
		switch {
		case err != nil:
			return "", "", errCopyFailed.With(err, "")
		case ours:
			if err := os.Remove(rec.Path); err != nil {
				return "", "", errCopyFailed.With(err, "")
			}
			removed = rec.Path
		case found:
			kept = rec.Path
		}
	}
	for _, path := range []string{i.journalPath(), i.recordPath(), i.intentPath()} {
		if err := removeFile(path); err != nil {
			return removed, kept, errCopyFailed.With(err, "")
		}
	}
	i.sweep()
	for _, dir := range append(slices.Clone(i.dirs), i.recordDir) {
		// os.Remove deletes only empty directories.
		if dir == i.recordDir || filepath.Dir(dir) == i.recordDir {
			_ = os.Remove(dir)
		}
	}
	return removed, kept, nil
}

// holdsCopy reports whether rec's path holds the file Place wrote (ours) or
// any file (found).
func (i Installer) holdsCopy(rec record) (ours, found bool, err error) {
	fi, err := os.Lstat(rec.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	if !fi.Mode().IsRegular() || !i.isCandidate(rec.Path) {
		return false, true, nil
	}
	sum, err := FileSum(rec.Path)
	return err == nil && sum == rec.SHA256, true, err
}

// Dirs returns the install directories in order of preference.
func (i Installer) Dirs() []string { return slices.Clone(i.dirs) }

// Installed returns the version of InstalledBuild, or "".
func (i Installer) Installed() string {
	b, _ := i.InstalledBuild()
	return b.Version
}

// InstalledBuild returns the recorded copy. It is false without a trusted
// record, and beside a package's binary, which the package manager upgrades.
func (i Installer) InstalledBuild() (Build, bool) {
	if i.packagePath != "" && i.checkBinary(i.packagePath) == nil {
		return Build{}, false
	}
	rec, err := i.readRecord()
	if err != nil || rec == nil {
		return Build{}, false
	}
	return rec.Build, true
}

// target returns the path to copy to: the recorded one, else a root-only
// localport already in an install directory, so the version rules apply
// to it, else the first writable install directory. Directories that anyone
// but root can change are skipped.
func (i Installer) target(rec *record) (string, error) {
	if rec != nil {
		if !i.isCandidate(rec.Path) {
			return "", errCopyFailed.With(nil, fmt.Sprintf("%s names %s, which is in no install directory; delete it, then run the command again", i.recordPath(), rec.Path))
		}
		return rec.Path, nil
	}
	var refused []error
	first := ""
	for _, dir := range i.dirs {
		real, existing, err := resolveDir(dir)
		if err == nil {
			err = i.checkDir(existing)
		}
		exe := filepath.Join(real, binaryName)
		if err == nil && i.checkBinary(exe) == nil {
			return exe, nil
		}
		if err == nil {
			// Root passes every permission check, but not a read-only mount.
			if err = unix.Access(existing, unix.W_OK); err != nil {
				err = &fs.PathError{Op: "write to", Path: existing, Err: err}
			}
		}
		if err != nil {
			refused = append(refused, err)
			continue
		}
		if first == "" {
			first = exe
		}
	}
	if first != "" {
		return first, nil
	}
	return "", errNoInstallDir.With(errors.Join(refused...), strings.Join(i.dirs, ", "))
}

// isCandidate reports whether path is localport in an install directory.
func (i Installer) isCandidate(path string) bool {
	return slices.ContainsFunc(i.dirs, func(dir string) bool {
		real, _, err := resolveDir(dir)
		return err == nil && path == filepath.Join(real, binaryName)
	})
}

// resolveDir resolves the links in the existing part of dir and returns this
// part as existing. /usr/local is a link on ostree hosts.
func resolveDir(dir string) (real, existing string, err error) {
	missing := ""
	for p := dir; ; p = filepath.Dir(p) {
		existing, err = filepath.EvalSymlinks(p)
		if err == nil {
			return filepath.Join(existing, missing), existing, nil
		}
		if !errors.Is(err, fs.ErrNotExist) || filepath.Dir(p) == p {
			return "", "", err
		}
		missing = filepath.Join(filepath.Base(p), missing)
	}
}

// ensureDir creates dir and its missing parents, root-owned 0755. It refuses a
// dir that anyone but root can change.
func (i Installer) ensureDir(dir string) error {
	_, existing, err := resolveDir(dir)
	if err != nil {
		return errCopyFailed.With(err, "")
	}
	if err := i.checkDir(existing); err != nil {
		return err
	}
	rest, err := filepath.Rel(existing, dir)
	if err != nil {
		return errCopyFailed.With(err, "")
	}
	if rest == "." {
		return nil
	}
	p := existing
	for name := range strings.SplitSeq(rest, string(filepath.Separator)) {
		p = filepath.Join(p, name)
		err := os.Mkdir(p, 0o755)
		if err == nil {
			err = os.Lchown(p, security.SystemOwner(), i.gid)
		}
		if err == nil {
			err = os.Chmod(p, 0o755) // the umask may have narrowed it
		}
		if err != nil {
			return errCopyFailed.With(err, "")
		}
	}
	return i.checkDir(dir)
}

// installedBuild describes the binary at exe. It returns nil without one, and for
// a binary others can change: asking its version would run it.
func (i Installer) installedBuild(ctx context.Context, exe string, rec *record) (*Build, error) {
	fi, err := os.Lstat(exe)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, errCopyFailed.With(err, "")
	}
	if !fi.Mode().IsRegular() {
		return nil, errCopyFailed.With(nil, exe+" is not a regular file; move it aside, then run the command again")
	}
	if i.checkBinary(exe) != nil {
		return nil, nil
	}
	sum, err := FileSum(exe)
	if err != nil {
		return nil, errCopyFailed.With(err, "")
	}
	if rec != nil && rec.SHA256 == sum {
		return &Build{Version: rec.Version, SHA256: sum}, nil
	}
	return &Build{Version: i.version(ctx, exe), SHA256: sum}, nil
}

// stage copies src into dir as a root-owned 0755 file, checks it against sum and
// returns its path.
func (i Installer) stage(src *os.File, dir, sum string) (path string, err error) {
	if _, err := src.Seek(0, io.SeekStart); err != nil {
		return "", errCopyFailed.With(err, "read the running binary")
	}
	f, err := i.createLabelled(func() (*os.File, error) { return os.CreateTemp(dir, stagedPrefix+"*") })
	if err != nil {
		return "", errCopyFailed.With(err, "")
	}
	defer func() {
		if err != nil {
			_ = os.Remove(f.Name())
		}
	}()
	_, err = io.Copy(f, src)
	if err == nil {
		// A setgid directory (Debian's /usr/local/bin) sets its own group.
		err = f.Chown(security.SystemOwner(), i.gid)
	}
	if err == nil {
		err = f.Chmod(0o755)
	}
	if err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return "", errCopyFailed.With(err, "")
	}
	i.at("staged")
	got, err := FileSum(f.Name())
	if err != nil {
		return "", errCopyFailed.With(err, "")
	}
	if got != sum {
		return "", errCopyFailed.With(nil, f.Name()+" does not hold what was written to it")
	}
	return f.Name(), nil
}

// removeFile deletes path if it exists.
func removeFile(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// sweep deletes what a killed run left when no journal is open. A file it
// cannot delete stays; nothing reads it.
func (i Installer) sweep() {
	for _, dir := range i.dirs {
		_ = os.Remove(filepath.Join(dir, previousName))
		removeStaged(dir)
	}
	removeStaged(i.recordDir)
}

func removeStaged(dir string) {
	left, _ := filepath.Glob(filepath.Join(dir, stagedPrefix+"*"))
	for _, path := range left {
		_ = os.Remove(path)
	}
}
