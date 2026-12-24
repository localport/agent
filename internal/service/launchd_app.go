package service

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/security"
)

// On macOS the session launcher runs from Localport.app, which the release CLI
// embeds (internal/macapp). A Full Disk Access grant shows as "Localport" and is
// tied to the bundle identifier and certificate, so it survives upgrades.
const (
	// AppName is the bundle's directory name.
	AppName = "Localport.app"
	// LaunchdAppPath is the installed bundle the launcher plist runs.
	LaunchdAppPath = "/Library/Application Support/Localport/" + AppName
	// AppBundleID is the bundle's CFBundleIdentifier and code signing identifier.
	AppBundleID = "io.localport.session"
	// CLIIdentifier is the CLI's code signing identifier (scripts/release/macos-sign.sh).
	CLIIdentifier = "io.localport.localport"
	// appExecutable is the localport binary inside a bundle.
	appExecutable = "Contents/MacOS/localport"
	codesignPath  = "/usr/bin/codesign"
)

var sha1Hex = regexp.MustCompile(`^[0-9a-f]{40}$`)

var errAppInvalid = errcode.New(errcode.SessionAppInvalid)

// sessionApp installs the launcher bundle. defaultApp has the real values.
type sessionApp struct {
	archive  []byte // gzip tar of the signed bundle, nil in a build without it
	path     string // where the launcher runs from
	visible  string // the copy a person selects, "" for none
	checkDir string // parent of check's scratch copy
	uid, gid int    // of every written file
	// verify requires this release's signing certificate; identify accepts any.
	verify   func(ctx context.Context, bundle string) error
	identify func(ctx context.Context, bundle string) error
	// warn reports a failure to write or remove the visible copy.
	warn func(string)
}

// AppChecker is a Manager whose Install also installs the session app. CheckApp
// refuses what Install would (AG014), before up spends a join token.
type AppChecker interface {
	CheckApp(ctx context.Context) error
}

// executable is the launcher inside the installed bundle.
func (a sessionApp) executable() string { return filepath.Join(a.path, appExecutable) }

// codeRequirement is the code requirement a Localport file signed as
// identifier must meet: that code signing identifier and, for a release
// build, the release certificate as leaf. The session app is signed as
// AppBundleID, the CLI as CLIIdentifier.
func codeRequirement(identifier, certSHA1 string) (string, error) {
	req := `identifier "` + identifier + `"`
	if certSHA1 == "" {
		return req, nil
	}
	if !sha1Hex.MatchString(certSHA1) {
		return "", errAppInvalid.With(nil, "this build names a malformed release certificate fingerprint")
	}
	return req + ` and certificate leaf = H"` + certSHA1 + `"`, nil
}

// install replaces the bundle at a.path, then the visible copy, whose failure is
// only a warning. The install lock keeps removeLeftovers off a live stage.
func (a sessionApp) install(ctx context.Context) error {
	if a.archive == nil {
		return errNoApp
	}
	parent := filepath.Dir(a.path)
	if err := a.ensureDir(parent); err != nil {
		return err
	}
	unlock, err := lockInstall(parent)
	if err != nil {
		return err
	}
	defer unlock()
	removeLeftovers(parent)
	if err := a.replace(ctx, parent); err != nil {
		return err
	}
	if a.visible != "" {
		if err := a.placeVisible(ctx); err != nil {
			a.warn(a.placeWarning(err))
		}
	}
	return nil
}

// replace stages the bundle in parent, verifies it and swaps it in with one
// rename. Files are never overwritten in place: macOS kills a launcher whose
// signed file changes under it. On failure the installed bundle is unchanged.
func (a sessionApp) replace(ctx context.Context, parent string) error {
	staged, err := os.MkdirTemp(parent, ".staged-")
	if err != nil {
		return errDefinition.With(err, "stage "+AppName)
	}
	defer os.RemoveAll(staged)
	bundle := filepath.Join(staged, AppName)
	if err := a.extract(bundle); err != nil {
		return err
	}
	if err := a.verify(ctx, bundle); err != nil {
		return err
	}
	// The old bundle ends up in the staging directory and goes with it.
	if _, err := os.Lstat(a.path); errors.Is(err, fs.ErrNotExist) {
		err = os.Rename(bundle, a.path)
		if err != nil {
			return errDefinition.With(err, "install "+a.path)
		}
		return nil
	} else if err != nil {
		return errDefinition.With(err, "inspect "+a.path)
	}
	if err := exchange(bundle, a.path); err != nil {
		return errDefinition.With(err, "replace "+a.path)
	}
	return nil
}

// errNoApp refuses a development build: only a release build embeds the app.
var errNoApp = errAppInvalid.With(nil, "this localport build has no Localport app; install a release build with the install script or Homebrew")

// CheckApp verifies a scratch copy of the embedded bundle and leaves the
// installed one alone.
func (l launchd) CheckApp(ctx context.Context) error { return l.app.check(ctx) }

func (a sessionApp) check(ctx context.Context) error {
	if a.archive == nil {
		return errNoApp
	}
	dir, err := os.MkdirTemp(a.checkDir, "localport-app-")
	if err != nil {
		return errDefinition.With(err, "check "+AppName)
	}
	defer os.RemoveAll(dir)
	bundle := filepath.Join(dir, AppName)
	if err := a.extract(bundle); err != nil {
		return err
	}
	return a.verify(ctx, bundle)
}

// A root foreground run keeps its own copy of the bundle in .run-<random>
// beside the installed one and holds .lock in it.
const (
	runCopyPrefix = ".run-"
	runLockName   = ".lock"
)

// runCopy writes and verifies a copy of the bundle for one root foreground run
// and returns its launcher. remove deletes the copy; sweepRunCopies deletes
// those of killed runs.
func (a sessionApp) runCopy(ctx context.Context) (exe string, remove func() error, err error) {
	if a.archive == nil {
		return "", nil, errNoApp
	}
	parent := filepath.Dir(a.path)
	if err := a.ensureDir(parent); err != nil {
		return "", nil, err
	}
	sweepRunCopies(parent)
	dir, err := os.MkdirTemp(parent, runCopyPrefix)
	if err != nil {
		return "", nil, errDefinition.With(err, "stage "+AppName)
	}
	lock, err := createLockedRunLock(filepath.Join(dir, runLockName))
	if err != nil {
		_ = os.RemoveAll(dir)
		return "", nil, errDefinition.With(err, "lock "+dir)
	}
	remove = func() error {
		err := os.RemoveAll(dir)
		_ = security.UnlockFile(lock)
		_ = lock.Close()
		if err != nil {
			return errDefinition.With(err, "remove "+dir)
		}
		return nil
	}
	app := sessionApp{path: filepath.Join(dir, AppName), uid: a.uid, gid: a.gid, archive: a.archive, verify: a.verify}
	if err := app.extract(app.path); err != nil {
		return "", nil, errors.Join(err, remove())
	}
	if err := app.verify(ctx, app.path); err != nil {
		return "", nil, errors.Join(err, remove())
	}
	return app.executable(), remove, nil
}

// sweepRunCopies deletes the unlocked run copies in parent. A copy without a
// lock file stays, since its run may not have locked it yet.
func sweepRunCopies(parent string) {
	dirs, _ := filepath.Glob(filepath.Join(parent, runCopyPrefix+"*"))
	for _, d := range dirs {
		f, err := os.OpenFile(filepath.Join(d, runLockName), os.O_RDWR, 0)
		if err != nil {
			continue
		}
		if held, err := security.TryLockFile(f); err == nil && held {
			_ = os.RemoveAll(d)
			_ = security.UnlockFile(f)
		}
		_ = f.Close()
	}
}

func (a sessionApp) installed() bool {
	fi, err := os.Lstat(a.path)
	return err == nil && fi.IsDir()
}

// uninstall removes the visible copy, the installed bundle and, when empty, its
// directory. Failing to remove the visible copy is only a warning.
func (a sessionApp) uninstall(ctx context.Context) error {
	parent := filepath.Dir(a.path)
	if _, err := os.Lstat(parent); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	unlock, err := lockInstall(parent)
	if err != nil {
		if _, statErr := os.Lstat(parent); errors.Is(statErr, fs.ErrNotExist) {
			return nil // a concurrent uninstall finished first
		}
		return err
	}
	defer unlock()
	removeLeftovers(parent)
	if a.visible != "" {
		if err := a.removeVisible(ctx); err != nil {
			a.warn(a.removeWarning(err))
		}
	}
	if err := os.RemoveAll(a.path); err != nil {
		return errDefinition.With(err, "remove "+a.path)
	}
	if err := os.Remove(filepath.Join(parent, installLockName)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return errDefinition.With(err, "remove "+filepath.Join(parent, installLockName))
	}
	if err := os.Remove(parent); err != nil && !errors.Is(err, fs.ErrNotExist) && !isNotEmpty(parent) {
		return errDefinition.With(err, "remove "+parent)
	}
	return nil
}

const installLockName = ".install.lock"

// openInstallLock opens the install lock file; tests replace it.
var openInstallLock = security.OpenLockFile

// lockInstall takes the install lock in dir without waiting; a held lock is
// errInstallBusy. uninstall unlinks the lock file while holding it, so a lock
// taken on an unlinked file is dropped and taken again, and a missing dir means
// an uninstall removed it: busy.
func lockInstall(dir string) (unlock func(), err error) {
	path := filepath.Join(dir, installLockName)
	busy := errInstallBusy.With(nil, "run it again once the other one finishes")
	for range 3 {
		f, err := openInstallLock(path)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, busy
		}
		if err != nil {
			return nil, errDefinition.With(err, "open "+path)
		}
		held, err := security.TryLockFile(f)
		if err != nil || !held {
			_ = f.Close()
			if err != nil {
				return nil, errDefinition.With(err, "lock "+path)
			}
			return nil, busy
		}
		release := func() {
			_ = security.UnlockFile(f)
			_ = f.Close()
		}
		if lockedAtPath(f, path) {
			return release, nil
		}
		release()
	}
	return nil, busy
}

// lockedAtPath reports whether f is still the file at path.
func lockedAtPath(f *os.File, path string) bool {
	held, err := f.Stat()
	if err != nil {
		return false
	}
	current, err := os.Lstat(path)
	return err == nil && os.SameFile(held, current)
}

// isNotEmpty reports whether dir still holds an entry.
func isNotEmpty(dir string) bool {
	entries, err := os.ReadDir(dir)
	return err == nil && len(entries) > 0
}

// removeLeftovers deletes staging directories an interrupted install left.
func removeLeftovers(parent string) {
	leftovers, _ := filepath.Glob(filepath.Join(parent, ".staged-*"))
	for _, d := range leftovers {
		_ = os.RemoveAll(d)
	}
}

// ensureDir creates dir as a real directory owned by a.uid:a.gid, mode 0755,
// and takes over an existing one.
func (a sessionApp) ensureDir(dir string) error {
	if err := os.Mkdir(dir, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
		return errDefinition.With(err, "create "+dir)
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return errDefinition.With(err, "inspect "+dir)
	}
	if !fi.IsDir() {
		return errDefinition.With(nil, dir+" is not a directory")
	}
	return a.own(dir, 0o755)
}

// own sets path's owner to a.uid:a.gid and its mode to perm.
func (a sessionApp) own(path string, perm fs.FileMode) error {
	if err := os.Lchown(path, a.uid, a.gid); err != nil {
		return errDefinition.With(err, "set the owner of "+path)
	}
	if err := os.Chmod(path, perm); err != nil {
		return errDefinition.With(err, "set the mode of "+path)
	}
	return nil
}

// extract writes the bundle in a.archive to dst, which must not exist:
// directories 0755, executables 0755, other files 0644, every entry owned
// by a.uid:a.gid. The archive holds only AppName, its directories and
// regular files; any other entry, or a name outside AppName, is refused.
func (a sessionApp) extract(dst string) error {
	zr, err := gzip.NewReader(bytes.NewReader(a.archive))
	if err != nil {
		return errAppInvalid.With(err, "read the embedded "+AppName)
	}
	tr := tar.NewReader(zr)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return zr.Close()
		}
		if err != nil {
			return errAppInvalid.With(err, "read the embedded "+AppName)
		}
		rel, ok := bundleEntry(h.Name)
		if !ok {
			return errAppInvalid.With(nil, fmt.Sprintf("the embedded %s holds %q", AppName, h.Name))
		}
		target := filepath.Join(dst, filepath.FromSlash(rel))
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.Mkdir(target, 0o700); err != nil {
				return errDefinition.With(err, "stage "+target)
			}
			if err := a.own(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			perm := fs.FileMode(0o644)
			if h.Mode&0o111 != 0 {
				perm = 0o755
			}
			if err := writeBundleFile(target, tr); err != nil {
				return err
			}
			if err := a.own(target, perm); err != nil {
				return err
			}
		default:
			return errAppInvalid.With(nil, fmt.Sprintf("the embedded %s holds %q, which is not a regular file or directory", AppName, h.Name))
		}
	}
}

// bundleEntry is name relative to AppName ("." for AppName itself), or false
// for a name outside it.
func bundleEntry(name string) (string, bool) {
	name = strings.TrimSuffix(name, "/")
	if name == AppName {
		return ".", true
	}
	rel, ok := strings.CutPrefix(name, AppName+"/")
	if !ok || !filepath.IsLocal(rel) || path.Clean(rel) != rel {
		return "", false
	}
	return rel, true
}

// writeBundleFile creates dst owner-only, failing if it exists, and copies r
// into it.
func writeBundleFile(dst string, r io.Reader) error {
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errDefinition.With(err, "stage "+dst)
	}
	if _, err := io.Copy(out, r); err != nil {
		out.Close()
		return errDefinition.With(err, "stage "+dst)
	}
	if err := out.Close(); err != nil {
		return errDefinition.With(err, "stage "+dst)
	}
	return nil
}
