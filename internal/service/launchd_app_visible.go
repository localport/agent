package service

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// VisibleAppPath is a copy of the session app for the file picker of Full Disk
// Access, which opens /Applications. A grant to it covers the launcher at
// LaunchdAppPath, which has the same signature. Nothing runs from this copy:
// admin users can write to /Applications.
const VisibleAppPath = "/Applications/" + AppName

// errVisibleForeign is a foreign entry at the visible path.
var errVisibleForeign = errors.New("it is not a Localport app, or its signature could not be checked")

// heldPrefix starts the directory that holds an entry moved from a.visible
// until its signature is checked. removeLeftovers does not match it.
const heldPrefix = ".held-"

// placeVisible writes the bundle to a.visible, replacing a Localport app there.
// Any other entry stays and is errVisibleForeign. The bundle is verified beside
// a.path, where only root can write. The caller holds the install lock.
func (a sessionApp) placeVisible(ctx context.Context) error {
	staged, err := os.MkdirTemp(filepath.Dir(a.path), ".staged-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(staged)
	bundle := filepath.Join(staged, AppName)
	if err := a.extract(bundle); err != nil {
		return err
	}
	if err := a.verify(ctx, bundle); err != nil {
		return err
	}
	if err := a.removeVisible(ctx); err != nil {
		return err
	}
	return renameNew(bundle, a.visible)
}

// removeVisible removes the Localport app at a.visible. Any other entry stays
// and is errVisibleForeign. An admin user could swap the entry after the check,
// so it is moved to a root-only directory and checked again there, as is one an
// interrupted run left. The caller holds the install lock.
func (a sessionApp) removeVisible(ctx context.Context) error {
	parent := filepath.Dir(a.path)
	var result error
	if _, err := os.Lstat(a.visible); err == nil {
		if a.isLocalport(ctx, a.visible) {
			dir, err := os.MkdirTemp(parent, heldPrefix)
			if err != nil {
				return err
			}
			// A failed move leaves dir empty, which settle removes.
			if err := os.Rename(a.visible, filepath.Join(dir, AppName)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				result = err
			}
		} else {
			result = errVisibleForeign
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	held, err := filepath.Glob(filepath.Join(parent, heldPrefix+"*"))
	if err != nil {
		return err
	}
	for _, dir := range held {
		// An error that names a kept entry says more than errVisibleForeign.
		if err := a.settle(ctx, dir); err != nil && (result == nil || errors.Is(result, errVisibleForeign)) {
			result = err
		}
	}
	return result
}

// settle deletes the held directory dir when its entry is a Localport app and
// otherwise moves the entry back to a.visible: errVisibleForeign. If it cannot
// go back, it stays in dir and the error names dir.
func (a sessionApp) settle(ctx context.Context, dir string) error {
	entry := filepath.Join(dir, AppName)
	if _, err := os.Lstat(entry); errors.Is(err, fs.ErrNotExist) {
		return os.Remove(dir)
	}
	if a.isLocalport(ctx, entry) {
		// Renamed first: a half-deleted bundle fails the signature check, so an
		// interrupted delete must be left to removeLeftovers.
		doomed := filepath.Join(filepath.Dir(dir), ".staged-"+strings.TrimPrefix(filepath.Base(dir), heldPrefix))
		if err := os.Rename(dir, doomed); err != nil {
			return err
		}
		return os.RemoveAll(doomed)
	}
	if err := renameNew(entry, a.visible); err != nil {
		return fmt.Errorf("the file or app that was there is kept at %s: %w", entry, err)
	}
	_ = os.Remove(dir)
	return errVisibleForeign
}

// isLocalport reports whether path is a real directory signed as the session
// app, by any certificate.
func (a sessionApp) isLocalport(ctx context.Context, path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.IsDir() && a.identify(ctx, path) == nil
}

// placeWarning is the line for a visible copy install did not write.
func (a sessionApp) placeWarning(err error) string {
	if errors.Is(err, errVisibleForeign) || errors.Is(err, fs.ErrExist) {
		return fmt.Sprintf("%s was not written: %v. Move it away, then run localport service install, to grant Full Disk Access to Localport", a.visible, err)
	}
	return fmt.Sprintf("%s was not written: %v. The device service works without it; run localport service install again to grant Full Disk Access to Localport", a.visible, err)
}

// removeWarning is the line for a visible entry uninstall did not remove.
func (a sessionApp) removeWarning(err error) string {
	if errors.Is(err, errVisibleForeign) {
		return fmt.Sprintf("%s was left in place: %v. If it is Localport, delete it in Finder", a.visible, err)
	}
	return fmt.Sprintf("removing %s failed: %v", a.visible, err)
}
