//go:build !windows

package selfinstall

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/localport/agent/internal/security"
)

// record is install.json, the copy Place made. It is world-readable.
type record struct {
	Path string `json:"path"`
	Build
}

// journal is upgrade.json, an upgrade in progress. It exists from before the
// binary at Path changes until the services run again.
type journal struct {
	Path string `json:"path"`
	// Previous is the replaced binary, nil on a first install.
	Previous *Build `json:"previous,omitempty"`
	Next     Build  `json:"next"`
	// Running lists the service jobs to restart.
	Running []string `json:"running"`
}

// intent is intent.json: up or service install asked for the device service,
// even if its install then failed. service uninstall removes it.
type intent struct {
	DeviceService bool `json:"device_service"`
}

// maxRecord bounds the read of each file.
const maxRecord = 64 << 10

func (i Installer) recordPath() string  { return filepath.Join(i.recordDir, "install.json") }
func (i Installer) journalPath() string { return filepath.Join(i.recordDir, "upgrade.json") }
func (i Installer) intentPath() string  { return filepath.Join(i.recordDir, "intent.json") }

// RecordIntent records that the device service is wanted.
func (i Installer) RecordIntent() error {
	return i.writeState(i.intentPath(), intent{DeviceService: true})
}

// RemoveIntent removes the intent, if any.
func (i Installer) RemoveIntent() error {
	if err := removeFile(i.intentPath()); err != nil {
		return errCopyFailed.With(err, "")
	}
	security.SyncDir(i.recordDir)
	return nil
}

// Intended reports whether the device service is wanted. An installed copy alone
// does not say so: up installs it before its last checks. A file that anyone but
// root can change is security.ErrUntrustedPath.
func (i Installer) Intended() (bool, error) {
	v, err := readState[intent](i.intentPath())
	return v != nil && v.DeviceService, err
}

func (i Installer) readRecord() (*record, error) { return readState[record](i.recordPath()) }

func (i Installer) readJournal() (*journal, error) { return readState[journal](i.journalPath()) }

func (i Installer) writeRecord(r record) error { return i.writeState(i.recordPath(), r) }

func (i Installer) writeJournal(j journal) error { return i.writeState(i.journalPath(), j) }

// closeJournal removes the journal, then the previous binary.
func (i Installer) closeJournal(j journal) error {
	if err := removeFile(i.journalPath()); err != nil {
		return errCopyFailed.With(err, "")
	}
	security.SyncDir(i.recordDir)
	if err := removeFile(filepath.Join(filepath.Dir(j.Path), previousName)); err != nil {
		return errCopyFailed.With(err, "")
	}
	return nil
}

// readState reads the JSON file at path, nil when there is none. It refuses
// links and files that anyone but root can change.
func readState[T any](path string) (*T, error) {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, errCopyFailed.With(err, "")
	}
	if !fi.Mode().IsRegular() {
		return nil, security.ErrUntrustedPath.With(nil, path+" is not a regular file")
	}
	f, err := security.OpenNoFollow(path)
	if err != nil {
		return nil, errCopyFailed.With(err, "")
	}
	defer f.Close()
	if fi, err = f.Stat(); err != nil {
		return nil, errCopyFailed.With(err, "")
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.Mode().IsRegular() || int(st.Uid) != security.SystemOwner() || fi.Mode()&0o022 != 0 {
		return nil, security.ErrUntrustedPath.With(nil, path+" can be changed by someone other than root")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxRecord))
	if err != nil {
		return nil, errCopyFailed.With(err, "")
	}
	v := new(T)
	if err := json.Unmarshal(raw, v); err != nil {
		return nil, errCopyFailed.With(err, fmt.Sprintf("read %s; delete it, then run the command again", path))
	}
	return v, nil
}

// writeState atomically replaces path with v as JSON, root-owned 0644.
func (i Installer) writeState(path string, v any) (err error) {
	defer func() {
		if err != nil {
			err = errCopyFailed.With(err, "write "+path)
		}
	}()
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err := os.Mkdir(i.recordDir, 0o755); err == nil {
		if err := os.Chmod(i.recordDir, 0o755); err != nil { // the umask may have narrowed it
			return err
		}
	} else if !errors.Is(err, fs.ErrExist) {
		return err
	}
	if err := security.CheckSystemDir(i.recordDir); err != nil {
		return err
	}
	f, err := os.CreateTemp(i.recordDir, stagedPrefix+"*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(raw)
	if err == nil {
		err = f.Chown(security.SystemOwner(), i.gid)
	}
	if err == nil {
		err = f.Chmod(0o644)
	}
	if err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	security.SyncDir(i.recordDir)
	return nil
}
