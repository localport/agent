//go:build linux

package pamservice

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/localport/agent/internal/hostmode"
	"github.com/localport/agent/internal/security"
)

const (
	// ServiceFile is the service file localport writes, relative to the host
	// root. Every Linux-PAM build reads /etc/pam.d.
	ServiceFile = "/etc/pam.d/localport"
	// vendorFile is where a package may place the service instead.
	vendorFile = "/usr/lib/pam.d/localport"
)

// Outcome is what Ready did.
type Outcome int

const (
	// NoServiceDir: the host has no PAM service directory (no PAM, or
	// /etc/pam.conf only); nothing was written.
	NoServiceDir Outcome = iota
	// NotManaged: the service file belongs to a package or an administrator
	// (no record, or a file in /usr/lib/pam.d only); nothing was written.
	NotManaged
	// Current: the file holds the template; the record was brought in step
	// and a leftover ServiceFile.new removed.
	Current
	// Written: the file was absent and was written and recorded.
	Written
	// Updated: the file was unchanged since localport wrote it and the
	// template changed, so it was rewritten and recorded.
	Updated
	// Edited: an administrator changed the file; it was kept and the template
	// was written beside it as ServiceFile.new.
	Edited
)

// families maps an os-release ID or ID_LIKE entry to its template.
var families = map[string]string{
	"debian": "debian", "ubuntu": "debian",
	"rhel": "redhat", "fedora": "redhat", "centos": "redhat",
	"suse": "suse", "opensuse": "suse",
	"arch":   "arch",
	"alpine": "alpine",
}

// directStack is the template that names its modules directly, for any host
// without a family template whose includes exist.
const directStack = "alpine"

// Choose returns the template for the host at root: the family of the
// os-release ID, then of each ID_LIKE entry, taken only when every service
// file it includes exists on the host; otherwise the direct-module stack.
func Choose(root string) []byte {
	for _, id := range osIDs(root) {
		family, ok := families[id]
		if !ok {
			continue
		}
		t := template(family)
		if includesPresent(root, t) {
			return t
		}
	}
	return template(directStack)
}

// osIDs returns the os-release ID followed by its ID_LIKE entries, read from
// /etc/os-release, else /usr/lib/os-release (os-release(5)); nil when
// neither is readable.
func osIDs(root string) []string {
	var b []byte
	var err error
	for _, p := range []string{"/etc/os-release", "/usr/lib/os-release"} {
		if b, err = os.ReadFile(filepath.Join(root, p)); err == nil {
			break
		}
	}
	if err != nil {
		return nil
	}
	var id string
	var like []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		key, value, ok := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		if !ok {
			continue
		}
		value = strings.ToLower(strings.Trim(value, `"'`))
		switch key {
		case "ID":
			id = value
		case "ID_LIKE":
			like = strings.Fields(value)
		}
	}
	if id == "" {
		return like
	}
	return append([]string{id}, like...)
}

// includesPresent reports whether every service file the template includes
// (@include, include, substack) is defined on the host at root.
func includesPresent(root string, t []byte) bool {
	sc := bufio.NewScanner(bytes.NewReader(t))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		var name string
		switch {
		case len(f) >= 2 && f[0] == "@include":
			name = f[1]
		case len(f) >= 3 && (f[1] == "include" || f[1] == "substack"):
			name = f[2]
		default:
			continue
		}
		if ok, err := hostmode.DefinesPAMService(root, name); err != nil || !ok {
			return false
		}
	}
	return true
}

// Ready writes the service file on the host at root when it is absent from
// /etc/pam.d and /usr/lib/pam.d, and updates one unchanged since localport
// wrote it (its digest is at record). A recorded file that was edited is kept
// and the template goes beside it as ServiceFile.new; a file without a record
// is not managed. It never deletes the file. The caller is root and holds the
// service-definition lock. A failed first write removes its record; when that
// removal fails too, the error names it.
func Ready(root, record string) (Outcome, error) {
	switch ok, err := hostmode.HasPAMDir(root); {
	case err != nil:
		return 0, err
	case !ok:
		return NoServiceDir, nil
	}
	path := filepath.Join(root, ServiceFile)
	want := Choose(root)
	have, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		switch _, err := os.Lstat(filepath.Join(root, vendorFile)); {
		case err == nil:
			return NotManaged, nil
		case !errors.Is(err, fs.ErrNotExist):
			return 0, fmt.Errorf("inspect %s: %w", vendorFile, err)
		}
		if err := os.Mkdir(filepath.Dir(path), 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
			return 0, fmt.Errorf("create %s: %w", filepath.Dir(path), err)
		}
		// The record goes first: after a crash between the two writes the
		// file is still absent and the next run writes it, while a file
		// without a record would never be managed again.
		if err := writeRecord(record, want); err != nil {
			return 0, err
		}
		if err := writeService(path, want); err != nil {
			if rmErr := os.Remove(record); rmErr != nil && !errors.Is(rmErr, fs.ErrNotExist) {
				return 0, errors.Join(err, fmt.Errorf("remove %s: %w", record, rmErr))
			}
			return 0, err
		}
		return Written, nil
	}
	if err != nil {
		return 0, fmt.Errorf("read %s: %w", path, err)
	}
	b, err := security.ReadPrivateFile(record)
	if errors.Is(err, fs.ErrNotExist) {
		return NotManaged, nil
	}
	if err != nil {
		return 0, fmt.Errorf("read %s: %w", record, err)
	}
	recorded := strings.TrimSpace(string(b))
	switch {
	case bytes.Equal(have, want):
		if recorded != digest(want) {
			if err := writeRecord(record, want); err != nil {
				return 0, err
			}
		}
		if err := os.Remove(path + ".new"); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return 0, fmt.Errorf("remove %s.new: %w", path, err)
		}
		return Current, nil
	case digest(have) == recorded:
		if err := writeService(path, want); err != nil {
			return 0, err
		}
		return Updated, writeRecord(record, want)
	}
	if old, err := os.ReadFile(path + ".new"); err != nil || !bytes.Equal(old, want) {
		if err := writeService(path+".new", want); err != nil {
			return 0, err
		}
	}
	return Edited, nil
}

func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func writeRecord(record string, content []byte) error {
	if err := security.WritePrivateFileAtomic(record, []byte(digest(content)+"\n")); err != nil {
		return fmt.Errorf("record %s: %w", record, err)
	}
	return nil
}

// writeService is writeServiceFile; tests replace it to fail a write.
var writeService = writeServiceFile

// writeServiceFile atomically replaces path with content, mode 0644, so libpam
// never reads a partial file.
func writeServiceFile(path string, content []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".localport-pam-*")
	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(content)
	if err == nil {
		err = tmp.Chmod(0o644)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	security.SyncDir(filepath.Dir(path))
	return nil
}
