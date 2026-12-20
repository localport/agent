package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/security"
	"github.com/localport/agent/internal/selfinstall"
)

// The Windows install. up and the service commands install, upgrade and remove
// localport.exe in one directory, each as one transaction after the model of
// Windows Installer: a journal records every change before it is made, a
// failure undoes them in reverse, the next command undoes an interrupted
// transaction, and backups stay until the commit. This file has no Windows
// calls, so its tests run on every platform; those are in system_windows.go.

var (
	errInstallDirUnsafe     = errcode.New(errcode.InstallDirUnsafe)
	errServicesNotStopped   = errcode.New(errcode.ServicesNotStopped)
	errInstallNotCommitted  = errcode.New(errcode.InstallNotCommitted)
	errServicesNotRestored  = errcode.New(errcode.ServicesNotRestored)
	errForeignServiceInDir  = errcode.New(errcode.ForeignServiceInDir)
	errMachinePathNotSet    = errcode.New(errcode.MachinePathNotSet)
	errUninstallNotPrepared = errcode.New(errcode.UninstallNotPrepared)
	errInstallMixed         = errcode.New(errcode.InstallMixed)
	errServiceConfigBusy    = errcode.New(errcode.ServiceConfigBusy)
	errUninstallEntryNotSet = errcode.New(errcode.UninstallEntryNotSet)
	errStoreNotPurged       = errcode.New(errcode.StoreNotPurged)
)

// productExe is the one file of an install.
const productExe = "localport.exe"

const (
	// txnRoot holds one directory per transaction inside the install
	// directory: staging\, backup\ and journal.json.
	txnRoot     = ".localport-txn"
	journalFile = "journal.json"

	opInstall   = "install"
	opUninstall = "uninstall"

	phaseBegun     = "begun"
	phaseApplying  = "applying"
	phaseCommitted = "committed"

	actStop     = "stop"
	actMove     = "move"
	actKey      = "key"
	actPath     = "path"
	actServices = "services"
)

// txnName matches a transaction id (newTransaction).
var txnName = regexp.MustCompile(`^[0-9a-f]{16}$`)

// installHost is what the transaction needs from the machine.
type installHost interface {
	// prepareInstallDir creates dir admin-only when it is missing, then
	// refuses it unless it passes the device service binary rule.
	prepareInstallDir(dir string) error
	// checkInstallDir refuses an existing dir that does not pass the device
	// service binary rule, without changing it.
	checkInstallDir(dir string) error
	// lockServiceConfig takes the lock every writer of the service
	// definitions holds; every failure carries AG091.
	lockServiceConfig(ctx context.Context) (unlock func(), err error)
	// versionOf is the release exe reports, "" when it reports none or someone
	// other than an Administrator could have replaced it.
	versionOf(ctx context.Context, exe string) string
	// snapshotServices records the owned services' definitions and state:
	// running lists those running, existed whether any exists.
	snapshotServices() (snap json.RawMessage, running []string, existed bool, err error)
	// stopServices stops the running owned services, keeping every owned
	// service disabled until a recovery restart queued after a crash can no
	// longer start one, and returns the names it stopped; the services have
	// their own start types again when it returns.
	stopServices(ctx context.Context) ([]string, error)
	// startServices sets the owned services back to snap's start types,
	// then starts names.
	startServices(ctx context.Context, snap json.RawMessage, names []string) error
	// restoreServices writes snap's definitions back and leaves the owned
	// services stopped. A service whose recorded program will fail the
	// device service binary rule once the rollback is done is deleted
	// instead and listed in removed; programAt maps a program path to the
	// file that will be there, "" when none will be.
	restoreServices(ctx context.Context, snap json.RawMessage, programAt func(string) string) (removed []string, err error)
	// rewriteServices registers the owned services for exe and starts none.
	rewriteServices(ctx context.Context, exe string) error
	deleteServices(ctx context.Context) error
	// foreignServicesIn lists services not created by localport whose
	// program is inside dir.
	foreignServicesIn(dir string) ([]string, error)
	// entryVersion is the release of the Add/Remove Programs entry, if any.
	entryVersion() (string, error)
	// readUninstallKey returns the Add/Remove Programs entry, nil when absent.
	readUninstallKey() (json.RawMessage, error)
	// restoreUninstallKey writes raw back exactly, or deletes the entry when
	// raw is nil.
	restoreUninstallKey(raw json.RawMessage) error
	writeUninstallKey(dir, version string, sizeKB uint32) error
	readPath() (value string, expandable bool, err error)
	writePath(value string, expandable bool) error
	expand(s string) string
	broadcastEnvironment() error
	// deleteAtReboot queues path for deletion when Windows next starts.
	deleteAtReboot(path string) error
	warn(msg string)
}

// lockAndRecover takes the service configuration lock and resolves every
// transaction left open in dir. dir must be admin-only, since replaying a
// journal registers and starts services.
func lockAndRecover(ctx context.Context, host installHost, dir string) (unlock func(), err error) {
	unlock, err = host.lockServiceConfig(ctx)
	if err != nil {
		return nil, err
	}
	if exists(dir) {
		if err = host.checkInstallDir(dir); err != nil {
			err = errInstallDirUnsafe.With(err, dir)
		} else {
			err = recoverTransactions(ctx, host, dir)
		}
		if err != nil {
			unlock()
			return nil, err
		}
	}
	return unlock, nil
}

// installRelease installs src, the running localport.exe of release version, in
// dir as one transaction: it stops the services, replaces localport.exe, writes
// the uninstall entry, adds dir to the machine Path, registers the existing
// services for the new file and starts the ones that ran. An install matching
// src is left alone; selfinstall.ShouldReplace refuses the rest. The caller
// holds the lock of lockAndRecover.
func installRelease(ctx context.Context, host installHost, dir, version, src string) (replaced bool, err error) {
	if err := host.prepareInstallDir(dir); err != nil {
		return false, errInstallDirUnsafe.With(err, dir)
	}
	exe := filepath.Join(dir, productExe)
	next := selfinstall.Build{Version: version}
	if next.SHA256, err = selfinstall.FileSum(src); err != nil || next.SHA256 == "" {
		return false, errInstallNotCommitted.With(err, "read "+src)
	}
	move, err := replacesInstalled(ctx, host, exe, next)
	if err != nil {
		return false, err
	}
	entry := strings.TrimPrefix(version, "v")
	if !move {
		named, err := host.entryVersion()
		if err != nil {
			return false, errInstallNotCommitted.With(err, "")
		}
		if named == entry {
			return false, nil
		}
	}

	t, err := newTransaction(host, dir, opInstall)
	if err != nil {
		return false, errInstallNotCommitted.With(err, "")
	}
	staged := filepath.Join(t.stagingDir(), productExe)
	if move {
		if err := copyRelease(src, staged, next.SHA256); err != nil {
			return false, t.fail(ctx, errInstallNotCommitted.With(err, ""))
		}
	}
	running, existed, err := t.snapshot()
	if err != nil {
		return false, t.fail(ctx, errInstallNotCommitted.With(err, ""))
	}
	// Whenever a service exists, running or not: a stopped one may have a
	// recovery restart queued.
	if existed {
		if err := t.do(ctx, txnAction{Kind: actStop, Names: running}, errServicesNotStopped); err != nil {
			return false, err
		}
	}
	if move {
		if exists(exe) {
			if err := t.do(ctx, txnAction{Kind: actMove, From: exe, To: filepath.Join(t.backupDir(), productExe)}, errInstallNotCommitted); err != nil {
				return false, err
			}
		}
		if err := t.do(ctx, txnAction{Kind: actMove, From: staged, To: exe}, errInstallNotCommitted); err != nil {
			return false, err
		}
	}
	if err := t.do(ctx, txnAction{Kind: actKey, Version: entry}, errUninstallEntryNotSet); err != nil {
		return false, err
	}
	if err := t.editPath(ctx, "add", errMachinePathNotSet); err != nil {
		return false, err
	}
	if existed {
		if err := t.do(ctx, txnAction{Kind: actServices, To: exe}, errServicesNotRestored); err != nil {
			return false, err
		}
	}
	if err := t.commit(); err != nil {
		return false, t.fail(ctx, err)
	}
	return true, nil
}

// replacesInstalled applies selfinstall.ShouldReplace to the file at exe.
func replacesInstalled(ctx context.Context, host installHost, exe string, next selfinstall.Build) (bool, error) {
	sum, err := selfinstall.FileSum(exe)
	if err != nil {
		return false, errInstallNotCommitted.With(err, "")
	}
	if sum == "" {
		return true, nil
	}
	installed := selfinstall.Build{SHA256: sum}
	if sum != next.SHA256 {
		installed.Version = host.versionOf(ctx, exe)
	}
	return selfinstall.ShouldReplace(next, installed)
}

// copyRelease copies src to dst and reads it back against the SHA-256 sum.
func copyRelease(src, dst, sum string) error {
	in, err := security.OpenNoFollow(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755) //nolint:forbidigo // creates the staged file, read by no one else
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if err == nil {
		err = out.Sync()
	}
	if err := errors.Join(err, out.Close()); err != nil {
		return err
	}
	got, err := selfinstall.FileSum(dst)
	if err != nil {
		return err
	}
	if got != sum {
		return fmt.Errorf("%s does not hold what was written to it", dst)
	}
	return nil
}

// uninstallRelease removes the owned services, the Path entry, the uninstall
// entry and localport.exe as one transaction, then dir once it is empty. The
// running localport.exe is moved aside and deleted at the next restart. The
// caller holds lockAndRecover's lock.
func uninstallRelease(ctx context.Context, host installHost, dir string) error {
	foreign, err := host.foreignServicesIn(dir)
	if err != nil {
		return errUninstallNotPrepared.With(err, "")
	}
	if len(foreign) > 0 {
		return errForeignServiceInDir.With(nil, strings.Join(foreign, ", "))
	}
	t, err := newTransaction(host, dir, opUninstall)
	if err != nil {
		return errUninstallNotPrepared.With(err, "")
	}
	running, existed, err := t.snapshot()
	if err != nil {
		return t.fail(ctx, errUninstallNotPrepared.With(err, ""))
	}
	if existed {
		if err := t.do(ctx, txnAction{Kind: actStop, Names: running}, errUninstallNotPrepared); err != nil {
			return err
		}
		if err := t.do(ctx, txnAction{Kind: actServices}, errUninstallNotPrepared); err != nil {
			return err
		}
	}
	if err := t.editPath(ctx, "remove", errUninstallNotPrepared); err != nil {
		return err
	}
	if t.j.Key != nil {
		if err := t.do(ctx, txnAction{Kind: actKey}, errUninstallNotPrepared); err != nil {
			return err
		}
	}
	if exe := filepath.Join(dir, productExe); exists(exe) {
		if err := t.do(ctx, txnAction{Kind: actMove, From: exe, To: filepath.Join(t.backupDir(), productExe)}, errUninstallNotPrepared); err != nil {
			return err
		}
	}
	if err := t.commit(); err != nil {
		return t.fail(ctx, err)
	}
	// Each only when empty: anything else in dir is not ours to remove.
	removeEmptyOrQueue(host, filepath.Join(dir, txnRoot))
	removeEmptyOrQueue(host, dir)
	return nil
}

// journal is a transaction's write-ahead record (journal.json).
type journal struct {
	Op    string `json:"op"`
	Txn   string `json:"txn"`
	Phase string `json:"phase"`
	// Services is the owned services' snapshot, Running those running.
	Services json.RawMessage `json:"services,omitempty"`
	Running  []string        `json:"running,omitempty"`
	// Key is the uninstall entry as found, KeyFound whether there was one.
	Key      json.RawMessage `json:"key,omitempty"`
	KeyFound bool            `json:"key_found"`
	Actions  []txnAction     `json:"actions"`
}

// txnAction is one recorded change, written before it is made (Done false)
// and again after (Done true). Rollback undoes every recorded action, done
// or not, by an inverse that tolerates the change not having happened.
type txnAction struct {
	Kind  string   `json:"kind"`
	Names []string `json:"names,omitempty"`
	// From and To are a move's paths; To is also the exe a services action registers.
	From string `json:"from,omitempty"`
	To   string `json:"to,omitempty"`
	// Edit (add, remove), Prior and Next are a Path change.
	Edit       string `json:"edit,omitempty"`
	Prior      string `json:"prior,omitempty"`
	Next       string `json:"next,omitempty"`
	Expandable bool   `json:"expandable,omitempty"`
	Version    string `json:"version,omitempty"`
	Done       bool   `json:"done"`
}

type transaction struct {
	host installHost
	dir  string
	j    journal
	// removed lists the services a rollback deleted instead of restoring.
	removed []string
}

func (t *transaction) txnDir() string     { return filepath.Join(t.dir, txnRoot, t.j.Txn) }
func (t *transaction) stagingDir() string { return filepath.Join(t.txnDir(), "staging") }
func (t *transaction) backupDir() string  { return filepath.Join(t.txnDir(), "backup") }

// newTransaction opens a transaction in dir at phase begun, with its
// directories and journal.
func newTransaction(host installHost, dir, op string) (*transaction, error) {
	id := make([]byte, 8)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	t := &transaction{host: host, dir: dir, j: journal{Op: op, Txn: hex.EncodeToString(id), Phase: phaseBegun}}
	for _, d := range []string{t.stagingDir(), t.backupDir()} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, err
		}
	}
	if err := t.save(); err != nil {
		removeOrQueue(host, t.txnDir())
		return nil, err
	}
	return t, nil
}

func loadTransaction(host installHost, dir, txn string) (*transaction, error) {
	t := &transaction{host: host, dir: dir, j: journal{Txn: txn}}
	raw, err := readJournal(filepath.Join(t.txnDir(), journalFile))
	if err != nil {
		return nil, fmt.Errorf("read the journal of transaction %s: %w", txn, err)
	}
	if err := json.Unmarshal(raw, &t.j); err != nil {
		return nil, fmt.Errorf("read the journal of transaction %s: %w", txn, err)
	}
	if t.j.Txn != txn {
		return nil, fmt.Errorf("the journal of transaction %s names %q", txn, t.j.Txn)
	}
	if err := t.checkPaths(); err != nil {
		return nil, fmt.Errorf("the journal of transaction %s: %w", txn, err)
	}
	return t, nil
}

// checkPaths refuses a journal whose actions name a path outside the
// install directory, or a services action for another executable.
func (t *transaction) checkPaths() error {
	inside := func(p string) bool {
		rel, err := filepath.Rel(t.dir, p)
		return err == nil && filepath.IsAbs(p) && rel != "." && !strings.HasPrefix(rel, "..")
	}
	for _, a := range t.j.Actions {
		switch a.Kind {
		case actMove:
			if !inside(a.From) || !inside(a.To) {
				return fmt.Errorf("a move names %s and %s, not paths inside %s", a.From, a.To, t.dir)
			}
		case actServices:
			if a.To != "" && a.To != filepath.Join(t.dir, productExe) {
				return fmt.Errorf("a services action names %s", a.To)
			}
		}
	}
	return nil
}

// save writes the journal atomically: a synced temporary file renamed over
// the journal, so a crash leaves the old record or the new one.
func (t *transaction) save() error {
	raw, err := json.Marshal(t.j)
	if err != nil {
		return err
	}
	path := filepath.Join(t.txnDir(), journalFile)
	f, err := os.OpenFile(path+".tmp", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) //nolint:forbidigo // creates the temporary file, read by no one
	if err != nil {
		return fmt.Errorf("write the install journal: %w", err)
	}
	if _, err := f.Write(raw); err != nil {
		return errors.Join(fmt.Errorf("write the install journal: %w", err), f.Close())
	}
	if err := f.Sync(); err != nil {
		return errors.Join(fmt.Errorf("write the install journal: %w", err), f.Close())
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("write the install journal: %w", err)
	}
	if err := security.ReplaceFile(path+".tmp", path); err != nil {
		return fmt.Errorf("write the install journal: %w", err)
	}
	return nil
}

// readJournal reads a journal with delete sharing, so a concurrent save can
// replace the journal.
func readJournal(path string) ([]byte, error) {
	f, err := security.OpenNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

// snapshot records the services and the uninstall entry, then moves the
// transaction to phase applying.
func (t *transaction) snapshot() (running []string, existed bool, err error) {
	snap, running, existed, err := t.host.snapshotServices()
	if err != nil {
		return nil, false, err
	}
	key, err := t.host.readUninstallKey()
	if err != nil {
		return nil, false, err
	}
	t.j.Services, t.j.Running, t.j.Key, t.j.KeyFound = snap, running, key, key != nil
	t.j.Phase = phaseApplying
	return running, existed, t.save()
}

// do records a, makes the change, and records it done. A failure rolls the
// transaction back and returns the change's error under code.
func (t *transaction) do(ctx context.Context, a txnAction, code *errcode.Error) error {
	t.j.Actions = append(t.j.Actions, a)
	if err := t.save(); err != nil {
		return t.fail(ctx, code.With(err, ""))
	}
	last := &t.j.Actions[len(t.j.Actions)-1]
	if err := t.apply(ctx, last); err != nil {
		return t.fail(ctx, code.With(err, ""))
	}
	last.Done = true
	if err := t.save(); err != nil {
		return t.fail(ctx, code.With(err, ""))
	}
	return nil
}

func (t *transaction) apply(ctx context.Context, a *txnAction) error {
	switch a.Kind {
	case actStop:
		stopped, err := t.host.stopServices(ctx)
		// Every name stays in the record: the inverse starts all of them, also
		// those this stop did not reach.
		a.Names = mergeNames(a.Names, stopped)
		return err
	case actMove:
		if err := os.Rename(a.From, a.To); err != nil {
			return fmt.Errorf("move %s to %s: %w", a.From, a.To, err)
		}
		return nil
	case actKey:
		if t.j.Op == opUninstall {
			return t.host.restoreUninstallKey(nil)
		}
		return t.host.writeUninstallKey(t.dir, a.Version, installedSizeKB(t.dir))
	case actPath:
		return t.host.writePath(a.Next, a.Expandable)
	case actServices:
		if t.j.Op == opUninstall {
			return t.host.deleteServices(ctx)
		}
		if err := t.host.rewriteServices(ctx, a.To); err != nil {
			return err
		}
		return t.host.startServices(ctx, t.j.Services, t.j.Running)
	}
	return fmt.Errorf("unknown action %q", a.Kind)
}

// editPath records and makes the machine Path change edit (add or remove
// t.dir), when the value changes.
func (t *transaction) editPath(ctx context.Context, edit string, code *errcode.Error) error {
	prior, expandable, err := t.host.readPath()
	if err != nil {
		return t.fail(ctx, code.With(err, ""))
	}
	next := pathWithout(prior, t.dir, t.host.expand)
	if edit == "add" {
		next = pathWith(prior, t.dir, t.host.expand)
	}
	if next == prior {
		return nil
	}
	return t.do(ctx, txnAction{Kind: actPath, Edit: edit, Prior: prior, Next: next, Expandable: expandable}, code)
}

// fail rolls the transaction back and returns cause, joined with the
// rollback's own failure under errInstallMixed when undoing failed too.
func (t *transaction) fail(ctx context.Context, cause error) error {
	if err := t.rollback(ctx); err != nil {
		// The rollback's AG090 first: the machine is not back as it was.
		return errors.Join(err, cause)
	}
	return cause
}

// rollback undoes every recorded action in reverse, then removes the
// transaction directory. When an inverse fails the journal stays, so the
// next run retries, and errInstallMixed is returned. A service deleted
// instead of restored also returns errInstallMixed, after the transaction
// is removed: nothing is left to retry, but the machine is not as it was.
func (t *transaction) rollback(ctx context.Context) error {
	var errs []error
	for _, a := range slices.Backward(t.j.Actions) {
		if err := t.undo(ctx, a); err != nil {
			errs = append(errs, err)
		}
	}
	if err := errors.Join(errs...); err != nil {
		return errInstallMixed.With(err, fmt.Sprintf("transaction %s", t.j.Txn))
	}
	removeOrQueue(t.host, t.txnDir())
	if len(t.removed) > 0 {
		return errInstallMixed.With(nil, fmt.Sprintf("transaction %s was undone, but services %s were removed instead of restored because the program they ran fails the device service binary rule; run `localport service install` as an Administrator", t.j.Txn, strings.Join(t.removed, ", ")))
	}
	return nil
}

func (t *transaction) undo(ctx context.Context, a txnAction) error {
	switch a.Kind {
	case actStop:
		var names []string
		for _, n := range a.Names {
			if !slices.Contains(t.removed, n) {
				names = append(names, n)
			}
		}
		return t.host.startServices(ctx, t.j.Services, names)
	case actMove:
		if !exists(a.To) || exists(a.From) {
			return nil
		}
		if err := os.Rename(a.To, a.From); err != nil {
			return fmt.Errorf("move %s back to %s: %w", a.To, a.From, err)
		}
		return nil
	case actKey:
		var prior json.RawMessage
		if t.j.KeyFound {
			prior = t.j.Key
		}
		return t.host.restoreUninstallKey(prior)
	case actPath:
		current, expandable, err := t.host.readPath()
		if err != nil {
			return err
		}
		if current == a.Next {
			return t.host.writePath(a.Prior, a.Expandable)
		}
		// Another program changed Path meanwhile: undo only this entry.
		restored := pathWith(current, t.dir, t.host.expand)
		if a.Edit == "add" {
			restored = pathWithout(current, t.dir, t.host.expand)
		}
		if restored == current {
			return nil
		}
		return t.host.writePath(restored, expandable)
	case actServices:
		removed, err := t.host.restoreServices(ctx, t.j.Services, t.programAfterRollback)
		t.removed = mergeNames(t.removed, removed)
		return err
	}
	return fmt.Errorf("unknown action %q", a.Kind)
}

// commit marks the transaction committed, then finishes it. An error means
// it is not committed, and the caller rolls back.
func (t *transaction) commit() error {
	t.j.Phase = phaseCommitted
	if err := t.save(); err != nil {
		return errInstallNotCommitted.With(err, "")
	}
	t.finish()
	return nil
}

// finish removes the transaction directory (backups still in use are
// deleted at reboot) and announces a Path change. Nothing here undoes the
// transaction, so failures only warn.
func (t *transaction) finish() {
	removeOrQueue(t.host, t.txnDir())
	for _, a := range t.j.Actions {
		if a.Kind == actPath && a.Done {
			if err := t.host.broadcastEnvironment(); err != nil {
				t.host.warn(fmt.Sprintf("the Path change is saved, but running programs were not told: %s", userText(err)))
			}
			return
		}
	}
}

// recoverTransactions resolves every transaction directory an earlier run
// left in dir: a committed one is finished, one in phase applying is rolled
// back, and one begun (nothing changed yet) or without a journal is removed.
// The caller holds the service configuration lock.
func recoverTransactions(ctx context.Context, host installHost, dir string) error {
	entries, err := os.ReadDir(filepath.Join(dir, txnRoot))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errInstallMixed.With(err, "")
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), leftoverPrefix) {
			// Deleted once the program that held it has exited; one still
			// in use stays queued for deletion at reboot.
			_ = os.Remove(filepath.Join(dir, txnRoot, e.Name()))
			continue
		}
		if !e.IsDir() || !txnName.MatchString(e.Name()) {
			continue
		}
		t, err := loadTransaction(host, dir, e.Name())
		switch {
		case errors.Is(err, fs.ErrNotExist):
			removeOrQueue(host, filepath.Join(dir, txnRoot, e.Name()))
			continue
		case err != nil:
			return errInstallMixed.With(err, "fix or remove "+filepath.Join(dir, txnRoot, e.Name())+", then run the command again")
		}
		switch t.j.Phase {
		case phaseCommitted:
			t.finish()
		case phaseApplying:
			host.warn(fmt.Sprintf("rolling back interrupted %s transaction %s", t.j.Op, t.j.Txn))
			if err := t.rollback(ctx); err != nil {
				return err
			}
		default:
			removeOrQueue(host, t.txnDir())
		}
	}
	return nil
}

// programAfterRollback returns the current path of the file that will be at
// program once every move is undone, or "" when none will be. Services are
// restored before files move back, so the binary rule checks that file where
// it is now.
func (t *transaction) programAfterRollback(program string) string {
	key := func(p string) string { return strings.ToLower(filepath.Clean(p)) }
	// at maps a path, by key, to where the file that will be there is now.
	at := map[string]string{}
	for _, a := range t.j.Actions {
		if a.Kind != actMove {
			continue
		}
		for _, p := range []string{a.From, a.To} {
			if exists(p) {
				at[key(p)] = p
			}
		}
	}
	if exists(program) {
		at[key(program)] = program
	}
	for _, a := range slices.Backward(t.j.Actions) {
		if a.Kind != actMove {
			continue
		}
		from, to := key(a.From), key(a.To)
		if src, ok := at[to]; ok {
			if _, taken := at[from]; !taken {
				at[from] = src
				delete(at, to)
			}
		}
	}
	return at[key(program)]
}

// removeOrQueue removes the transaction directory path and everything under
// it. A file Windows will not delete (a running image) is renamed to a
// leftover name in .localport-txn, which a running image allows, and queued
// for deletion at reboot. What can be neither deleted nor moved is queued in
// place. Failures only warn.
func removeOrQueue(host installHost, path string) {
	var paths []string
	_ = filepath.WalkDir(path, func(p string, _ fs.DirEntry, err error) error {
		if err == nil {
			paths = append(paths, p)
		}
		return nil
	})
	for _, p := range slices.Backward(paths) {
		if err := os.Remove(p); err == nil || errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if leftover, err := moveAside(filepath.Dir(path), p); err == nil {
			p = leftover
		}
		if err := host.deleteAtReboot(p); err != nil {
			host.warn(fmt.Sprintf("%s was not deleted and could not be queued for deletion at reboot: %s", p, userText(err)))
		}
	}
}

// leftoverPrefix names a file moved aside by removeOrQueue.
const leftoverPrefix = "leftover-"

// moveAside renames the file p into dir under a unique leftover name.
func moveAside(dir, p string) (string, error) {
	if fi, err := os.Lstat(p); err != nil || fi.IsDir() {
		return "", errors.New("not a file")
	}
	id := make([]byte, 8)
	if _, err := rand.Read(id); err != nil {
		return "", err
	}
	leftover := filepath.Join(dir, leftoverPrefix+hex.EncodeToString(id))
	if err := os.Rename(p, leftover); err != nil {
		return "", err
	}
	return leftover, nil
}

// removeEmptyOrQueue removes the directory path when it is empty, and
// otherwise queues it for deletion at reboot, which succeeds only if the
// entries queued before it leave it empty.
func removeEmptyOrQueue(host installHost, path string) {
	if err := os.Remove(path); err == nil || errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err := host.deleteAtReboot(path); err != nil {
		host.warn(fmt.Sprintf("%s was not removed: %s", path, userText(err)))
	}
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func mergeNames(a, b []string) []string {
	out := slices.Clone(a)
	for _, n := range b {
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// installedSizeKB is the EstimatedSize of the uninstall entry.
func installedSizeKB(dir string) uint32 {
	fi, err := os.Stat(filepath.Join(dir, productExe))
	if err != nil {
		return 0
	}
	return uint32((fi.Size() + 1023) / 1024)
}

func pathEntryMatches(entry, dir string, expand func(string) string) bool {
	norm := func(s string) string { return strings.TrimRight(s, `\/`) }
	return strings.EqualFold(norm(entry), norm(dir)) || strings.EqualFold(norm(expand(entry)), norm(dir))
}

// pathWith is value with dir appended unless an entry already matches it.
func pathWith(value, dir string, expand func(string) string) string {
	for e := range strings.SplitSeq(value, ";") {
		if e != "" && pathEntryMatches(e, dir, expand) {
			return value
		}
	}
	if value == "" || strings.HasSuffix(value, ";") {
		return value + dir
	}
	return value + ";" + dir
}

// pathWithout is value without the entries that match dir.
func pathWithout(value, dir string, expand func(string) string) string {
	entries := strings.Split(value, ";")
	kept := entries[:0]
	for _, e := range entries {
		if e == "" || !pathEntryMatches(e, dir, expand) {
			kept = append(kept, e)
		}
	}
	return strings.Join(kept, ";")
}
