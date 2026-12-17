//go:build windows

package security

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// junction creates a directory junction at link, needing only write access to the parent.
func junction(t *testing.T, link, target string) {
	t.Helper()
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Skipf("cannot create a junction: %v: %s", err, out)
	}
}

func TestEnsurePrivateDirCreatesAndAcceptsItsOwnTree(t *testing.T) {
	root := filepath.Join(t.TempDir(), "store")
	dir := filepath.Join(root, "team", "client-deploy")
	if err := EnsurePrivateDir(root, dir, true); err != nil {
		t.Fatalf("EnsurePrivateDir: %v", err)
	}
	if err := CheckPrivateDir(root, dir, true); err != nil {
		t.Fatalf("CheckPrivateDir on a tree just created: %v", err)
	}
}

// Securing a directory that already holds files and directories leaves them
// readable by this account and grants nobody else write on them: the
// protected DACL's entries are inherited, so the propagation SetSecurityInfo
// runs replaces the children's inherited entries rather than emptying them.
func TestEnsurePrivateDirKeepsExistingChildrenReachable(t *testing.T) {
	root := filepath.Join(t.TempDir(), "store")
	sub := filepath.Join(root, "sub")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	files := []string{filepath.Join(root, "child.txt"), filepath.Join(sub, "nested.txt")}
	for _, f := range files {
		if err := os.WriteFile(f, []byte("kept"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := EnsurePrivateDir(root, root, true); err != nil {
		t.Fatalf("EnsurePrivateDir: %v", err)
	}
	for _, f := range files {
		if got, err := os.ReadFile(f); err != nil || string(got) != "kept" {
			t.Fatalf("read %s after securing its parent = %q, %v", f, got, err)
		}
	}
	for _, p := range append([]string{sub}, files...) {
		sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		dacl, _, err := sd.DACL()
		if err != nil {
			t.Fatal(err)
		}
		if err := assertNoForeignWriter(dacl, p); err != nil {
			t.Fatalf("%s after securing its parent: %v", p, err)
		}
	}
}

// Both walks refuse a junction below root and create nothing behind it.
func TestPrivateDirRefusesAJunction(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "store")
	if err := EnsurePrivateDir(root, root, true); err != nil {
		t.Fatal(err)
	}
	elsewhere := filepath.Join(base, "elsewhere")
	if err := os.Mkdir(elsewhere, 0o700); err != nil {
		t.Fatal(err)
	}
	junction(t, filepath.Join(root, "team"), elsewhere)

	dir := filepath.Join(root, "team", "client-deploy")
	if err := EnsurePrivateDir(root, dir, true); !errors.Is(err, ErrUntrustedPath) {
		t.Fatalf("EnsurePrivateDir through a junction: err = %v, want ErrUntrustedPath", err)
	}
	if err := CheckPrivateDir(root, filepath.Join(root, "team"), true); !errors.Is(err, ErrUntrustedPath) {
		t.Fatalf("CheckPrivateDir on a junction: err = %v, want ErrUntrustedPath", err)
	}
	if entries, _ := os.ReadDir(elsewhere); len(entries) != 0 {
		t.Fatalf("something was created behind the junction: %v", entries)
	}
}

// OpenLockFile refuses a junction or directory and reopens a regular file.
func TestOpenLockFile(t *testing.T) {
	dir := t.TempDir()

	lock := filepath.Join(dir, "renew.lock")
	for range 2 {
		f, err := OpenLockFile(lock)
		if err != nil {
			t.Fatalf("OpenLockFile: %v", err)
		}
		_ = f.Close()
	}

	target := filepath.Join(dir, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	planted := filepath.Join(dir, "planted.lock")
	junction(t, planted, target)
	if f, err := OpenLockFile(planted); !errors.Is(err, ErrUntrustedPath) {
		if f != nil {
			_ = f.Close()
		}
		t.Fatalf("OpenLockFile on a junction: err = %v, want ErrUntrustedPath", err)
	}

	// a directory at the lock path is refused too.
	if f, err := OpenLockFile(target); !errors.Is(err, ErrUntrustedPath) {
		if f != nil {
			_ = f.Close()
		}
		t.Fatalf("OpenLockFile on a directory: err = %v, want ErrUntrustedPath", err)
	}
}

// An elevated process (an Administrator, or the launcher as SYSTEM) writes the
// system identity store owned by Administrators with a DACL that grants
// SYSTEM and Administrators only, and refuses an existing store that also
// grants the device service. Run as SYSTEM, the test also shows that SYSTEM's
// token reports elevated, which inCustodyDir relies on.
func TestCustodyDirGrantsOnlySystemAndAdministrators(t *testing.T) {
	requireElevated(t)
	pd := t.TempDir()
	t.Setenv("ProgramData", pd)
	dir := filepath.Join(pd, DeviceDirName, "identity")
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := EnsurePrivateDir(dir, dir, false); err != nil {
		t.Fatalf("EnsurePrivateDir: %v", err)
	}
	file := filepath.Join(dir, "key.pem")
	if err := WritePrivateFileAtomic(file, []byte("key")); err != nil {
		t.Fatalf("WritePrivateFileAtomic: %v", err)
	}
	if got, err := ReadPrivateFile(file); err != nil || string(got) != "key" {
		t.Fatalf("ReadPrivateFile = %q, %v", got, err)
	}
	sy, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatal(err)
	}
	ba, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{dir, file} {
		owner, trustees := ownerAndTrustees(t, p)
		if !owner.Equals(ba) {
			t.Errorf("%s owner = %s, want Administrators", p, owner)
		}
		for _, sid := range trustees {
			if !sid.Equals(sy) && !sid.Equals(ba) {
				t.Errorf("%s grants %s, want SYSTEM and Administrators only", p, sid)
			}
		}
	}

	// Any other grant on an existing store is refused, by the read walk and by
	// the write walk, which never narrows it: write, read only, or
	// inherit-only (it reaches the keys below).
	svc := ServiceSID(WindowsServiceName)
	for name, sddl := range map[string]string{
		"device service write":        "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + svc + ")",
		"users read":                  "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;BU)",
		"inherit-only device service": "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICIIO;FA;;;" + svc + ")",
	} {
		setDACL(t, dir, sddl)
		if err := CheckPrivateDir(dir, dir, false); !errors.Is(err, ErrUntrustedPath) {
			t.Errorf("%s: CheckPrivateDir = %v, want ErrUntrustedPath", name, err)
		}
		if err := EnsurePrivateDir(dir, dir, false); !errors.Is(err, ErrUntrustedPath) {
			t.Errorf("%s: EnsurePrivateDir = %v, want ErrUntrustedPath", name, err)
		}
	}
}

// ownerAndTrustees returns path's owner and the SIDs its allow ACEs grant.
func ownerAndTrustees(t *testing.T, path string) (*windows.SID, []*windows.SID) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		t.Fatalf("%s DACL: %v", path, err)
	}
	var sids []*windows.SID
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			t.Fatal(err)
		}
		if ace.Header.AceType == windows.ACCESS_ALLOWED_ACE_TYPE {
			sids = append(sids, (*windows.SID)(unsafe.Pointer(&ace.SidStart)))
		}
	}
	return owner, sids
}
