//go:build linux

package hostmode

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/localport/agent/internal/errcode"
)

// A PAM path that exists but cannot be looked up is AG195 for every check,
// never "no PAM": a service directory under an unsearchable /etc, and
// /etc/pam.conf behind an unsearchable directory or unreadable itself.
func TestPAMConfigUnreadable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads unsearchable directories")
	}
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, root string)
	}{
		{"service directory path unsearchable", func(t *testing.T, root string) {
			mustWriteFile(t, filepath.Join(root, "etc/pam.d/sshd"))
			chmodForTest(t, filepath.Join(root, "etc"), 0)
		}},
		{"pam.conf path unsearchable", func(t *testing.T, root string) {
			mustWriteFile(t, filepath.Join(root, "etc/hidden/pam.conf"))
			if err := os.Symlink("hidden/pam.conf", filepath.Join(root, "etc/pam.conf")); err != nil {
				t.Fatal(err)
			}
			chmodForTest(t, filepath.Join(root, "etc/hidden"), 0)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			tc.setup(t, root)
			if ok, err := HostHasPAM(root); !isCode(err, errcode.PAMConfigUnreadable) {
				t.Errorf("HostHasPAM = %v, %v; want AG195", ok, err)
			}
			if ok, err := DefinesPAMService(root, "sshd"); !isCode(err, errcode.PAMConfigUnreadable) {
				t.Errorf("DefinesPAMService = %v, %v; want AG195", ok, err)
			}
			if s, err := pamService(root, ""); !isCode(err, errcode.PAMConfigUnreadable) {
				t.Errorf("pamService = %q, %v; want AG195", s, err)
			}
		})
	}
	t.Run("service directory unsearchable", func(t *testing.T) {
		root := t.TempDir()
		mustWriteFile(t, filepath.Join(root, "etc/pam.d/sshd"))
		chmodForTest(t, filepath.Join(root, "etc/pam.d"), 0)
		if ok, err := HasPAMDir(root); !ok || err != nil {
			t.Fatalf("HasPAMDir = %v, %v; want the directory found", ok, err)
		}
		if ok, err := DefinesPAMService(root, "sshd"); !isCode(err, errcode.PAMConfigUnreadable) {
			t.Errorf("DefinesPAMService = %v, %v; want AG195", ok, err)
		}
	})
	t.Run("pam.conf unreadable", func(t *testing.T) {
		root := t.TempDir()
		mustWriteFile(t, filepath.Join(root, "etc/pam.conf"))
		chmodForTest(t, filepath.Join(root, "etc/pam.conf"), 0)
		if ok, err := HostHasPAM(root); !ok || err != nil {
			t.Fatalf("HostHasPAM = %v, %v; want the file found", ok, err)
		}
		if ok, err := DefinesPAMService(root, "sshd"); !isCode(err, errcode.PAMConfigUnreadable) {
			t.Errorf("DefinesPAMService = %v, %v; want AG195", ok, err)
		}
	})
}

func isCode(err error, code errcode.Code) bool {
	c, ok := errors.AsType[*errcode.Error](err)
	return ok && c.Code == code
}

func mustWriteFile(t *testing.T, p string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// chmodForTest sets p's mode and restores 0755 at cleanup so TempDir can remove it.
func chmodForTest(t *testing.T, p string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(p, 0o755) })
}

func TestPAMService(t *testing.T) {
	for _, tc := range []struct {
		name     string
		files    map[string]string // host files, by path from the host root
		override string
		want     string
		wantErr  errcode.Code
	}{
		{name: "no PAM configuration", files: map[string]string{"etc/passwd": ""}, want: ""},
		{name: "debian-like: sshd before login", files: map[string]string{"etc/pam.d/sshd": "x", "etc/pam.d/login": "x", "etc/pam.d/other": "x"}, want: "sshd"},
		{name: "dedicated localport service first", files: map[string]string{"etc/pam.d/localport": "x", "etc/pam.d/sshd": "x"}, want: "localport"},
		{name: "no sshd: login", files: map[string]string{"etc/pam.d/login": "x", "etc/pam.d/other": "x"}, want: "login"},
		{name: "alpine: vendor directory only", files: map[string]string{"usr/lib/pam.d/login": "x", "usr/lib/pam.d/other": "x"}, want: "login"},
		{name: "etc overrides nothing it lacks", files: map[string]string{"etc/pam.d/other": "x", "usr/lib/pam.d/sshd": "x"}, want: "sshd"},
		{name: "only other", files: map[string]string{"etc/pam.d/other": "x"}, wantErr: errcode.HostModePAMService},
		{name: "pam.conf only", files: map[string]string{"etc/pam.conf": "# comment\nlogin account required pam_unix.so\n"}, want: "login"},
		{name: "pam.conf ignored beside a service directory", files: map[string]string{"etc/pam.conf": "sshd account required pam_unix.so\n", "usr/lib/pam.d/other": "x"}, wantErr: errcode.HostModePAMService},
		{name: "override present", files: map[string]string{"etc/pam.d/sshd": "x", "etc/pam.d/su": "x"}, override: "su", want: "su"},
		{name: "override missing", files: map[string]string{"etc/pam.d/sshd": "x"}, override: "su", wantErr: errcode.HostModePAMService},
		// The path reaches an existing service file, so only the name check refuses it.
		{name: "override is a path", files: map[string]string{"etc/pam.d/sshd": "x"}, override: "../pam.d/sshd", wantErr: errcode.HostModePAMService},
		{name: "override names a directory entry that is not a file", files: map[string]string{"etc/pam.d/sshd": "x", "etc/pam.d/sub/x": "x"}, override: "sub", wantErr: errcode.HostModePAMService},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for name, data := range tc.files {
				p := filepath.Join(root, name)
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			got, err := pamService(root, tc.override)
			if tc.wantErr != "" {
				if !errors.Is(err, errcode.New(tc.wantErr)) {
					t.Fatalf("pamService = %q, %v; want %s", got, err, tc.wantErr)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("pamService = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

func TestResolve(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "usr/lib"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "usr/lib/libx.so"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{
		"lib":  "usr/lib",
		"abs":  "/usr/lib",
		"up":   "../../../usr/lib",
		"loop": "loop",
	} {
		if err := os.Symlink(target, filepath.Join(root, link)); err != nil {
			t.Fatal(err)
		}
	}
	want := filepath.Join(root, "usr/lib/libx.so")
	for _, tc := range []struct {
		name string
		ok   bool
	}{
		{"/usr/lib/libx.so", true},
		{"/lib/libx.so", true},
		{"/abs/libx.so", true},
		{"/up/libx.so", true},
		{"/usr/../usr/./lib/libx.so", true},
		{"/../../usr/lib/libx.so", true},
		{"/lib/missing.so", false},
		{"/loop/libx.so", false},
	} {
		got, err := Resolve(root, tc.name)
		switch {
		case tc.ok && (err != nil || got != want):
			t.Errorf("Resolve(%q) = %q, %v; want %q", tc.name, got, err, want)
		case !tc.ok && err == nil:
			t.Errorf("Resolve(%q) = %q, want an error", tc.name, got)
		}
	}
}
