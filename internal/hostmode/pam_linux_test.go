//go:build linux

package hostmode

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/localport/agent/internal/errcode"
)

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
