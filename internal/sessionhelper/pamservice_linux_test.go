package sessionhelper

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/localport/agent/internal/errcode"
)

// CheckPAMService finds a service as Linux-PAM does: a file in /etc/pam.d
// or /usr/lib/pam.d, else, with neither directory, an /etc/pam.conf entry;
// anything else is AG185.
func TestCheckPAMServiceLinux(t *testing.T) {
	for _, c := range []struct {
		name    string
		files   map[string]string
		missing bool
	}{
		{"in /etc/pam.d", map[string]string{"etc/pam.d/localport": ""}, false},
		{"in /usr/lib/pam.d", map[string]string{"usr/lib/pam.d/localport": ""}, false},
		{"absent", map[string]string{"etc/pam.d/sshd": ""}, true},
		{"pam.conf entry", map[string]string{"etc/pam.conf": "localport session required pam_unix.so\n"}, false},
		{"pam.conf without the entry", map[string]string{"etc/pam.conf": "other auth required pam_deny.so\n"}, true},
		{"pam.conf ignored beside /etc/pam.d", map[string]string{"etc/pam.d/sshd": "", "etc/pam.conf": "localport session required pam_unix.so\n"}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			for name, content := range c.files {
				path := filepath.Join(root, name)
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			prev := pamRoot
			pamRoot = root
			t.Cleanup(func() { pamRoot = prev })
			err := CheckPAMService("localport")
			if c.missing != errors.Is(err, errcode.New(errcode.PAMServiceMissing)) || (!c.missing && err != nil) {
				t.Fatalf("CheckPAMService = %v, want missing %v", err, c.missing)
			}
		})
	}
}
