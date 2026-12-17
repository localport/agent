package service

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// nfpmScript reads packaging/nfpm/name and returns its top-level assignments
// and the body of its ours function.
func nfpmScript(t *testing.T, name string) (map[string]string, string) {
	t.Helper()
	content, err := os.ReadFile(filepath.Join("..", "..", "packaging", "nfpm", name))
	if err != nil {
		t.Fatal(err)
	}
	vars := map[string]string{}
	assignment := regexp.MustCompile(`^([a-z_]+)=(.+)$`)
	for line := range strings.SplitSeq(string(content), "\n") {
		if m := assignment.FindStringSubmatch(line); m != nil {
			vars[m[1]] = strings.Trim(m[2], `"`)
		}
	}
	ours := regexp.MustCompile(`(?ms)^ours\(\) \{\n.*?^\}\n`).FindString(string(content))
	if ours == "" {
		t.Fatalf("%s has no ours function", name)
	}
	return vars, ours
}

// The deb and rpm pre-install script (packaging/nfpm/preinstall.sh) and the
// deb purge (postremove.sh) detect a binary install's device service by the
// rule tarballService uses: the four unit names, the marker line, the
// directory line and the directories in the same order, through one ours
// test that both scripts carry.
func TestPackageScriptsMatchTheBinaryInstallRule(t *testing.T) {
	want := map[string]string{
		"marker":     systemdMarker,
		"dir_line":   unitDirLine(""),
		"unit_names": strings.Join(systemdUnitNames, " "),
		"unit_dirs":  systemdLocalDir + " " + systemdEtcDir,
	}
	_, preinstallOurs := nfpmScript(t, "preinstall.sh")
	for _, name := range []string{"preinstall.sh", "postremove.sh"} {
		got, ours := nfpmScript(t, name)
		for key, value := range want {
			if got[key] != value {
				t.Errorf("%s %s = %q, want %q", name, key, got[key], value)
			}
		}
		if ours != preinstallOurs {
			t.Errorf("%s ours differs from preinstall.sh:\n%s\nwant:\n%s", name, ours, preinstallOurs)
		}
	}
}
