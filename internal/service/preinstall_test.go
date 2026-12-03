package service

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The deb and rpm pre-install script (packaging/nfpm/preinstall.sh) detects
// a binary install's device service by the rule tarballService uses: the
// four unit names, the marker line, the directory line and the directories
// in the same order.
func TestPreinstallMatchesTheBinaryInstallRule(t *testing.T) {
	content, err := os.ReadFile(filepath.Join("..", "..", "packaging", "nfpm", "preinstall.sh"))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	assignment := regexp.MustCompile(`^([a-z_]+)=(.+)$`)
	for line := range strings.SplitSeq(string(content), "\n") {
		if m := assignment.FindStringSubmatch(line); m != nil {
			got[m[1]] = strings.Trim(m[2], `"`)
		}
	}
	want := map[string]string{
		"marker":     systemdMarker,
		"dir_line":   unitDirLine(""),
		"unit_names": strings.Join(systemdUnitNames, " "),
		"unit_dirs":  systemdLocalDir + " " + systemdEtcDir,
	}
	for key, value := range want {
		if got[key] != value {
			t.Errorf("preinstall.sh %s = %q, want %q", key, got[key], value)
		}
	}
}
