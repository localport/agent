package cli

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/service"
)

// The deb purge script (packaging/nfpm/postremove.sh) deletes exactly the
// Linux paths `service uninstall --purge` deletes (purgeSystemDevices): the
// device directory, which holds the local config and the system store, the
// systemd and OpenRC agent state directory and the agent log directory. On
// Linux there is no crash root.
func TestDebPurgeRemovesWhatServicePurgeRemoves(t *testing.T) {
	file, err := config.SystemLocalConfig()
	if err != nil {
		t.Fatal(err)
	}
	deviceDir := filepath.Dir(file.Path)
	stateDir := service.SystemStateDir(deviceDir)
	if strings.HasPrefix(stateDir, deviceDir+string(filepath.Separator)) {
		t.Skip("this host boots procd, where the state directory is inside the device directory; the deb script names the systemd and OpenRC one")
	}
	if root := service.CrashRoot(); root != "" {
		t.Fatalf("Linux crash root = %q; the deb purge script does not delete one", root)
	}
	want := []string{deviceDir, stateDir, service.AgentLogDir}
	slices.Sort(want)

	f, err := os.Open(filepath.Join("..", "..", "packaging", "nfpm", "postremove.sh"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	assignment := regexp.MustCompile(`^([a-z_]+_dir)=(/\S+)$`)
	var got []string
	s := bufio.NewScanner(f)
	for s.Scan() {
		if m := assignment.FindStringSubmatch(s.Text()); m != nil {
			got = append(got, m[2])
		}
	}
	if err := s.Err(); err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("postremove.sh deletes %q, want the paths service uninstall --purge deletes %q", got, want)
	}
}
