package cli

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/localport/agent/internal/service"
)

// signedCLI is a copy of this test binary signed ad hoc as the CLI, as a
// local build's CLI is (scripts/release/macos-sign.sh), read once.
var signedCLI = sync.OnceValues(func() ([]byte, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(exe)
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("", "signedcli")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	copyPath := filepath.Join(dir, "localport")
	if err := os.WriteFile(copyPath, b, 0o755); err != nil {
		return nil, err
	}
	if out, err := exec.Command("/usr/bin/codesign", "--force", "--sign", "-", "--identifier", service.CLIIdentifier, copyPath).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("codesign: %w: %s", err, out)
	}
	return os.ReadFile(copyPath)
})

// A copy that finishes while the watch checks the partial file (here inside
// the first check, after the only directory event) still stops the run: the
// watch on the new file exists before the check, so the remaining writes and
// the close raise events.
func TestExecutableWatchSeesACopyFinishedDuringItsCheck(t *testing.T) {
	exe := fakeExecutable(t)
	whole := readyExecutable(t)
	created := make(chan *os.File, 1)
	completed := make(chan error, 1)
	var once sync.Once
	prev := checkExecutable
	t.Cleanup(func() { checkExecutable = prev })
	checkExecutable = func(path string) error {
		err := prev(path)
		once.Do(func() {
			f := <-created
			_, werr := f.Write(whole)
			completed <- errors.Join(werr, f.Close())
		})
		return err
	}
	fired := make(chan struct{}, 1)
	stop, err := watchExecutable(exe, func() { fired <- struct{}{} })
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	// One directory event only: the empty file, still open for writing, is
	// renamed in from outside the watched directory.
	staged := filepath.Join(t.TempDir(), "localport")
	f, err := os.OpenFile(staged, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(staged, exe); err != nil {
		t.Fatal(err)
	}
	created <- f
	select {
	case err := <-completed:
		if err != nil {
			t.Fatalf("complete the copy: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the watch never checked the new file")
	}
	waitFired(t, fired, 10*time.Second, "the copy completed during the check")
}

// readyExecutable is the contents of a file executableReady accepts in a
// build without a release certificate: a binary signed as the CLI.
func readyExecutable(t *testing.T) []byte {
	t.Helper()
	b, err := signedCLI()
	if err != nil {
		t.Fatalf("sign a copy of the test binary as the CLI: %v", err)
	}
	return b
}
