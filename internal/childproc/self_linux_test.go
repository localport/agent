package childproc

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// selfStageEnv selects the role of a re-executed test binary in
// TestSelfRunsTheRunningImage: "parent" replaces its own file and starts
// itself through Self, "child" prints the inode it runs.
const selfStageEnv = "CHILDPROC_SELF_STAGE"

// After an upgrade renames a new file over the parent's path, a child started
// through Self still runs the parent's image.
func TestSelfRunsTheRunningImage(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "app")
	copyFile(t, os.Args[0], bin)
	cmd := exec.Command(bin, "-test.run=^TestSelfHelperProcess$")
	cmd.Env = append(os.Environ(), selfStageEnv+"=parent")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "SAME IMAGE") {
		t.Fatalf("parent: %v\n%s", err, out)
	}
}

// TestSelfHelperProcess is the re-executed binary of TestSelfRunsTheRunningImage.
func TestSelfHelperProcess(t *testing.T) {
	switch os.Getenv(selfStageEnv) {
	case "child":
		fmt.Printf("INODE %d\n", imageInode(t))
	case "parent":
		running := imageInode(t)
		path, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		// The upgrade: a new file renamed over the running binary's path.
		next := path + ".new"
		if err := os.WriteFile(next, []byte("#!/bin/sh\necho NEW RELEASE\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(next, path); err != nil {
			t.Fatal(err)
		}
		self, err := Self()
		if err != nil {
			t.Fatal(err)
		}
		child := exec.Command(self, "-test.run=^TestSelfHelperProcess$")
		child.Env = append(os.Environ(), selfStageEnv+"=child")
		out, err := child.CombinedOutput()
		if err != nil {
			t.Fatalf("child: %v\n%s", err, out)
		}
		if want := fmt.Sprintf("INODE %d\n", running); !strings.Contains(string(out), want) {
			t.Fatalf("child output %q, want %q", out, want)
		}
		fmt.Println("SAME IMAGE")
	}
}

// imageInode is the inode of the image this process runs.
func imageInode(t *testing.T) uint64 {
	t.Helper()
	var st syscall.Stat_t
	if err := syscall.Stat("/proc/self/exe", &st); err != nil {
		t.Fatal(err)
	}
	return st.Ino
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	src, err := os.Open(from)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	dst, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		dst.Close()
		t.Fatal(err)
	}
	if err := dst.Close(); err != nil {
		t.Fatal(err)
	}
}
