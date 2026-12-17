//go:build cgo && linux

package sessionhelper

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/pkg/sftp"

	"github.com/localport/agent/internal/launcher"
)

// An own-uid helper whose binary a package upgrade replaced after it started
// still serves sftp: it starts its file server from the image it runs, not
// from the file now at its path.
func TestOwnUIDFilesServerRunsTheHelpersImage(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "localport")
	content, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, content, 0o755); err != nil {
		t.Fatal(err)
	}
	replace := func() {
		next := bin + ".new"
		if err := os.WriteFile(next, []byte("#!/bin/sh\nexit 3\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(next, bin); err != nil {
			t.Fatal(err)
		}
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "in.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := startOwnUIDFrom(t, bin, launcher.HelperRequest{Kind: launcher.KindSFTP, Login: currentLogin(t).Username, Root: root, FilesDownload: true, AllowRootLogin: asRoot}, replace)
	if !s.reply.Started {
		t.Fatalf("sftp reply %+v; want started", s.reply)
	}
	conn := &frameConn{ch: s.channel, fr: launcher.NewFrameReader(s.channel)}
	client, err := sftp.NewClientPipe(conn, conn)
	if err != nil {
		t.Fatalf("sftp from the replaced helper: %v", err)
	}
	defer client.Close()
	f, err := client.Open("/in.txt")
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(f)
	_ = f.Close()
	if err != nil || string(got) != "hello" {
		t.Fatalf("read %q, %v; want hello", got, err)
	}
}
