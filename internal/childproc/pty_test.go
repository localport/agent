//go:build linux || darwin

package childproc

import (
	"errors"
	"os"
	"os/exec"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// Closing the master ends a Read blocked on it: the end of a session must
// never wait on the session's own output.
func TestOpenPTYCloseEndsABlockedRead(t *testing.T) {
	master, slave, err := OpenPTY()
	if err != nil {
		t.Fatal(err)
	}
	defer slave.Close()
	got := make(chan error, 1)
	go func() {
		_, err := master.Read(make([]byte, 64))
		got <- err
	}()
	time.Sleep(100 * time.Millisecond)
	_ = master.Close()
	select {
	case err := <-got:
		if !errors.Is(err, os.ErrClosed) {
			t.Fatalf("blocked Read ended with %v, want os.ErrClosed", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("closing the master did not end a blocked Read")
	}
}

// Closing the master ends a Write blocked on a full input queue nobody reads.
func TestOpenPTYCloseEndsABlockedWrite(t *testing.T) {
	master, slave, err := OpenPTY()
	if err != nil {
		t.Fatal(err)
	}
	defer slave.Close()
	// A cooked terminal drops input past its line limit instead of blocking.
	stty := exec.Command("stty", "raw", "-echo")
	stty.Stdin = slave
	if out, err := stty.CombinedOutput(); err != nil {
		t.Fatalf("stty raw: %v: %s", err, out)
	}
	var written atomic.Int64
	got := make(chan error, 1)
	go func() {
		chunk := make([]byte, 1024)
		for {
			n, err := master.Write(chunk)
			written.Add(int64(n))
			if err != nil {
				got <- err
				return
			}
		}
	}()
	time.Sleep(300 * time.Millisecond)
	before := written.Load()
	time.Sleep(100 * time.Millisecond)
	if written.Load() != before {
		t.Fatal("the writer is not blocked")
	}
	_ = master.Close()
	select {
	case err := <-got:
		if !errors.Is(err, os.ErrClosed) {
			t.Fatalf("blocked Write ended with %v, want os.ErrClosed", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("closing the master did not end a blocked Write")
	}
}

// Closing the master fails the write of a process blocked on a full output
// queue, even when that process ignores SIGHUP.
func TestOpenPTYCloseFreesABlockedWriter(t *testing.T) {
	for name, script := range map[string]string{
		"hangup":         "while :; do printf 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\\n'; done",
		"hangup ignored": "trap '' HUP; while :; do printf 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\\n' || exit 7; done",
	} {
		t.Run(name, func(t *testing.T) {
			master, slave, err := OpenPTY()
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("/bin/sh", "-c", script)
			cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			_ = slave.Close()
			done := make(chan struct{})
			go func() { _ = cmd.Wait(); close(done) }()
			// Nobody reads the master: the writer fills the queue and sleeps.
			time.Sleep(300 * time.Millisecond)
			_ = master.Close()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				_ = cmd.Process.Kill()
				<-done
				t.Fatal("writer still blocked after the master closed")
			}
		})
	}
}
