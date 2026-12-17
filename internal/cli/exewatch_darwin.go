package cli

import (
	"context"
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/unix"

	"github.com/localport/agent/internal/service"
)

// stopIdent is the EVFILT_USER event stop triggers to end the wait.
const stopIdent = 1

// fileEvents are the vnode events of a new file that is not ready yet: its
// writer appended, wrote, changed its attributes (the signature's extended
// attribute included), renamed or deleted it.
const fileEvents = unix.NOTE_WRITE | unix.NOTE_EXTEND | unix.NOTE_ATTRIB | unix.NOTE_RENAME | unix.NOTE_DELETE

// watchExecutable calls replaced once a change in path's directory leaves a
// different file at path that is ready to run. A directory event does not say
// when a copied-in file is complete, so a file not ready yet is watched itself
// and checked again on each of its events. stop ends the wait through a user
// event on the same kqueue.
func watchExecutable(path string, replaced func()) (stop func(), err error) {
	changed, err := replacedCheck(path)
	if err != nil {
		return nil, err
	}
	dir, _ := watchedDir(path)
	dirFD, err := unix.Open(dir, unix.O_EVTONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", dir, err)
	}
	kq, err := unix.Kqueue()
	if err != nil {
		_ = unix.Close(dirFD)
		return nil, fmt.Errorf("kqueue: %w", err)
	}
	unix.CloseOnExec(kq)
	closeAll := func() {
		_ = unix.Close(kq)
		_ = unix.Close(dirFD)
	}
	changes := []unix.Kevent_t{
		{Ident: uint64(dirFD), Filter: unix.EVFILT_VNODE, Flags: unix.EV_ADD | unix.EV_CLEAR, Fflags: unix.NOTE_WRITE},
		{Ident: stopIdent, Filter: unix.EVFILT_USER, Flags: unix.EV_ADD | unix.EV_CLEAR},
	}
	if _, err := unix.Kevent(kq, changes, nil, nil); err != nil {
		closeAll()
		return nil, fmt.Errorf("kevent register %s: %w", dir, err)
	}
	ready := readyGate(path)
	// pending is the descriptor of the file watched until it is ready, or -1.
	// Only the watch goroutine uses it, and closes it on return.
	pending := -1
	// watchPending moves the file watch to the file now at path. Closing a
	// descriptor removes its kevent.
	watchPending := func() {
		if pending >= 0 {
			_ = unix.Close(pending)
			pending = -1
		}
		fd, err := unix.Open(path, unix.O_EVTONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if err != nil {
			return
		}
		ev := []unix.Kevent_t{{Ident: uint64(fd), Filter: unix.EVFILT_VNODE, Flags: unix.EV_ADD | unix.EV_CLEAR, Fflags: fileEvents}}
		if _, err := unix.Kevent(kq, ev, nil, nil); err != nil {
			_ = unix.Close(fd)
			logEventf("upgrade watch: watch the new file: %v", err)
			return
		}
		pending = fd
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			if pending >= 0 {
				_ = unix.Close(pending)
			}
		}()
		events := make([]unix.Kevent_t, 4)
		for {
			n, err := unix.Kevent(kq, nil, events, nil)
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if err != nil {
				logEventf("upgrade watch: kevent: %v", err)
				return
			}
			dirEvent := false
			for _, ev := range events[:n] {
				if ev.Filter == unix.EVFILT_USER {
					return
				}
				dirEvent = dirEvent || ev.Ident == uint64(dirFD)
			}
			if !changed() {
				continue
			}
			// The new file is watched before it is checked: a writer that
			// finishes during the check still leaves an event.
			if dirEvent || pending < 0 {
				watchPending()
			}
			if ready() {
				replaced()
				return
			}
		}
	}()
	return func() {
		trigger := []unix.Kevent_t{{Ident: stopIdent, Filter: unix.EVFILT_USER, Fflags: unix.NOTE_TRIGGER}}
		if _, err := unix.Kevent(kq, trigger, nil, nil); err == nil {
			<-done
		}
		closeAll()
	}, nil
}

// readyTimeout bounds one signature check of a new file.
const readyTimeout = 30 * time.Second

// executableReady checks that path is a complete localport binary signed by
// Localport; codesign's strict check fails a partial copy.
func executableReady(path string) error {
	ctx, cancel := context.WithTimeout(context.Background(), readyTimeout)
	defer cancel()
	return service.VerifyCLI(ctx, path)
}
