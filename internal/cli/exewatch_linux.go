package cli

import (
	"bytes"
	"debug/elf"
	"errors"
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// watchExecutable calls replaced once a rename, close after write or delete
// of path's name leaves a different file at path that is ready to run; a file
// not ready yet is checked again at the next event. Creation alone is ignored,
// since a file is complete only once its writer closes or renames it. stop
// closes the inotify descriptor, which ends the poller's read.
func watchExecutable(path string, replaced func()) (stop func(), err error) {
	changed, err := replacedCheck(path)
	if err != nil {
		return nil, err
	}
	dir, name := watchedDir(path)
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, fmt.Errorf("inotify: %w", err)
	}
	const mask = unix.IN_MOVED_TO | unix.IN_CLOSE_WRITE | unix.IN_MOVED_FROM | unix.IN_DELETE | unix.IN_ONLYDIR
	if _, err := unix.InotifyAddWatch(fd, dir, mask); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("inotify watch %s: %w", dir, err)
	}
	f := os.NewFile(uintptr(fd), "inotify")
	ready := readyGate(path)
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 64*(unix.SizeofInotifyEvent+unix.NAME_MAX+1))
		for {
			n, err := f.Read(buf)
			if err != nil {
				if !errors.Is(err, os.ErrClosed) {
					logEventf("upgrade watch: read: %v", err)
				}
				return
			}
			if namedEvent(buf[:n], name) && changed() && ready() {
				replaced()
				return
			}
		}
	}()
	return func() {
		_ = f.Close()
		<-done
	}, nil
}

// namedEvent reports whether buf, whole inotify events, holds one for name.
func namedEvent(buf []byte, name string) bool {
	for off := 0; off+unix.SizeofInotifyEvent <= len(buf); {
		ev := (*unix.InotifyEvent)(unsafe.Pointer(&buf[off]))
		end := off + unix.SizeofInotifyEvent + int(ev.Len)
		if end > len(buf) {
			return false
		}
		got := buf[off+unix.SizeofInotifyEvent : end]
		if i := bytes.IndexByte(got, 0); i >= 0 {
			got = got[:i]
		}
		if string(got) == name {
			return true
		}
		off = end
	}
	return false
}

// elfMachines maps each Linux GOARCH localport is built for to its ELF machine.
var elfMachines = map[string]elf.Machine{
	"amd64":    elf.EM_X86_64,
	"arm64":    elf.EM_AARCH64,
	"arm":      elf.EM_ARM,
	"386":      elf.EM_386,
	"riscv64":  elf.EM_RISCV,
	"mips":     elf.EM_MIPS,
	"mipsle":   elf.EM_MIPS,
	"mips64":   elf.EM_MIPS,
	"mips64le": elf.EM_MIPS,
}

// executableReady checks that the file at path is a whole ELF executable for
// this process's architecture. Parsing reads the section headers, which the
// Go linker writes at the end of the file, so a truncated file fails.
func executableReady(path string) error {
	f, err := elf.Open(path)
	if err != nil {
		return fmt.Errorf("%s is not a complete ELF file: %w", path, err)
	}
	defer f.Close()
	want, ok := elfMachines[runtime.GOARCH]
	if !ok {
		return fmt.Errorf("no ELF machine is known for %s", runtime.GOARCH)
	}
	if f.Machine != want || (f.Type != elf.ET_EXEC && f.Type != elf.ET_DYN) {
		return fmt.Errorf("%s is a %v %v file, not an executable for %s", path, f.Type, f.Machine, runtime.GOARCH)
	}
	return nil
}
