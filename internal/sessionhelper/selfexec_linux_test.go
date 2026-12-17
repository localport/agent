//go:build cgo && linux

package sessionhelper

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// openAt opens a new file on the free descriptor fd; the caller closes it.
func openAt(t *testing.T, fd int) {
	t.Helper()
	f, err := os.Create(filepath.Join(t.TempDir(), "build"))
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Dup3(int(f.Fd()), fd, 0); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
}

func isOpen(fd int) bool {
	_, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	return err == nil
}

func TestHostBuildFiles(t *testing.T) {
	const first = 200
	for _, tc := range []struct {
		name    string
		open    int // descriptors open from first on
		count   string
		want    int
		wantErr string
	}{
		{name: "count with one more descriptor after it", open: 3, count: "2", want: 2},
		{name: "count of zero", open: 1, count: "0", want: 0},
		{name: "absent", open: 2, count: "", wantErr: "not a host build count"},
		{name: "malformed", open: 2, count: "02", wantErr: "not a host build count"},
		{name: "negative", open: 2, count: "-1", wantErr: "not a host build count"},
		{name: "above the image's builds", open: 3, count: "3", wantErr: "not a host build count"},
		{name: "counted descriptor closed", open: 1, count: "2", wantErr: "host build descriptor 201"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for fd := first; fd < first+tc.open; fd++ {
				openAt(t, fd)
			}
			builds, err := hostBuildFiles(first, tc.count)
			// The builds own their descriptors; the test closes the rest.
			t.Cleanup(func() {
				for _, b := range builds {
					_ = b.Close()
				}
				for fd := first + len(builds); fd < first+tc.open; fd++ {
					_ = unix.Close(fd)
				}
			})
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("hostBuildFiles error = %v, want %q", err, tc.wantErr)
				}
				if tc.name == "counted descriptor closed" && isOpen(first) {
					t.Fatal("a refused count left the descriptors it took open")
				}
				return
			}
			if err != nil || len(builds) != tc.want {
				t.Fatalf("hostBuildFiles = %d files, %v; want %d", len(builds), err, tc.want)
			}
			for i, b := range builds {
				if int(b.Fd()) != first+i {
					t.Fatalf("build %d on descriptor %d, want %d", i, b.Fd(), first+i)
				}
				flags, _ := unix.FcntlInt(b.Fd(), unix.F_GETFD, 0)
				if flags&unix.FD_CLOEXEC == 0 {
					t.Fatalf("build on descriptor %d is not close-on-exec", b.Fd())
				}
			}
			for fd := first + tc.want; fd < first+tc.open; fd++ {
				flags, _ := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
				if flags&unix.FD_CLOEXEC != 0 {
					t.Fatalf("descriptor %d past the count was taken", fd)
				}
			}
		})
	}
}

func TestLoaderProgramFD(t *testing.T) {
	const other, self = 210, 211
	openAt(t, other)
	t.Cleanup(func() { _ = unix.Close(other) })
	exe, err := os.Open(selfExePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Dup3(int(exe.Fd()), self, 0); err != nil {
		t.Fatal(err)
	}
	_ = exe.Close()
	t.Cleanup(func() { _ = unix.Close(self) })
	for _, tc := range []struct {
		arg0 string
		want bool
	}{
		{arg0: programPath(other), want: true},
		{arg0: programPath(self)},       // the kernel loaded this file itself
		{arg0: programPath(212)},        // not open
		{arg0: "/proc/self/fd/0210"},    // not canonical
		{arg0: "/proc/self/fd/2"},       // a standard descriptor
		{arg0: "localport-session"},     // a kernel exec by path
		{arg0: "/proc/self/fd/210/../"}, // not a number
	} {
		fd, ok := loaderProgramFD(tc.arg0)
		if ok != tc.want || (ok && fd != other) {
			t.Errorf("loaderProgramFD(%q) = %d, %v; want %v", tc.arg0, fd, ok, tc.want)
		}
	}
}

func TestBindSelf(t *testing.T) {
	prog, err := os.Open(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	defer prog.Close()
	channel := os.Stdin
	for _, tc := range []struct {
		name      string
		program   *os.File
		path      string
		wantArgs  []string
		wantFiles []*os.File
	}{
		{name: "kernel-loaded", path: selfExePath, wantArgs: []string{"localport-session", ForwardServerMode}, wantFiles: []*os.File{channel}},
		{name: "loader-run re-execution", program: prog, path: selfExePath, wantArgs: []string{"localport-session", "/proc/self/fd/4", ForwardServerMode}, wantFiles: []*os.File{channel, prog}},
		{name: "loader-run other program", program: prog, path: "/bin/sh", wantArgs: []string{"localport-session", ForwardServerMode}, wantFiles: []*os.File{channel}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hostProgram = tc.program
			t.Cleanup(func() { hostProgram = nil })
			cmd := &exec.Cmd{Path: tc.path, Args: []string{"localport-session", ForwardServerMode}, ExtraFiles: []*os.File{channel}}
			bindSelf(cmd)
			if !slices.Equal(cmd.Args, tc.wantArgs) || !slices.Equal(cmd.ExtraFiles, tc.wantFiles) || cmd.Path != tc.path {
				t.Fatalf("bindSelf = %s %q %v; want %s %q %v", cmd.Path, cmd.Args, cmd.ExtraFiles, tc.path, tc.wantArgs, tc.wantFiles)
			}
		})
	}
}
