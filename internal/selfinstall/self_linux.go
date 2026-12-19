package selfinstall

import (
	"errors"
	"fmt"
	"os"
	"runtime"

	"golang.org/x/sys/unix"
)

// openSelf opens the running binary, even after its file was replaced.
func openSelf() (*os.File, error) { return os.Open("/proc/self/exe") }

// binaryLabel is the context internal/service/selinux/localport.cil gives the
// installed binary.
const binaryLabel = "system_u:object_r:localport_exec_t:s0"

// createLabelled runs create with binaryLabel as the SELinux file creation
// context, so the file never has another label. Without SELinux or the
// localport policy it only runs create.
func createLabelled(create func() (*os.File, error)) (*os.File, error) {
	known, err := knownLabel(binaryLabel)
	if err != nil {
		return nil, err
	}
	if !known {
		return create()
	}
	// The context is per thread, and Linux before 3.17 has no /proc/thread-self.
	runtime.LockOSThread()
	attr := fmt.Sprintf("/proc/self/task/%d/attr/fscreate", unix.Gettid())
	if err := os.WriteFile(attr, []byte(binaryLabel), 0); err != nil {
		runtime.UnlockOSThread()
		return nil, fmt.Errorf("set the SELinux label of the new file: %w", err)
	}
	f, err := create()
	if clearErr := os.WriteFile(attr, []byte("\n"), 0); clearErr != nil {
		// Keep the thread locked: no other goroutine may create files on it.
		if err == nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
		}
		return nil, errors.Join(err, fmt.Errorf("reset the SELinux label of new files: %w", clearErr))
	}
	runtime.UnlockOSThread()
	return f, err
}

// knownLabel reports whether the loaded SELinux policy defines label. Root can
// also set an undefined label.
func knownLabel(label string) (bool, error) {
	f, err := os.OpenFile("/sys/fs/selinux/context", os.O_RDWR, 0)
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.EROFS) {
		return false, nil // SELinux is off, or hidden from this container
	}
	if err != nil {
		return false, fmt.Errorf("check the SELinux label of the new file: %w", err)
	}
	defer f.Close()
	_, err = f.WriteString(label)
	if errors.Is(err, unix.EINVAL) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("check the SELinux label of the new file: %w", err)
	}
	return true, nil
}
