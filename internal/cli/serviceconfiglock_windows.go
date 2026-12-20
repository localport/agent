package cli

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/localport/agent/internal/service"
)

// The service configuration mutex serializes every writer of the device
// service definitions and the installed localport.exe: up and the service
// commands. Only SYSTEM and Administrators can open its private namespace, so
// no other account can take the name first.
const (
	serviceConfigNamespace = "LocalportServiceConfig"
	serviceConfigMutex     = serviceConfigNamespace + `\ServiceConfig`
	serviceConfigSDDL      = "D:P(A;;GA;;;SY)(A;;GA;;;BA)"
	// serviceConfigNamespaceTries bounds the create-else-open loop, which
	// repeats only when the namespace closes between the two calls.
	serviceConfigNamespaceTries = 8
)

// serviceConfigLockWait bounds the wait for another writer.
var serviceConfigLockWait = 2 * time.Minute

// errServiceConfigHeld is the wait for another writer running out, as
// distinct from failing to open the lock at all.
var errServiceConfigHeld = errors.New("another up or service command holds the service configuration mutex")

// serviceConfigWaiting, when set by a test, runs once a writer holds its
// namespace and mutex handles and starts waiting.
var serviceConfigWaiting func()

var (
	kernel32                       = windows.NewLazySystemDLL("kernel32.dll")
	procCreateBoundaryDescriptorW  = kernel32.NewProc("CreateBoundaryDescriptorW")
	procAddSIDToBoundaryDescriptor = kernel32.NewProc("AddSIDToBoundaryDescriptor")
	procDeleteBoundaryDescriptor   = kernel32.NewProc("DeleteBoundaryDescriptor")
	procCreatePrivateNamespaceW    = kernel32.NewProc("CreatePrivateNamespaceW")
	procOpenPrivateNamespaceW      = kernel32.NewProc("OpenPrivateNamespaceW")
	procClosePrivateNamespace      = kernel32.NewProc("ClosePrivateNamespace")
)

// lockServiceConfig takes the service configuration mutex. It takes an abandoned
// one too: lockServiceDefinitions resolves what its holder left open. The mutex
// belongs to the OS thread, so the caller stays on its thread until unlock.
// Every failure carries AG091.
func lockServiceConfig(ctx context.Context) (func(), error) {
	runtime.LockOSThread()
	release, err := takeServiceConfigMutex(ctx)
	if err != nil {
		runtime.UnlockOSThread()
		return nil, errServiceConfigBusy.With(err, "")
	}
	return func() {
		release()
		runtime.UnlockOSThread()
	}, nil
}

// lockServiceDefinitions is lockServiceConfig for up and the service commands.
// It resolves an interrupted install first, whose rollback would otherwise undo
// this command's change. A process cannot take it twice at once.
func lockServiceDefinitions(ctx context.Context) (func(), error) {
	dir, err := installDir()
	if err != nil {
		return nil, err
	}
	return lockAndRecover(ctx, windowsInstallHost{}, dir)
}

// takeServiceConfigMutex opens the private namespace and waits for the
// mutex in it. The namespace handle stays open while the mutex is held.
func takeServiceConfigMutex(ctx context.Context) (func(), error) {
	ns, err := openServiceConfigNamespace()
	if err != nil {
		return nil, err
	}
	closeNamespace := func() { _, _, _ = procClosePrivateNamespace.Call(ns, 0) }
	sd, err := windows.SecurityDescriptorFromString(serviceConfigSDDL)
	if err != nil {
		closeNamespace()
		return nil, err
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	name, err := windows.UTF16PtrFromString(serviceConfigMutex)
	if err != nil {
		closeNamespace()
		return nil, err
	}
	h, err := windows.CreateMutex(&sa, false, name)
	if err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		closeNamespace()
		return nil, fmt.Errorf("open the service configuration mutex: %w", err)
	}
	release := func() {
		_ = windows.CloseHandle(h)
		closeNamespace()
	}
	if serviceConfigWaiting != nil {
		serviceConfigWaiting()
	}
	deadline := time.Now().Add(serviceConfigLockWait)
	for {
		ev, err := windows.WaitForSingleObject(h, 250)
		switch {
		case err != nil:
			release()
			return nil, fmt.Errorf("wait for the service configuration mutex: %w", err)
		case ev == windows.WAIT_OBJECT_0 || ev == windows.WAIT_ABANDONED:
			return func() {
				_ = windows.ReleaseMutex(h)
				release()
			}, nil
		}
		if ctx.Err() != nil || time.Now().After(deadline) {
			release()
			return nil, errServiceConfigHeld
		}
	}
}

// openServiceConfigNamespace creates the private namespace, or opens it when
// another writer created it first. The loop repeats when the namespace
// closed between a failed create and the open.
func openServiceConfigNamespace() (uintptr, error) {
	alias, err := windows.UTF16PtrFromString(serviceConfigNamespace)
	if err != nil {
		return 0, err
	}
	bd, _, callErr := procCreateBoundaryDescriptorW.Call(uintptr(unsafe.Pointer(alias)), 0)
	if bd == 0 {
		return 0, fmt.Errorf("create the boundary descriptor: %w", callErr)
	}
	defer func() { _, _, _ = procDeleteBoundaryDescriptor.Call(bd) }()
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return 0, err
	}
	if r, _, callErr := procAddSIDToBoundaryDescriptor.Call(uintptr(unsafe.Pointer(&bd)), uintptr(unsafe.Pointer(admins))); r == 0 {
		return 0, fmt.Errorf("add the Administrators SID to the boundary descriptor: %w", callErr)
	}
	sd, err := windows.SecurityDescriptorFromString(serviceConfigSDDL)
	if err != nil {
		return 0, err
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	for range serviceConfigNamespaceTries {
		ns, _, createErr := procCreatePrivateNamespaceW.Call(uintptr(unsafe.Pointer(&sa)), bd, uintptr(unsafe.Pointer(alias)))
		if ns != 0 {
			return ns, nil
		}
		if !errors.Is(createErr, windows.ERROR_ALREADY_EXISTS) {
			return 0, fmt.Errorf("create the service configuration namespace: %w", createErr)
		}
		ns, _, openErr := procOpenPrivateNamespaceW.Call(bd, uintptr(unsafe.Pointer(alias)))
		if ns != 0 {
			return ns, nil
		}
		if !errors.Is(openErr, windows.ERROR_PATH_NOT_FOUND) {
			return 0, fmt.Errorf("open the service configuration namespace: %w", openErr)
		}
	}
	return 0, errors.New("the service configuration namespace kept closing between create and open")
}

// lockInstalledService is lockServiceDefinitions: the mutex needs no directory.
func lockInstalledService(ctx context.Context, _ service.Manager) (func(), error) {
	return lockServiceDefinitions(ctx)
}
