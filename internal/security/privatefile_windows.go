//go:build windows

package security

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// On Windows the Go runtime derives mode bits from the read-only attribute, so
// access is the DACL's, set at creation: setting it afterwards would leave a
// key with inherited access for a moment under the user-writable %PROGRAMDATA%.
// allowedTrustees permits the owner, SYSTEM and Administrators (the set Win32
// OpenSSH enforces), plus the device service SID under the device state
// directory, and only SYSTEM and Administrators in the system identity store.

// openNoFollow opens path without traversing a junction or symlink.
func openNoFollow(path string) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	// FILE_SHARE_DELETE lets WritePrivateFileAtomic rename over this path
	// while it is open. Without it the rename fails with "Access is denied".
	// Replacing the file still requires the rights the DACL grants.
	h, err := windows.CreateFile(p,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

func createPrivate(path string) (*os.File, error) {
	sa, err := privateSecurityAttributes(path, false)
	if err != nil {
		return nil, err
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p,
		windows.GENERIC_WRITE,
		0,
		sa,
		windows.CREATE_NEW,
		windows.FILE_ATTRIBUTE_NORMAL,
		0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

// inspectPrivateDir opens path with FILE_FLAG_BACKUP_SEMANTICS, plus
// FILE_FLAG_OPEN_REPARSE_POINT unless follow, and checks on the handle that it
// is a directory, not a reparse point, owned by a trustee allowedTrustees
// returns for path. With secure it creates a missing directory and sets the
// protected DACL on the same handle. Without secure it changes nothing and
// refuses a DACL that lets another trustee write to the directory.
func inspectPrivateDir(path string, follow, secure bool) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return &fs.PathError{Op: "inspect", Path: path, Err: err}
	}
	access := uint32(windows.READ_CONTROL | windows.FILE_READ_ATTRIBUTES)
	if secure {
		sa, err := privateSecurityAttributes(path, true)
		if err != nil {
			return err
		}
		if err := windows.CreateDirectory(p, sa); err != nil && err != windows.ERROR_ALREADY_EXISTS {
			return &fs.PathError{Op: "create", Path: path, Err: err}
		}
		access |= windows.WRITE_DAC
	}

	// FILE_FLAG_OPEN_REPARSE_POINT opens a junction itself, so SetSecurityInfo
	// can never reach its target.
	flags := uint32(windows.FILE_FLAG_BACKUP_SEMANTICS)
	if !follow {
		flags |= windows.FILE_FLAG_OPEN_REPARSE_POINT
	}
	h, err := windows.CreateFile(p,
		access,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		flags,
		0)
	if err != nil {
		return &fs.PathError{Op: "open", Path: path, Err: err}
	}
	defer func() { _ = windows.CloseHandle(h) }()

	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return &fs.PathError{Op: "inspect", Path: path, Err: err}
	}
	if !follow && info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return ErrUntrustedPath.With(nil, fmt.Sprintf("%s is a reparse point; credential paths must not be redirected", path))
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return ErrUntrustedPath.With(nil, fmt.Sprintf("%s is not a directory", path))
	}

	current, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return &fs.PathError{Op: "read security descriptor of", Path: path, Err: err}
	}
	owner, _, err := current.Owner()
	if err != nil {
		return &fs.PathError{Op: "read owner of", Path: path, Err: err}
	}
	if err := assertOwnerIsTrusted(owner, path); err != nil {
		return err
	}
	t, err := currentTrust()
	if err != nil {
		return err
	}
	// The system identity store is never narrowed in place: what another
	// trustee could have read or put in it cannot be trusted.
	if !secure || t.inCustodyDir(path) {
		dacl, _, err := current.DACL()
		if err != nil {
			return &fs.PathError{Op: "read DACL of", Path: path, Err: err}
		}
		check := assertNoForeignWriter
		if t.inCustodyDir(path) {
			check = assertCustodyTrustees
		}
		if err := check(dacl, path); err != nil || !secure {
			return err
		}
	}

	sd, err := privateSecurityDescriptor(path, true)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return &fs.PathError{Op: "read DACL for", Path: path, Err: err}
	}
	if err := windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil); err != nil {
		return &fs.PathError{Op: "secure", Path: path, Err: err}
	}
	return nil
}

// openLockNoFollow opens or creates path with FILE_FLAG_OPEN_REPARSE_POINT and
// refuses a reparse point or directory from the handle attributes, so there is
// no window between check and use. The file can be deleted while open.
func openLockNoFollow(path string) (*os.File, error) {
	return openLockNoFollowShared(path, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE)
}

// OpenPinnedLockFile is OpenLockFile for a lock that must not be sidestepped
// by deleting its file: while the handle is open the file cannot be deleted
// or renamed (lockFileShare).
func OpenPinnedLockFile(path string) (*os.File, error) {
	return openLockNoFollowShared(path, lockFileShare)
}

// appendPrivate opens path with FILE_APPEND_DATA and no FILE_WRITE_DATA, so
// every write lands at the end of the file, and writes data with WriteFile on
// the raw handle (os.File would track its own offset).
func appendPrivate(path string, data []byte) error {
	sa, err := privateSecurityAttributes(path, false)
	if err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return &fs.PathError{Op: "open", Path: path, Err: err}
	}
	h, err := windows.CreateFile(p,
		windows.FILE_APPEND_DATA|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		sa,
		windows.OPEN_ALWAYS,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0)
	if err != nil {
		return &fs.PathError{Op: "open", Path: path, Err: err}
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return &fs.PathError{Op: "stat", Path: path, Err: err}
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		return ErrUntrustedPath.With(nil, fmt.Sprintf("%s is not a regular file of its own", path))
	}
	var n uint32
	if err := windows.WriteFile(h, data, &n, nil); err != nil {
		return fmt.Errorf("append to %s: %w", path, err)
	}
	if int(n) != len(data) {
		return fmt.Errorf("append to %s: wrote %d of %d bytes", path, n, len(data))
	}
	return nil
}

// openLockNoFollowShared is openLockNoFollow with the share mode share.
func openLockNoFollowShared(path string, share uint32) (*os.File, error) {
	sa, err := privateSecurityAttributes(path, false)
	if err != nil {
		return nil, err
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	h, err := windows.CreateFile(p,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		share,
		sa,
		windows.OPEN_ALWAYS,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0)
	if err != nil {
		// Without FILE_FLAG_BACKUP_SEMANTICS a directory or junction fails with
		// ERROR_ACCESS_DENIED; Lstat only names the cause of the failed open.
		if fi, lErr := os.Lstat(path); lErr == nil && (fi.IsDir() || fi.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0) {
			return nil, ErrUntrustedPath.With(nil, fmt.Sprintf("%s is not a regular file of its own", path))
		}
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		_ = windows.CloseHandle(h)
		return nil, &fs.PathError{Op: "inspect", Path: path, Err: err}
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		_ = windows.CloseHandle(h)
		return nil, ErrUntrustedPath.With(nil, fmt.Sprintf("%s is not a regular file of its own", path))
	}
	return os.NewFile(uintptr(h), path), nil
}

func verifyPrivate(f *os.File, path string) error {
	h := windows.Handle(f.Fd())

	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return &fs.PathError{Op: "inspect", Path: path, Err: err}
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return ErrUntrustedPath.With(nil, fmt.Sprintf("%s is a reparse point; credential paths must not be redirected", path))
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return ErrUntrustedPath.With(nil, fmt.Sprintf("%s is a directory, not a regular file", path))
	}
	// Refuse anything that is not a regular disk file, as on Unix. A named
	// pipe or device such as `\\.\pipe\...` opens and reads but has no DACL to
	// check.
	ft, err := windows.GetFileType(h)
	if err != nil {
		return ErrUntrustedPath.With(err, fmt.Sprintf("cannot read the file type of %s", path))
	}
	if ft != windows.FILE_TYPE_DISK {
		return ErrUntrustedPath.With(nil, fmt.Sprintf("%s is not a regular file", path))
	}

	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return &fs.PathError{Op: "read security descriptor of", Path: path, Err: err}
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return &fs.PathError{Op: "read owner of", Path: path, Err: err}
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return &fs.PathError{Op: "read DACL of", Path: path, Err: err}
	}
	// A NULL DACL grants everyone full control.
	if dacl == nil {
		return ErrUntrustedPath.With(nil, fmt.Sprintf("%s has no DACL, which grants full access to everyone", path))
	}

	// The owner must be a trustee allowedTrustees returns for path, matching
	// the Unix `st.Uid != euid` check.
	if err := assertOwnerIsTrusted(owner, path); err != nil {
		return err
	}

	allowed, err := allowedTrustees(path)
	if err != nil {
		return err
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return &fs.PathError{Op: fmt.Sprintf("read ACE %d of", i), Path: path, Err: err}
		}
		// Deny, audit and alarm ACEs grant nothing. Any other type may grant
		// access and is refused, including unrecognized ones.
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE, systemAuditACEType, systemAlarmACEType:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if !sidIn(sid, allowed) {
				return ErrUntrustedPath.With(nil, fmt.Sprintf("%s grants access to %s; only SYSTEM, Administrators, this account outside the system identity store and, under the device state directory, NT SERVICE\\localport-device may reach a private file",
					path, sid))

			}
		default:
			return ErrUntrustedPath.With(nil, fmt.Sprintf("%s carries an access-control entry of type %d this check cannot evaluate; refusing rather than assuming it grants nothing",
				path, ace.Header.AceType))

		}
	}
	return nil
}

// directoryWriteRights are the access rights that let a trustee add, replace
// or delete entries in a directory, or change who may. Values from winnt.h:
// FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_WRITE_EA, FILE_DELETE_CHILD,
// FILE_WRITE_ATTRIBUTES, DELETE, WRITE_DAC, WRITE_OWNER, GENERIC_ALL and
// GENERIC_WRITE.
const directoryWriteRights windows.ACCESS_MASK = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 |
	0x10000 | 0x40000 | 0x80000 | 0x10000000 | 0x40000000

// inheritOnlyACE marks an ACE that applies to children only (winnt.h).
const inheritOnlyACE = 0x08

// assertNoForeignWriter is the Windows form of the Unix group/other-write
// check on a directory: no allow ACE may grant write rights on the directory
// itself to anyone but the trustees allowedTrustees returns.
func assertNoForeignWriter(dacl *windows.ACL, path string) error {
	if dacl == nil {
		return ErrUntrustedPath.With(nil, fmt.Sprintf("%s has no DACL, which grants full access to everyone", path))
	}
	allowed, err := allowedTrustees(path)
	if err != nil {
		return err
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return &fs.PathError{Op: fmt.Sprintf("read ACE %d of", i), Path: path, Err: err}
		}
		// An inherit-only ACE applies to children, not to this directory.
		if ace.Header.AceFlags&inheritOnlyACE != 0 {
			continue
		}
		// As in verifyPrivate: deny, audit and alarm ACEs grant nothing, and
		// any other type than a plain allow is refused unevaluated.
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE, systemAuditACEType, systemAlarmACEType:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if ace.Mask&directoryWriteRights != 0 && !sidIn(sid, allowed) {
				return ErrUntrustedPath.With(nil, fmt.Sprintf("%s lets %s write to it; only SYSTEM, Administrators, this account outside the system identity store and, under the device state directory, NT SERVICE\\localport-device may", path, sid))
			}
		default:
			return ErrUntrustedPath.With(nil, fmt.Sprintf("%s carries an access-control entry of type %d this check cannot evaluate; refusing rather than assuming it grants nothing",
				path, ace.Header.AceType))

		}
	}
	return nil
}

// assertCustodyTrustees checks an existing directory of the system identity
// store: no allow ACE, inherit-only ones included, may grant any right to
// anyone but SYSTEM and Administrators (allowedTrustees there), since a
// trustee that could read the directory or its children could already have
// read the keys in it.
func assertCustodyTrustees(dacl *windows.ACL, path string) error {
	if dacl == nil {
		return ErrUntrustedPath.With(nil, fmt.Sprintf("%s has no DACL, which grants full access to everyone", path))
	}
	allowed, err := allowedTrustees(path)
	if err != nil {
		return err
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return &fs.PathError{Op: fmt.Sprintf("read ACE %d of", i), Path: path, Err: err}
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE, systemAuditACEType, systemAlarmACEType:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if !sidIn(sid, allowed) {
				return ErrUntrustedPath.With(nil, fmt.Sprintf("%s grants %s access; the system identity store grants only SYSTEM and Administrators", path, sid))
			}
		default:
			return ErrUntrustedPath.With(nil, fmt.Sprintf("%s carries an access-control entry of type %d this check cannot evaluate; refusing rather than assuming it grants nothing",
				path, ace.Header.AceType))
		}
	}
	return nil
}

// winnt.h ACE types x/sys/windows does not export, named so the switch above
// skips them explicitly; its default refuses every other type.
const (
	systemAuditACEType = 2
	systemAlarmACEType = 3
)

// assertOwnerIsTrusted refuses a file owned by another account.
//
// Administrators and SYSTEM are accepted: they install service credentials,
// and an administrator can take ownership of any object anyway.
func assertOwnerIsTrusted(owner *windows.SID, path string) error {
	trusted, err := allowedTrustees(path)
	if err != nil {
		return err
	}
	if !sidIn(owner, trusted) {
		return ErrUntrustedPath.With(errForeignOwner, fmt.Sprintf("%s is owned by %s, not by SYSTEM, Administrators, this account outside the system identity store or, under the device state directory, NT SERVICE\\localport-device", path, owner))
	}
	return nil
}

func privateSecurityAttributes(path string, dir bool) (*windows.SecurityAttributes, error) {
	sd, err := privateSecurityDescriptor(path, dir)
	if err != nil {
		return nil, err
	}
	return &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}, nil
}

// privateSecurityDescriptor builds a protected DACL (P: nothing inherited from
// the parent) granting full access to the current user, SYSTEM and
// Administrators only. A directory's entries are inherited by its children
// (OICI): setting the DACL propagates to unprotected children, which would
// otherwise each get an empty DACL.
//
// Under a device service directory (underServiceDir) a privileged process
// grants the device service's virtual account instead of its own user, so the
// elevated Administrator running up or set and the service can each read and
// replace what the other wrote. An elevated process names Administrators as
// owner there, which the service accepts; the service can only assign itself.
func privateSecurityDescriptor(path string, dir bool) (*windows.SECURITY_DESCRIPTOR, error) {
	t, err := currentTrust()
	if err != nil {
		return nil, err
	}
	inherit := ""
	if dir {
		inherit = "OICI"
	}
	if t.inCustodyDir(path) {
		return securityDescriptor(fmt.Sprintf("O:BAD:P(A;%[1]s;FA;;;SY)(A;%[1]s;FA;;;BA)", inherit))
	}
	grantee, owner := t.user, ""
	if t.servesServiceDir(path) {
		grantee = t.service
		if t.elevated {
			owner = "O:BA"
		}
	}
	return securityDescriptor(fmt.Sprintf("%[1]sD:P(A;%[2]s;FA;;;%[3]s)(A;%[2]s;FA;;;SY)(A;%[2]s;FA;;;BA)", owner, inherit, grantee))
}

func securityDescriptor(sddl string) (*windows.SECURITY_DESCRIPTOR, error) {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, fmt.Errorf("build security descriptor: %w", err)
	}
	return sd, nil
}

// processTrust decides which trustees this process accepts.
type processTrust struct {
	user     *windows.SID
	service  *windows.SID
	elevated bool
}

// privileged reports a process that uses the machine-wide root: an elevated
// Administrator or the device service's virtual account.
func (t processTrust) privileged() bool { return t.elevated || t.user.Equals(t.service) }

// servesServiceDir reports whether the service's virtual account is trusted for
// path: only in a privileged process and under a device service directory
// (underServiceDir), so the service SID never widens a check elsewhere. The
// rest of the device directory holds system files (systemfile_windows.go).
func (t processTrust) servesServiceDir(path string) bool {
	return t.privileged() && underServiceDir(path, os.Getenv("ProgramData"))
}

// inCustodyDir reports whether path is in the system identity store
// (underCustodyDir) and this process is elevated (an Administrator or
// SYSTEM, the launcher). There only SYSTEM and Administrators are trusted:
// the device service cannot open the store.
func (t processTrust) inCustodyDir(path string) bool {
	return t.elevated && underCustodyDir(path, os.Getenv("ProgramData"))
}

// serviceDirNames are the directories of %ProgramData%\localport-device that
// the device service shares with an elevated Administrator.
var serviceDirNames = []string{"state"}

// custodyDirNames are the directories of %ProgramData%\localport-device that
// only SYSTEM and Administrators reach: the system identity store.
var custodyDirNames = []string{"identity"}

// underServiceDir reports whether path is one of serviceDirNames under
// %ProgramData%\localport-device or below it.
func underServiceDir(path, programData string) bool {
	return underDeviceDir(path, programData, serviceDirNames)
}

// underCustodyDir reports whether path is one of custodyDirNames under
// %ProgramData%\localport-device or below it.
func underCustodyDir(path, programData string) bool {
	return underDeviceDir(path, programData, custodyDirNames)
}

// underDeviceDir reports whether path is at or below one of names under
// %ProgramData%\localport-device, compared case-insensitively as NTFS does.
func underDeviceDir(path, programData string, names []string) bool {
	programData = strings.TrimSpace(programData)
	if programData == "" || !filepath.IsAbs(path) {
		return false
	}
	p := filepath.Clean(path)
	for _, name := range names {
		root := filepath.Join(programData, DeviceDirName, name)
		if len(p) >= len(root) && strings.EqualFold(p[:len(root)], root) && (len(p) == len(root) || p[len(root)] == filepath.Separator) {
			return true
		}
	}
	return false
}

func currentTrust() (processTrust, error) {
	user, err := currentUserSID()
	if err != nil {
		return processTrust{}, err
	}
	service, err := windows.StringToSid(ServiceSID(WindowsServiceName))
	if err != nil {
		return processTrust{}, fmt.Errorf("resolve the device service SID: %w", err)
	}
	return processTrust{user: user, service: service, elevated: windows.GetCurrentProcessToken().IsElevated()}, nil
}

func currentUserSID() (*windows.SID, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("read process token: %w", err)
	}
	return user.User.Sid, nil
}

// allowedTrustees returns the SIDs that may own or access the private file
// or directory at path: SYSTEM and Administrators, and this account outside
// the system identity store (inCustodyDir); for a privileged process under a
// device service directory (underServiceDir) also the device service's
// virtual account NT SERVICE\localport-device.
func allowedTrustees(path string) ([]*windows.SID, error) {
	t, err := currentTrust()
	if err != nil {
		return nil, err
	}
	var allowed []*windows.SID
	if !t.inCustodyDir(path) {
		allowed = append(allowed, t.user)
	}
	if t.servesServiceDir(path) {
		allowed = append(allowed, t.service)
	}
	for _, wk := range []windows.WELL_KNOWN_SID_TYPE{
		windows.WinLocalSystemSid,
		windows.WinBuiltinAdministratorsSid,
	} {
		sid, err := windows.CreateWellKnownSid(wk)
		if err != nil {
			return nil, fmt.Errorf("resolve well-known SID: %w", err)
		}
		allowed = append(allowed, sid)
	}
	return allowed, nil
}

func sidIn(sid *windows.SID, set []*windows.SID) bool {
	for _, s := range set {
		if s != nil && sid.Equals(s) {
			return true
		}
	}
	return false
}
