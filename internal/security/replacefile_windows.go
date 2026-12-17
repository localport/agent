//go:build windows

package security

import (
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// fileRenameInfo is FILE_RENAME_INFO with the Flags member of its union, the
// layout FileRenameInfoEx takes. FileName holds FileNameLength bytes.
type fileRenameInfo struct {
	Flags          uint32
	RootDirectory  windows.Handle
	FileNameLength uint32
	FileName       [1]uint16
}

// replaceFile follows Rust std's rename on Windows: MoveFileExW refuses a
// target that another handle holds open, even with FILE_SHARE_DELETE, so on
// ERROR_ACCESS_DENIED it retries once with a POSIX-semantics rename, which
// unlinks the held target and leaves the holder reading the old content.
func replaceFile(tmp, path string) error {
	err := os.Rename(tmp, path)
	if err == nil {
		return nil
	}
	linkErr, ok := err.(*os.LinkError)
	if !ok || linkErr.Err != windows.ERROR_ACCESS_DENIED {
		return err
	}
	if posixRename(tmp, path) != nil {
		return err
	}
	return nil
}

func posixRename(tmp, path string) error {
	target, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	name, err := windows.UTF16FromString(target)
	if err != nil {
		return err
	}
	src, err := windows.UTF16PtrFromString(tmp)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(src,
		windows.DELETE|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS,
		0)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(h) }()

	nameBytes := (len(name) - 1) * 2
	size := int(unsafe.Offsetof(fileRenameInfo{}.FileName)) + nameBytes + 2
	// []uint64 keeps the buffer aligned for the RootDirectory handle.
	buf := make([]uint64, (size+7)/8)
	info := (*fileRenameInfo)(unsafe.Pointer(&buf[0]))
	info.Flags = windows.FILE_RENAME_REPLACE_IF_EXISTS | windows.FILE_RENAME_POSIX_SEMANTICS
	info.FileNameLength = uint32(nameBytes)
	copy(unsafe.Slice(&info.FileName[0], len(name)), name)
	return windows.SetFileInformationByHandle(h, windows.FileRenameInfoEx, (*byte)(unsafe.Pointer(info)), uint32(size))
}
