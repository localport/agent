//go:build windows

package launcher

import (
	"fmt"
	"io/fs"

	"golang.org/x/sys/windows"
)

// StatFileID returns the identity of the regular file at path, following
// reparse points: the volume serial number and the file index. Any other file
// is an error wrapping fs.ErrInvalid.
func StatFileID(path string) (FileID, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return FileID{}, &fs.PathError{Op: "stat", Path: path, Err: err}
	}
	// FILE_FLAG_BACKUP_SEMANTICS opens a directory too, so it is reported as no
	// regular file instead of an access error.
	h, err := windows.CreateFile(p, 0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return FileID{}, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	defer func() { _ = windows.CloseHandle(h) }()
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return FileID{}, &fs.PathError{Op: "stat", Path: path, Err: err}
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return FileID{}, &fs.PathError{Op: "stat", Path: path, Err: fmt.Errorf("not a regular file: %w", fs.ErrInvalid)}
	}
	return FileID{Dev: uint64(info.VolumeSerialNumber), Ino: uint64(info.FileIndexHigh)<<32 | uint64(info.FileIndexLow)}, nil
}
