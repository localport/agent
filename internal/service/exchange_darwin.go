package service

import "golang.org/x/sys/unix"

// exchange atomically swaps the existing directory entries a and b (renamex_np RENAME_SWAP).
func exchange(a, b string) error { return unix.RenamexNp(a, b, unix.RENAME_SWAP) }

// renameNew moves a to b, which must not exist (renamex_np RENAME_EXCL).
func renameNew(a, b string) error { return unix.RenamexNp(a, b, unix.RENAME_EXCL) }
