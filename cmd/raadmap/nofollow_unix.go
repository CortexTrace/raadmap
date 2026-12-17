//go:build unix

package main

// This file holds the parts of opening a results file that differ by
// system, for the systems of the Unix family: the flag that refuses to open
// through a symbolic link, and the test of whether a folder may be written
// by users other than the one who runs RaadMap.

import (
	"os"
	"syscall"
)

// noFollow is the open flag that makes the open fail when the last part of
// the path is a symbolic link.
const noFollow = syscall.O_NOFOLLOW

// sharedFolder reports whether a folder may be written by users other than
// the one who runs RaadMap: it is writable by every user, or writable by
// its group and owned by someone else. Such a user could plant a link
// there under the name of a results file. The folder's own mode and owner
// are read, which only its owner or root can change.
func sharedFolder(info os.FileInfo) bool {
	perm := info.Mode().Perm()
	if perm&0o002 != 0 {
		return true
	}
	if perm&0o020 == 0 {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return !ok || int(st.Uid) != os.Geteuid()
}
