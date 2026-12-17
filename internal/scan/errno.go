//go:build !plan9

package scan

import "syscall"

// errno is an error number of the operating system, the form in which it
// reports why a connection or a datagram failed (errnos_unix.go,
// errnos_windows.go).
type errno = syscall.Errno
