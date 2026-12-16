//go:build !windows

package scan

import "syscall"

// The error numbers a connection attempt can end with, grouped by what they
// say about the port (POSIX.1-2017, System Interfaces, connect).
var (
	// refusedErrnos mean the host answered and turned the connection down.
	refusedErrnos = []syscall.Errno{syscall.ECONNREFUSED, syscall.ECONNRESET}
	// unreachableErrnos mean the network, or this machine's own routing or
	// packet filter, reported that the address or port cannot be reached.
	unreachableErrnos = []syscall.Errno{
		syscall.EHOSTUNREACH, syscall.ENETUNREACH, syscall.EHOSTDOWN,
		syscall.ENETDOWN, syscall.EACCES, syscall.EPERM,
	}
	// localErrnos mean this machine ran out of something it needs to open a
	// connection: file descriptors, local ports or buffer memory.
	localErrnos = []syscall.Errno{
		syscall.EMFILE, syscall.ENFILE, syscall.EADDRNOTAVAIL,
		syscall.ENOBUFS, syscall.ENOMEM,
	}
)
