//go:build !windows && !plan9

package scan

import "syscall"

// The error numbers a connection attempt can end with, grouped by what they
// say about the port (POSIX.1-2017, System Interfaces, connect).
var (
	// refusedErrnos mean the host answered and turned the connection down.
	refusedErrnos = []errno{syscall.ECONNREFUSED, syscall.ECONNRESET}
	// unreachableErrnos mean the network, or this machine's own routing or
	// packet filter, reported that the address or port cannot be reached.
	unreachableErrnos = []errno{
		syscall.EHOSTUNREACH, syscall.ENETUNREACH, syscall.EHOSTDOWN,
		syscall.ENETDOWN, syscall.EACCES, syscall.EPERM,
	}
	// udpUnreachableErrnos are the further error numbers a datagram socket
	// can be handed when the network reports that a UDP port cannot be
	// reached: Linux reports an ICMP "protocol unreachable" message as
	// ENOPROTOOPT.
	udpUnreachableErrnos = []errno{syscall.ENOPROTOOPT}
	// localErrnos mean this machine ran out of something it needs to open a
	// connection: file descriptors, local ports or buffer memory.
	localErrnos = []errno{
		syscall.EMFILE, syscall.ENFILE, syscall.EADDRNOTAVAIL,
		syscall.ENOBUFS, syscall.ENOMEM,
	}
)
