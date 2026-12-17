//go:build windows

package scan

import "syscall"

// Windows reports socket errors with its own numbers, not the POSIX ones
// the syscall package names. The values are from Microsoft's "Windows
// Sockets Error Codes" reference.
const (
	wsaEACCES        syscall.Errno = 10013
	wsaEMFILE        syscall.Errno = 10024
	wsaEADDRNOTAVAIL syscall.Errno = 10049
	wsaENETDOWN      syscall.Errno = 10050
	wsaENETUNREACH   syscall.Errno = 10051
	wsaECONNRESET    syscall.Errno = 10054
	wsaENOBUFS       syscall.Errno = 10055
	wsaECONNREFUSED  syscall.Errno = 10061
	wsaEHOSTDOWN     syscall.Errno = 10064
	wsaEHOSTUNREACH  syscall.Errno = 10065
)

// The error numbers a connection attempt can end with, grouped by what they
// say about the port.
var (
	// refusedErrnos mean the host answered and turned the connection down.
	refusedErrnos = []errno{wsaECONNREFUSED, wsaECONNRESET}
	// unreachableErrnos mean the network, or this machine's own routing or
	// packet filter, reported that the address or port cannot be reached.
	unreachableErrnos = []errno{wsaEHOSTUNREACH, wsaENETUNREACH, wsaEHOSTDOWN, wsaENETDOWN, wsaEACCES}
	// udpUnreachableErrnos are further error numbers a datagram socket can
	// be handed about an unreachable UDP port; Windows has none beyond the
	// list above.
	udpUnreachableErrnos = []errno{}
	// localErrnos mean this machine ran out of something it needs to open a
	// connection: sockets, local ports or buffer memory.
	localErrnos = []errno{wsaEMFILE, wsaEADDRNOTAVAIL, wsaENOBUFS}
)
