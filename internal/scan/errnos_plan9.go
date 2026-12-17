//go:build plan9

package scan

import "strconv"

// errno stands in for an error number on Plan 9, whose system call package
// reports errors as text and has no numbers. RaadMap is not released for
// Plan 9; it builds there, and every failed attempt reads as silence.
type errno int

// Error returns the number as text, so that an errno is an error.
func (e errno) Error() string {
	return "error number " + strconv.Itoa(int(e))
}

// The lists of error numbers are empty on Plan 9 (see errno).
var (
	// refusedErrnos would mean the host turned the connection down.
	refusedErrnos []errno
	// unreachableErrnos would mean the network reported the port
	// unreachable.
	unreachableErrnos []errno
	// udpUnreachableErrnos would be the further reports of a datagram
	// socket.
	udpUnreachableErrnos []errno
	// localErrnos would mean this machine ran out of what it needs.
	localErrnos []errno
)
