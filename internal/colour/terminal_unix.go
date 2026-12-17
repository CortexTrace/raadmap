//go:build darwin || freebsd || netbsd || openbsd || dragonfly || linux

package colour

import "golang.org/x/sys/unix"

// isTerminal reports whether a file descriptor is a terminal: whether the
// system can read a terminal's settings from it.
func isTerminal(descriptor uintptr) bool {
	_, err := unix.IoctlGetTermios(int(descriptor), readTerminal)
	return err == nil
}

// enableSequences reports that the terminal understands escape sequences.
// On these systems a terminal needs nothing done; one that understands
// none says so in TERM, which Choose reads.
func enableSequences(uintptr) bool {
	return true
}
