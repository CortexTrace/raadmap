//go:build darwin || freebsd || netbsd || openbsd || dragonfly

package colour

import "golang.org/x/sys/unix"

// readTerminal is the request that reads the settings of a terminal. It
// fails on anything that is not one.
const readTerminal = unix.TIOCGETA
