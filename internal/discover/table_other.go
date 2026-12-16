//go:build !(linux || darwin || dragonfly || freebsd || netbsd || openbsd)

package discover

import "context"

// tableSupported reports that this system has no neighbour table reader
// yet.
const tableSupported = false

// systemTable has no neighbour table to read on this system.
func systemTable(context.Context) ([]Entry, int, error) {
	return nil, 0, errNoTableReader
}
