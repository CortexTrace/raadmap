//go:build !plan9

package discover

import (
	"errors"
	"syscall"
)

// refused reports whether err is the operating system passing on a
// report that nothing listens on the port a datagram was sent to: the
// error "connection refused" on a connected datagram socket.
func refused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED)
}
