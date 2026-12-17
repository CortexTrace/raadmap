//go:build !linux

package scan

import "syscall"

// unconnectedErrorsReported says that this system tells a datagram socket
// of an ICMP error only when the socket is connected to the port the error
// is about. A request whose answer may come from another port is therefore
// asked twice when the first try is silent (see systemExchange).
const unconnectedErrorsReported = false

// reportErrors changes nothing on this system: a connected datagram socket
// is told of a port reported unreachable without any option being set.
func reportErrors(_, _ string, _ syscall.RawConn) error { return nil }
