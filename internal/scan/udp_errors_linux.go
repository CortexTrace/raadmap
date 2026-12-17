//go:build linux

package scan

import (
	"strings"
	"syscall"
)

// unconnectedErrorsReported says that on Linux a socket with IP_RECVERR set
// is told of ICMP errors even when it is connected to no peer (udp(7): "All
// fatal errors will be passed to the user as an error return even when the
// socket is not connected"; ip(7), IP_RECVERR, for the rest).
const unconnectedErrorsReported = true

// reportErrors sets IP_RECVERR (IPV6_RECVERR for IPv6) on a new socket.
// Without it Linux passes a connected datagram socket only the errors it
// counts as fatal, among them "port unreachable"; with it the socket is
// also told when a router reports the network or the host unreachable
// (ip(7), ipv6(7)). The error reaches the next read as its error number.
func reportErrors(network, _ string, c syscall.RawConn) error {
	level, option := syscall.IPPROTO_IP, syscall.IP_RECVERR
	if strings.HasSuffix(network, "6") {
		level, option = syscall.IPPROTO_IPV6, syscall.IPV6_RECVERR
	}
	var setErr error
	if err := c.Control(func(fd uintptr) {
		setErr = syscall.SetsockoptInt(int(fd), level, option, 1)
	}); err != nil {
		return err
	}
	return setErr
}
