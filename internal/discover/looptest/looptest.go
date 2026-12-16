// Package looptest tells the tests of local network discovery what the
// machine they run on does with a datagram to a closed port of its own
// loopback address.
//
// Discovery by datagram depends on a device saying that nothing listens on
// the port it was sent to. Most machines say so; one whose firewall drops
// the report (the "stealth mode" of macOS), or one that happens to run a
// service on the port, does not, and a machine under load may hold the
// report back for a moment because it limits how many it sends a second.
// None of that is a defect in RaadMap, so a test that needs the report
// asks here first and skips, with the reason, when the machine gives none.
//
// The check is written apart from the code it guards (internal/discover's
// knock), on purpose: if both were one function, breaking it would make
// every test that depends on it skip instead of fail.
//
// Nothing here sends beyond the loopback address.
package looptest

import (
	"errors"
	"net"
	"net/netip"
	"syscall"
	"time"
)

// loopback is this machine's own IPv4 address.
var loopback = netip.MustParseAddr("127.0.0.1")

// ClosedPortReported sends one datagram of one byte to a UDP port of the
// loopback address and reports whether this machine answered, within wait,
// that nothing listens there. It is false when the port holds a service,
// when a firewall drops the report, and when the report was held back.
func ClosedPortReported(port uint16, wait time.Duration) bool {
	conn, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(loopback, port)))
	if err != nil {
		return false
	}
	defer conn.Close()
	if _, err := conn.Write([]byte{0}); err != nil {
		// The report of an earlier datagram can arrive as the error of a
		// later write; none was sent before this one, so this is a failure.
		return false
	}
	if err := conn.SetReadDeadline(time.Now().Add(wait)); err != nil {
		return false
	}
	var reply [1]byte
	_, err = conn.Read(reply[:])
	return errors.Is(err, syscall.ECONNREFUSED)
}

// UnusedPort returns a UDP port of the loopback address that nothing
// listens on: it is taken and given back, so the system holds it closed
// until some program is handed it again.
func UnusedPort() (uint16, error) {
	conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loopback, 0)))
	if err != nil {
		return 0, err
	}
	port := conn.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	return port, conn.Close()
}
