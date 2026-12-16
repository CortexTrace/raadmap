package discover

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"time"

	"github.com/cortextrace/raadmap/internal/realnet"
)

// This file sends the ordinary datagram that makes the operating system
// resolve an address: one empty UDP datagram to the discard port.

// discardPort is the port of the discard service (RFC 863), which by
// definition throws away whatever it is sent. Hardly any device runs it,
// so a device that is there usually answers that nothing listens on the
// port, which is itself proof that it is there.
const discardPort = 9

// knockFunc sends one empty datagram to a port of addr and reports whether
// the device answered it within wait, and how quickly.
type knockFunc func(ctx context.Context, addr netip.Addr, port uint16, wait time.Duration) (latency time.Duration, answered bool)

// knock sends addr one empty datagram and waits up to wait for the device
// to answer it. An answer is the device's report that nothing listens on
// the port (which the system hands back as a refused connection) or, from
// a device that does run a service there, a datagram in return. Either way
// the datagram makes the system resolve the address, which is what the
// sweep reads afterwards.
//
// This is the real network. A test may come here for a loopback address
// only (see internal/realnet); a test of another address gives the engine a
// scripted knock.
func knock(ctx context.Context, addr netip.Addr, port uint16, wait time.Duration) (latency time.Duration, answered bool) {
	realnet.MayReach("discover: a datagram", addr)
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, "udp", netip.AddrPortFrom(addr, port).String())
	if err != nil {
		return 0, false
	}
	defer conn.Close()
	udp, isUDP := conn.(*net.UDPConn)
	if !isUDP {
		return 0, false
	}
	sent := time.Now()
	if _, _, err := udp.WriteMsgUDP(nil, nil, nil); err != nil {
		return 0, false
	}
	if err := udp.SetReadDeadline(sent.Add(wait)); err != nil {
		return 0, false
	}
	// A sweep that is stopped does not wait out the answer.
	stop := context.AfterFunc(ctx, func() { _ = udp.SetReadDeadline(time.Now()) })
	defer stop()
	var reply [1]byte
	_, err = udp.Read(reply[:])
	if err == nil || errors.Is(err, syscall.ECONNREFUSED) {
		return time.Since(sent), true
	}
	return 0, false
}
