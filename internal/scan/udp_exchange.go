package scan

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/cortextrace/raadmap/internal/probe"
	"github.com/cortextrace/raadmap/internal/realnet"
)

// This file sends one datagram and reads what comes back, with ordinary
// sockets that need no special privileges.
//
// A UDP port is asked with a connected socket: a socket bound to the one
// address and port it sends to. The operating system then hands the socket
// the ICMP error a host sends when nothing listens on the port, as the error
// "connection refused" on the next read, which is how an unprivileged
// program learns that a UDP port is closed:
//
//   - Linux: udp(7) says all fatal errors are passed to the user as an error
//     return; ip(7) describes IP_RECVERR, which also passes the errors that
//     are not fatal (a network or host reported unreachable by a router).
//     RaadMap sets it, so every ICMP "destination unreachable" message
//     reaches the read (see udp_errors_linux.go).
//   - macOS and the BSD systems: a connected datagram socket is told of a
//     port reported unreachable (ECONNREFUSED on the read). An unconnected
//     one is told nothing.
//   - Windows: Microsoft's reference for recv gives WSAECONNRESET on a
//     datagram socket the meaning "a previous send resulted in an ICMP Port
//     Unreachable message".

// exchange is one datagram to send and how to listen for its answer.
type exchange struct {
	// to is the address and port asked.
	to netip.AddrPort
	// payload is the datagram's data; it may be empty.
	payload []byte
	// anyPort accepts an answer from any port of the address (see
	// probe.Datagram.AnyPort).
	anyPort bool
	// timeout is how long to wait for an answer.
	timeout time.Duration
}

// exchangeFunc sends one datagram and returns the answer, or the error the
// wait ended with: a timeout when nothing came back, or the error number
// the operating system reported. Tests replace it to scan a network that
// exists only in memory.
type exchangeFunc func(ctx context.Context, x exchange) ([]byte, error)

// systemExchange sends a datagram with the operating system's stack.
//
// This is the real network. A test may come here for a loopback address
// only (see internal/realnet); a test of another address gives the scanner
// a scripted exchange.
func systemExchange(ctx context.Context, x exchange) ([]byte, error) {
	realnet.MayReach("scan: a datagram", x.to.Addr())
	if !x.anyPort {
		return connectedExchange(ctx, x)
	}
	answer, err := unconnectedExchange(ctx, x)
	if err == nil || unconnectedErrorsReported || !isTimeout(err) || ctx.Err() != nil {
		return answer, err
	}
	// This system tells an unconnected socket nothing of a closed port, so
	// silence there may be a closed port. A connected socket is told, and
	// settles it: the same question is put once more through one.
	return connectedExchange(ctx, x)
}

// connectedExchange asks through a socket connected to the port, which
// hears the port's own answers and the errors reported about it.
func connectedExchange(ctx context.Context, x exchange) ([]byte, error) {
	d := net.Dialer{Control: reportErrors}
	conn, err := d.DialContext(ctx, "udp", x.to.String())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := interruptOnDone(ctx, conn)
	defer stop()
	if err := conn.SetDeadline(time.Now().Add(x.timeout)); err != nil {
		return nil, err
	}
	if _, err := conn.Write(x.payload); err != nil {
		return nil, err
	}
	buf := make([]byte, probe.MaxDatagramAnswer)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// unconnectedExchange asks through a socket bound to no peer, which hears
// an answer from any port of the address asked. Datagrams from other
// addresses are not answers and are passed over.
func unconnectedExchange(ctx context.Context, x exchange) ([]byte, error) {
	network := "udp4"
	if x.to.Addr().Is6() && !x.to.Addr().Is4In6() {
		network = "udp6"
	}
	lc := net.ListenConfig{Control: reportErrors}
	conn, err := lc.ListenPacket(ctx, network, ":0")
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := interruptOnDone(ctx, conn)
	defer stop()
	if err := conn.SetDeadline(time.Now().Add(x.timeout)); err != nil {
		return nil, err
	}
	if _, err := conn.WriteTo(x.payload, net.UDPAddrFromAddrPort(x.to)); err != nil {
		return nil, err
	}
	buf := make([]byte, probe.MaxDatagramAnswer)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			return nil, err
		}
		if sender, ok := from.(*net.UDPAddr); ok && sender.AddrPort().Addr().Unmap() == x.to.Addr().Unmap() {
			return buf[:n], nil
		}
	}
}

// deadlineSetter is the part of a socket interruptOnDone needs.
type deadlineSetter interface {
	SetDeadline(time.Time) error
}

// interruptOnDone ends a socket's pending read when ctx ends, so a stopped
// scan does not wait out its timeouts. The caller calls stop when the
// exchange is over.
func interruptOnDone(ctx context.Context, conn deadlineSetter) (stop func() bool) {
	return context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
}

// isTimeout reports whether err means the wait for an answer ran out.
func isTimeout(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}
