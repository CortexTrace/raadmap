package names

import (
	"context"
	"net"
	"net/netip"
	"time"

	portset "github.com/cortextrace/raadmap/internal/ports"
	"github.com/cortextrace/raadmap/internal/realnet"
)

// Bounds on the answers to one datagram.
const (
	// maxDatagram is the most bytes read from one answer. A multicast DNS
	// message is never larger (RFC 6762 section 17); the other protocols'
	// answers are far smaller.
	maxDatagram = 9000
	// maxDatagrams is how many datagrams are read for one question, from
	// anyone, before the question is given up.
	maxDatagrams = 16
)

// question is one datagram put to a device, and the rule for whose
// answers count.
type question struct {
	// peer is the device's address and the port asked.
	peer netip.AddrPort
	// payload is the datagram.
	payload []byte
	// wait is how long the device is given to answer.
	wait time.Duration
	// settle, when not zero, is how much longer to listen once the device
	// has answered, for a protocol whose answer may come in parts.
	settle time.Duration
	// samePort requires an answer to come from the port asked, for a
	// protocol that always answers from its well-known port.
	samePort bool
}

// from reports whether a datagram from sender is the device's answer:
// it must come from the address asked, and from the port asked when the
// protocol says so. Anything else is someone else's datagram and is
// ignored, however much it looks like an answer.
func (q question) from(sender netip.AddrPort) bool {
	if sender.Addr().Unmap().WithZone("") != q.peer.Addr().WithZone("") {
		return false
	}
	return !q.samePort || sender.Port() == q.peer.Port()
}

// ask sends the question and hands each answer from the device to accept,
// until accept reports it has what it wants, the time runs out or the
// context ends. An error means the datagram could not be sent; a device
// that does not answer is not an error.
//
// This is the real network. A test may come here for a loopback address
// only (see internal/realnet).
func ask(ctx context.Context, q question, accept func(answer []byte) bool) error {
	if ctx.Err() != nil {
		return nil
	}
	realnet.MayReach("names: a datagram", q.peer.Addr())
	network := "udp4"
	if q.peer.Addr().Is6() {
		network = "udp6"
	}
	conn, err := net.ListenUDP(network, nil)
	if err != nil {
		return err
	}
	defer conn.Close()
	// Wake the read below as soon as the context ends.
	stop := context.AfterFunc(ctx, func() { conn.SetReadDeadline(time.Now()) })
	defer stop()

	deadline := time.Now().Add(q.wait)
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	if _, err := conn.WriteToUDPAddrPort(q.payload, q.peer); err != nil {
		return err
	}
	buffer := make([]byte, maxDatagram)
	for range maxDatagrams {
		if ctx.Err() != nil {
			return nil
		}
		n, sender, err := conn.ReadFromUDPAddrPort(buffer)
		if err != nil {
			// The time ran out, or the socket failed: either way there
			// is no more to read.
			return nil
		}
		if !q.from(sender) {
			continue
		}
		if accept(buffer[:n]) {
			return nil
		}
		if settled := time.Now().Add(q.settle); q.settle > 0 && settled.Before(deadline) {
			deadline = settled
			conn.SetReadDeadline(deadline)
		}
	}
	return nil
}

// put sends a question with the resolver's network, which the tests
// replace.
//
// Every datagram of a name lookup goes through here, so a port the run
// excludes is checked once, at this point: a question to one is not put.
func (r *Resolver) put(ctx context.Context, q question, accept func(answer []byte) bool) {
	if r.Excluded.Has(portset.UDP, int(q.peer.Port())) {
		return
	}
	send := r.send
	if send == nil {
		send = ask
	}
	// A datagram that could not be sent leaves the source with nothing to
	// say, like a device that did not answer.
	_ = send(ctx, q, accept)
}

// port returns the port to ask a protocol on: the override when the tests
// set one, otherwise the protocol's well-known port.
func port(override, wellKnown uint16) uint16 {
	if override != 0 {
		return override
	}
	return wellKnown
}
