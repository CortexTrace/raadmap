package scan

import (
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/cortextrace/raadmap/internal/packet"
)

// wireAnswer is how the in-memory wire answers one SYN.
type wireAnswer int

const (
	// wireSilent never answers.
	wireSilent wireAnswer = iota
	// wireSynAck and wireReset answer as an open and a closed port do.
	wireSynAck
	wireReset
	// wireUnreachable answers as a router that will not forward the SYN.
	wireUnreachable
	// wireStray answers with a SYN-ACK that acknowledges another sequence
	// number: a packet of the same flow that is no answer to the probe.
	wireStray
	// wireLocal fails to send, as if this machine had run out of buffers.
	wireLocal
)

// The in-memory wire's own addresses: the scanner's, and a router's.
var (
	wireLocalAddr = netip.MustParseAddrPort("192.0.2.200:40000")
	wireRouter    = netip.MustParseAddr("192.0.2.254")
)

// wireProhibited is the code of the unreachable report the wire sends:
// "communication administratively prohibited" (RFC 1812 section 5.2.7.1).
const wireProhibited = 13

// sentSegment is one segment the scan sent on the wire.
type sentSegment struct {
	dst    netip.Addr
	header packet.TCPHeader
}

// wire is a packet transport that exists only in memory. It reads each
// segment the scan sends with the package's own parser, so a segment that
// cannot be read fails the scan, and answers by building the reply as
// bytes and passing them through the decoders a real transport uses.
type wire struct {
	// answer decides the reply to the nth SYN (from 1) to a host and port.
	answer  func(host string, port, nth int) wireAnswer
	deliver func(packet.Reply)

	mu     sync.Mutex
	sent   []sentSegment
	syns   map[netip.AddrPort]int
	closed bool
}

// newWire returns a wire that answers with answer, and the function a
// scan's configuration opens it with.
func newWire(answer func(host string, port, nth int) wireAnswer) *wire {
	return &wire{answer: answer, syns: make(map[netip.AddrPort]int)}
}

// open is the Config.OpenTransport of the wire.
func (w *wire) open(deliver func(packet.Reply)) (packet.Transport, error) {
	w.deliver = deliver
	return w, nil
}

// Local returns the wire's own address for every destination.
func (w *wire) Local(netip.Addr) (netip.AddrPort, error) {
	return wireLocalAddr, nil
}

// SendTCP records the segment and, for a SYN, answers it.
func (w *wire) SendTCP(dst netip.Addr, segment []byte) error {
	header, _, err := packet.ParseTCP(segment)
	if err != nil {
		return err
	}
	if packet.TransportChecksum(wireLocalAddr.Addr(), dst, packet.ProtoTCP, segment) != 0 {
		return &net.OpError{Op: "write", Err: os.ErrInvalid}
	}
	peer := netip.AddrPortFrom(dst, header.DstPort)
	w.mu.Lock()
	w.sent = append(w.sent, sentSegment{dst: dst, header: header})
	if header.Flags != packet.FlagSYN {
		w.mu.Unlock()
		return nil
	}
	w.syns[peer]++
	nth := w.syns[peer]
	w.mu.Unlock()
	how := w.answer(dst.String(), int(header.DstPort), nth)
	if how == wireLocal {
		return dialError(localErrnos[0])
	}
	// The reply arrives a moment later and from another goroutine, as one
	// read from a socket does.
	go w.reply(how, dst, header)
	return nil
}

// reply builds the answer to a SYN and delivers it.
func (w *wire) reply(how wireAnswer, dst netip.Addr, syn packet.TCPHeader) {
	back := packet.TCPHeader{SrcPort: syn.DstPort, DstPort: syn.SrcPort, Seq: 4242, Ack: syn.Seq + 1, Window: 29200}
	var reply packet.Reply
	var err error
	switch how {
	case wireSynAck:
		back.Flags = packet.FlagSYN | packet.FlagACK
		reply, err = packet.DecodeTCP(dst, back.Marshal(dst, wireLocalAddr.Addr()), time.Now())
	case wireReset:
		back.Flags, back.Seq = packet.FlagRST|packet.FlagACK, 0
		reply, err = packet.DecodeTCP(dst, back.Marshal(dst, wireLocalAddr.Addr()), time.Now())
	case wireStray:
		back.Flags, back.Ack = packet.FlagSYN|packet.FlagACK, syn.Seq+1000
		reply, err = packet.DecodeTCP(dst, back.Marshal(dst, wireLocalAddr.Addr()), time.Now())
	case wireUnreachable:
		reply, err = packet.DecodeICMPv4(wireRouter, unreachableFor(dst, syn), time.Now())
	default:
		return
	}
	if err == nil {
		w.deliver(reply)
	}
}

// unreachableFor builds the ICMP error a router sends about a SYN it will
// not forward: its own eight bytes, then the IP header of the SYN and the
// first eight bytes of its TCP header (RFC 792).
func unreachableFor(dst netip.Addr, syn packet.TCPHeader) []byte {
	segment := syn.Marshal(wireLocalAddr.Addr(), dst)
	quoted := packet.IPv4Header{Protocol: packet.ProtoTCP, Src: wireLocalAddr.Addr(), Dst: dst}.Marshal(len(segment))
	message := []byte{packet.ICMPv4Unreachable, wireProhibited, 0, 0, 0, 0, 0, 0}
	message = append(message, quoted...)
	return append(message, segment[:8]...)
}

// SendIP records nothing and answers nothing: the scans of this wire send
// TCP alone.
func (w *wire) SendIP(netip.Addr, uint8, uint8, []byte) error { return nil }

// Close marks the wire closed.
func (w *wire) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closed = true
	return nil
}

// synsTo returns how many SYNs were sent to a host and port.
func (w *wire) synsTo(host string, port int) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.syns[netip.AddrPortFrom(netip.MustParseAddr(host), uint16(port))]
}

// resetsTo returns the resets the scan itself sent to a host and port.
func (w *wire) resetsTo(host string, port int) []packet.TCPHeader {
	w.mu.Lock()
	defer w.mu.Unlock()
	var resets []packet.TCPHeader
	for _, s := range w.sent {
		if s.dst.String() == host && int(s.header.DstPort) == port && s.header.Flags.Has(packet.FlagRST) {
			resets = append(resets, s.header)
		}
	}
	return resets
}

// synTo returns the first SYN sent to a host and port.
func (w *wire) synTo(host string, port int) (packet.TCPHeader, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, s := range w.sent {
		if s.dst.String() == host && int(s.header.DstPort) == port && s.header.Flags == packet.FlagSYN {
			return s.header, true
		}
	}
	return packet.TCPHeader{}, false
}
