package scan

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/cortextrace/raadmap/internal/packet"
)

// This file is a network of hosts that exists only in memory, for the
// scans that build their own packets beyond the SYN: the ACK, window and
// FIN-ACK scans, the SCTP and IP protocol scans, host discovery by packet
// and the tracing of routes. Every packet the scan sends is read with the
// package's own parsers, its checksum checked, and every answer is built
// as bytes and passed through the decoders a real transport uses, so the
// scan meets the same bytes it would on a wire.

// labHost is how one host of the network behaves.
type labHost struct {
	// openTCP are the TCP ports that listen; filteredTCP those a filter
	// drops every segment to. Every other TCP port is closed.
	openTCP, filteredTCP []int
	// windowOpen makes the host offer a window in the reset of a listening
	// port, as some systems do; dropFinAck makes it drop a FIN with ACK at
	// a listening port, as some systems derived from BSD do.
	windowOpen, dropFinAck bool
	// dropACK drops every ACK that opens no connection, as a stateful
	// filter does.
	dropACK bool
	// dropSYN are the TCP ports a stateless filter drops a SYN to while
	// letting every other segment through.
	dropSYN []int
	// rejectTCP are the TCP ports a filter rejects every segment to with
	// an ICMP "destination unreachable" report, and the report's code.
	rejectTCP map[int]uint8
	// openSCTP are the SCTP ports that listen; filteredSCTP those a
	// filter drops. Every other SCTP port answers with an ABORT.
	openSCTP, filteredSCTP []int
	// closedUDP are the UDP ports the host reports closed; every other
	// UDP port stays silent.
	closedUDP []int
	// protocols are the IP protocols the host speaks; filteredProtocols
	// those a filter drops. Every other protocol is reported unreachable.
	protocols, filteredProtocols []int
	// echo, timestamp and mask say which ICMP queries the host answers.
	echo, timestamp, mask bool
	// hops is how many routers stand between the scanner and the host;
	// silentHop is a hop, counted from 1, that answers no expired probe.
	hops, silentHop int
	// errors, when set, limits how often the host sends an ICMP error, as
	// RFC 1812 asks of routers and most systems do of themselves.
	errors *errorLimit
}

// errorLimit is a host's limit on its ICMP errors: at most one every
// interval, the rest left unsent.
type errorLimit struct {
	interval time.Duration

	mu   sync.Mutex
	last time.Time
}

// allow reports whether the host may send an ICMP error now, and counts it
// when it may.
func (e *errorLimit) allow() bool {
	if e == nil {
		return true
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	if now.Sub(e.last) < e.interval {
		return false
	}
	e.last = now
	return true
}

// labRouter is the address of the router at a hop, counted from 1.
func labRouter(hop int) netip.Addr {
	return netip.AddrFrom4([4]byte{198, 51, 100, byte(hop)})
}

// labSent is one packet the scan sent.
type labSent struct {
	dst     netip.Addr
	proto   uint8
	hops    uint8
	payload []byte
}

// lab is the network: a host behaviour by address, and a record of
// everything sent.
type lab struct {
	hosts   map[netip.Addr]labHost
	deliver func(packet.Reply)

	mu   sync.Mutex
	sent []labSent
}

// newLab returns a network of the given hosts.
func newLab(hosts map[string]labHost) *lab {
	l := &lab{hosts: make(map[netip.Addr]labHost)}
	for addr, h := range hosts {
		l.hosts[netip.MustParseAddr(addr)] = h
	}
	return l
}

// open is the Config.OpenTransport of the network.
func (l *lab) open(deliver func(packet.Reply)) (packet.Transport, error) {
	l.deliver = deliver
	return l, nil
}

// Local returns the scanner's own address and port on the network.
func (l *lab) Local(netip.Addr) (netip.AddrPort, error) { return wireLocalAddr, nil }

// Close does nothing: the network holds no socket.
func (l *lab) Close() error { return nil }

// SendTCP sends a segment at the system's own time to live.
func (l *lab) SendTCP(dst netip.Addr, segment []byte) error {
	return l.SendIP(dst, packet.ProtoTCP, 0, segment)
}

// SendIP records a packet and has the network answer it, from another
// goroutine and a moment later, as a socket read would.
func (l *lab) SendIP(dst netip.Addr, proto, hops uint8, payload []byte) error {
	l.mu.Lock()
	l.sent = append(l.sent, labSent{dst: dst, proto: proto, hops: hops, payload: slices.Clone(payload)})
	l.mu.Unlock()
	h, known := l.hosts[dst]
	if !known {
		return nil
	}
	sent := append(packet.IPv4Header{Protocol: proto, TTL: hops, Src: wireLocalAddr.Addr(), Dst: dst}.Marshal(len(payload)), payload...)
	if hops != 0 && int(hops) <= h.hops {
		if int(hops) != h.silentHop {
			go l.answer(labRouter(int(hops)), packet.ProtoICMP, errorAbout(packet.ICMPv4TimeExceeded, 0, sent))
		}
		return nil
	}
	if back, proto, ok := h.answerTo(dst, proto, payload, sent); ok {
		if proto == packet.ProtoICMP && back[0] == packet.ICMPv4Unreachable && !h.errors.allow() {
			return nil
		}
		go l.answer(dst, proto, back)
	}
	return nil
}

// answer delivers a packet from src to the scanner through the decoder of
// whole IP packets.
func (l *lab) answer(src netip.Addr, proto uint8, data []byte) {
	whole := append(packet.IPv4Header{Protocol: proto, Src: src, Dst: wireLocalAddr.Addr()}.Marshal(len(data)), data...)
	if reply, err := packet.DecodeIP(whole, time.Now()); err == nil {
		l.deliver(reply)
	}
}

// errorAbout builds an ICMP error about a sent packet: its eight bytes,
// then the IP header and as much of the packet as RFC 1812 asks a router
// to quote (all of a packet this small).
func errorAbout(kind, code uint8, sent []byte) []byte {
	return append([]byte{kind, code, 0, 0, 0, 0, 0, 0}, sent...)
}

// answerTo is what the host sends back to a packet, and in which protocol.
func (h labHost) answerTo(dst netip.Addr, proto uint8, payload, sent []byte) ([]byte, uint8, bool) {
	switch proto {
	case packet.ProtoTCP:
		return h.answerTCP(dst, payload)
	case packet.ProtoSCTP:
		return h.answerSCTP(payload)
	case packet.ProtoUDP:
		d, _, err := packet.ParseUDP(payload)
		if err != nil || !slices.Contains(h.closedUDP, int(d.DstPort)) && !slices.Contains(h.protocols, packet.ProtoUDP) {
			return nil, 0, false
		}
		return errorAbout(packet.ICMPv4Unreachable, packet.CodePortUnreachable, sent), packet.ProtoICMP, true
	case packet.ProtoICMP:
		return h.answerICMP(payload)
	}
	switch {
	case slices.Contains(h.filteredProtocols, int(proto)), slices.Contains(h.protocols, int(proto)):
		return nil, 0, false
	}
	return errorAbout(packet.ICMPv4Unreachable, packet.CodeProtocolUnreachable, sent), packet.ProtoICMP, true
}

// answerTCP answers a segment as RFC 9293 section 3.10.7 has a host do,
// with the quirks the host was given.
func (h labHost) answerTCP(dst netip.Addr, segment []byte) ([]byte, uint8, bool) {
	if packet.TransportChecksum(wireLocalAddr.Addr(), dst, packet.ProtoTCP, segment) != 0 {
		return nil, 0, false
	}
	in, _, err := packet.ParseTCP(segment)
	port := int(in.DstPort)
	if err != nil || slices.Contains(h.filteredTCP, port) || in.Flags.Has(packet.FlagRST) {
		return nil, 0, false
	}
	if in.Flags == packet.FlagSYN && slices.Contains(h.dropSYN, port) {
		return nil, 0, false
	}
	if code, rejected := h.rejectTCP[port]; rejected {
		sent := append(packet.IPv4Header{Protocol: packet.ProtoTCP, Src: wireLocalAddr.Addr(), Dst: dst}.Marshal(len(segment)), segment...)
		return errorAbout(packet.ICMPv4Unreachable, code, sent), packet.ProtoICMP, true
	}
	listening := slices.Contains(h.openTCP, port)
	back := packet.TCPHeader{SrcPort: in.DstPort, DstPort: in.SrcPort}
	switch {
	case in.Flags == packet.FlagSYN && listening:
		back.Flags, back.Seq, back.Ack, back.Window = packet.FlagSYN|packet.FlagACK, 777, in.Seq+1, 29200
	case in.Flags == packet.FlagSYN:
		back.Flags, back.Ack = packet.FlagRST|packet.FlagACK, in.Seq+1
	case h.dropACK:
		return nil, 0, false
	case in.Flags.Has(packet.FlagFIN) && listening && h.dropFinAck:
		return nil, 0, false
	default:
		back.Flags, back.Seq = packet.FlagRST, in.Ack
		if listening && h.windowOpen {
			back.Window = 512
		}
	}
	return back.Marshal(dst, wireLocalAddr.Addr()), packet.ProtoTCP, true
}

// answerSCTP answers an INIT as RFC 9260 has a host do: an INIT-ACK from a
// listening port, an ABORT from any other, both carrying the INIT's
// initiate tag; nothing at all through a filter or to a bad checksum.
func (h labHost) answerSCTP(init []byte) ([]byte, uint8, bool) {
	in, err := packet.ParseSCTP(init)
	if err != nil || !packet.SCTPChecksumGood(init) || in.Chunk != packet.SCTPChunkInit || slices.Contains(h.filteredSCTP, int(in.DstPort)) {
		return nil, 0, false
	}
	chunk := uint8(packet.SCTPChunkAbort)
	if slices.Contains(h.openSCTP, int(in.DstPort)) {
		chunk = packet.SCTPChunkInitAck
	}
	back := make([]byte, packet.SCTPHeaderLen+4)
	binary.BigEndian.PutUint16(back[0:], in.DstPort)
	binary.BigEndian.PutUint16(back[2:], in.SrcPort)
	binary.BigEndian.PutUint32(back[4:], binary.BigEndian.Uint32(init[packet.SCTPHeaderLen+4:]))
	back[packet.SCTPHeaderLen] = chunk
	binary.BigEndian.PutUint16(back[packet.SCTPHeaderLen+2:], 4)
	packet.SealSCTP(back)
	return back, packet.ProtoSCTP, true
}

// answerICMP answers the queries the host was given.
func (h labHost) answerICMP(message []byte) ([]byte, uint8, bool) {
	if packet.Checksum(message) != 0 || len(message) < 8 {
		return nil, 0, false
	}
	replies := map[uint8]struct {
		reply uint8
		on    bool
	}{
		packet.ICMPv4Echo:        {packet.ICMPv4EchoReply, h.echo},
		packet.ICMPv4Timestamp:   {packet.ICMPv4TimestampReply, h.timestamp},
		packet.ICMPv4MaskRequest: {packet.ICMPv4MaskReply, h.mask},
	}
	r, known := replies[message[0]]
	if !known || !r.on {
		return nil, 0, false
	}
	back := slices.Clone(message)
	back[0], back[2], back[3] = r.reply, 0, 0
	binary.BigEndian.PutUint16(back[2:], packet.Checksum(back))
	return back, packet.ProtoICMP, true
}

// sentOf returns the packets sent to a host in one protocol.
func (l *lab) sentOf(host string, proto uint8) []labSent {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []labSent
	for _, s := range l.sent {
		if s.dst.String() == host && s.proto == proto {
			out = append(out, s)
		}
	}
	return out
}
