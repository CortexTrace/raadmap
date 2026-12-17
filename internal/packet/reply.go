package packet

import (
	"errors"
	"fmt"
	"net/netip"
	"time"
)

// Flow names the path of one probe and of its answers: the transport, the
// far end the probe was sent to, and the port on this machine it was sent
// from. A reply belongs to a probe when it travels the same flow the other
// way, or when it is an error that quotes a packet of the flow.
type Flow struct {
	// Proto is the protocol of the probe: ProtoTCP, ProtoUDP, ProtoSCTP,
	// ProtoICMP or ProtoICMPv6, or any other number an IP protocol scan
	// sends.
	Proto uint8
	// Remote is the address and port probed; the port is zero for a
	// protocol that has none. The address is held without
	// the name of an interface, and an IPv4 address in its 4-byte form, so
	// two spellings of one address are one flow.
	Remote netip.AddrPort
	// LocalPort is the port on this machine the probe left from, or for an
	// ICMP query its identifier, which the reply repeats.
	LocalPort uint16
}

// NewFlow returns the flow of a probe sent from localPort to a port of
// remote, with the address in the form flows are compared in.
func NewFlow(proto uint8, remote netip.Addr, remotePort, localPort uint16) Flow {
	return Flow{Proto: proto, Remote: netip.AddrPortFrom(plain(remote), remotePort), LocalPort: localPort}
}

// plain returns an address as flows hold it: an IPv4 address in its 4-byte
// form, and no interface name.
func plain(addr netip.Addr) netip.Addr {
	return addr.Unmap().WithZone("")
}

// Kind says what sort of packet a reply is.
type Kind int

// The kinds of reply.
const (
	// KindTCP is a TCP segment from the far end of the flow.
	KindTCP Kind = iota
	// KindUnreachable is an ICMP or ICMPv6 "destination unreachable"
	// message, from the far end or from a router on the way, that quotes a
	// packet of the flow.
	KindUnreachable
	// KindTimeExceeded is an ICMP or ICMPv6 "time exceeded in transit"
	// message from a router whose hop count the probe used up, quoting a
	// packet of the flow. It is how a route is traced.
	KindTimeExceeded
	// KindSCTP is an SCTP packet from the far end of the flow.
	KindSCTP
	// KindUDP is a UDP datagram from the far end of the flow.
	KindUDP
	// KindICMPReply is the answer to an ICMP query: an echo, timestamp or
	// address mask reply.
	KindICMPReply
)

// Reply is one packet read from the network that may answer a probe.
type Reply struct {
	// Flow is the flow the packet belongs to: for a TCP, SCTP or UDP
	// packet, the one it travels in reverse; for an ICMP error, the one of
	// the packet it quotes; for an ICMP reply, its query's.
	Flow Flow
	// Kind says which of the fields below are meaningful.
	Kind Kind
	// From is who sent the packet: the far end, or for an ICMP error
	// perhaps a router before it.
	From netip.Addr
	// TCP is the header of a TCP reply. For an ICMP error about a TCP
	// probe it is what the error quotes of the probe's own header: its
	// ports and its sequence number, and nothing else.
	TCP TCPHeader
	// SCTP is the common header and first chunk of an SCTP reply. For an
	// ICMP error about an SCTP probe it holds the probe's ports and tag.
	SCTP SCTPHeader
	// UDP is the header of a UDP reply, or the ports of a UDP probe an ICMP
	// error quotes.
	UDP UDPHeader
	// ICMPType and ICMPCode are the type and code of an ICMP message.
	ICMPType, ICMPCode uint8
	// ICMPID and ICMPSeq are the identifier and sequence number of an ICMP
	// reply, or of the ICMP query an error quotes.
	ICMPID, ICMPSeq uint16
	// At is when the packet was read.
	At time.Time
}

// protoNames names the transports a trace mentions.
var protoNames = map[uint8]string{ProtoTCP: "TCP", ProtoUDP: "UDP", ProtoSCTP: "SCTP", ProtoICMP: "ICMP", ProtoICMPv6: "ICMPv6"}

// ProtoName names a protocol for a trace: its short name when RaadMap
// reads it, or "protocol N".
func ProtoName(proto uint8) string {
	if name, known := protoNames[proto]; known {
		return name
	}
	return fmt.Sprintf("protocol %d", proto)
}

// Describe words the reply for a trace, in the order a person reads a
// packet: who sent it, to whom, and what it says. local is this machine's
// address on the flow, which a reply read without its IP header does not
// carry.
func (r Reply) Describe(local netip.Addr) string {
	here := netip.AddrPortFrom(local, r.Flow.LocalPort)
	switch r.Kind {
	case KindUnreachable, KindTimeExceeded:
		what := "destination unreachable"
		if r.Kind == KindTimeExceeded {
			what = "time exceeded"
		}
		return fmt.Sprintf("%s %s > %s %s (type %d, code %d) about %s", icmpWord(r.Flow.Remote.Addr()), r.From, local, what,
			r.ICMPType, r.ICMPCode, describeFlow(r.Flow, local))
	case KindSCTP:
		return fmt.Sprintf("SCTP %s > %s %s", r.Flow.Remote, here, r.SCTP)
	case KindUDP:
		return fmt.Sprintf("UDP %s > %s length=%d", r.Flow.Remote, here, r.UDP.Length)
	case KindICMPReply:
		return fmt.Sprintf("%s %s > %s %s id=%d seq=%d", icmpWord(r.From), r.From, local, queryWords[r.ICMPType], r.ICMPID, r.ICMPSeq)
	}
	return fmt.Sprintf("TCP %s > %s %s", r.Flow.Remote, here, r.TCP)
}

// icmpWord is "ICMP" for IPv4 and "ICMPv6" for IPv6.
func icmpWord(addr netip.Addr) string {
	if addr.Unmap().Is4() {
		return "ICMP"
	}
	return "ICMPv6"
}

// describeFlow words the probe an error is about: its protocol and its two
// ends, with ports where the protocol has them.
func describeFlow(f Flow, local netip.Addr) string {
	switch f.Proto {
	case ProtoTCP, ProtoUDP, ProtoSCTP:
		return fmt.Sprintf("%s %s > %s", ProtoName(f.Proto), netip.AddrPortFrom(local, f.LocalPort), f.Remote)
	case ProtoICMP, ProtoICMPv6:
		return fmt.Sprintf("%s %s > %s id=%d", ProtoName(f.Proto), local, f.Remote.Addr(), f.LocalPort)
	}
	return fmt.Sprintf("%s %s > %s", ProtoName(f.Proto), local, f.Remote.Addr())
}

// queryWords names the ICMP queries and replies a trace mentions.
var queryWords = map[uint8]string{
	ICMPv4EchoReply: "echo reply", ICMPv4Echo: "echo request", ICMPv4TimestampReply: "timestamp reply",
	ICMPv4Timestamp: "timestamp request", ICMPv4MaskReply: "address mask reply", ICMPv4MaskRequest: "address mask request",
	ICMPv6EchoReply: "echo reply", ICMPv6Echo: "echo request",
}

// QueryWord names an ICMP query or reply type for a trace.
func QueryWord(kind uint8) string {
	if word, known := queryWords[kind]; known {
		return word
	}
	return fmt.Sprintf("type %d", kind)
}

// errNotForUs is returned for a packet that is well formed and is no reply
// a scan could wait for: another protocol, a later fragment, an ICMP
// message of another type.
var errNotForUs = errors.New("packet: not a reply to a probe")

// DecodeTCP reads a TCP segment that arrived from src as a reply. It is
// the way in for a socket that delivers segments without their IP header.
func DecodeTCP(src netip.Addr, segment []byte, at time.Time) (Reply, error) {
	h, _, err := ParseTCP(segment)
	if err != nil {
		return Reply{}, err
	}
	return Reply{
		Flow: NewFlow(ProtoTCP, src, h.SrcPort, h.DstPort),
		Kind: KindTCP, From: plain(src), TCP: h, At: at,
	}, nil
}

// DecodeSCTP reads an SCTP packet that arrived from src as a reply.
func DecodeSCTP(src netip.Addr, packet []byte, at time.Time) (Reply, error) {
	h, err := ParseSCTP(packet)
	if err != nil {
		return Reply{}, err
	}
	return Reply{Flow: NewFlow(ProtoSCTP, src, h.SrcPort, h.DstPort), Kind: KindSCTP, From: plain(src), SCTP: h, At: at}, nil
}

// DecodeUDP reads a UDP datagram that arrived from src as a reply.
func DecodeUDP(src netip.Addr, datagram []byte, at time.Time) (Reply, error) {
	h, _, err := ParseUDP(datagram)
	if err != nil {
		return Reply{}, err
	}
	return Reply{Flow: NewFlow(ProtoUDP, src, h.SrcPort, h.DstPort), Kind: KindUDP, From: plain(src), UDP: h, At: at}, nil
}

// DecodeIP reads a whole IP packet, of either family, as a reply. It is
// the way in for a capture that delivers packets as they crossed the
// interface. A packet of a protocol RaadMap does not read, or an ICMP
// message that is neither an error nor the reply to a query, gives
// errNotForUs, as does any fragment but the first, which holds no header
// to read.
func DecodeIP(packet []byte, at time.Time) (Reply, error) {
	if len(packet) == 0 {
		return Reply{}, errShortIPv4
	}
	if packet[0]>>4 == ipv6Version {
		h, data, err := ParseIPv6(packet)
		if err != nil {
			return Reply{}, err
		}
		return decodeCarried(h.Src, h.NextHeader, data, at)
	}
	h, data, err := ParseIPv4(packet)
	if err != nil {
		return Reply{}, err
	}
	if h.FragmentOffset != 0 {
		return Reply{}, errNotForUs
	}
	return decodeCarried(h.Src, h.Protocol, data, at)
}

// decodeCarried reads what an IP packet from src carries.
func decodeCarried(src netip.Addr, proto uint8, data []byte, at time.Time) (Reply, error) {
	switch proto {
	case ProtoTCP:
		return DecodeTCP(src, data, at)
	case ProtoICMP:
		return DecodeICMPv4(src, data, at)
	case ProtoICMPv6:
		return DecodeICMPv6(src, data, at)
	case ProtoSCTP:
		return DecodeSCTP(src, data, at)
	case ProtoUDP:
		return DecodeUDP(src, data, at)
	default:
		return Reply{}, errNotForUs
	}
}
