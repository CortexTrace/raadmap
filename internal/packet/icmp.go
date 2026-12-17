package packet

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"time"
)

// The ICMP messages RaadMap sends and reads: RFC 792 for IPv4, with the
// address mask messages of RFC 950, and RFC 4443 for IPv6. Every message
// starts with a type, a code and a checksum. An error ("destination
// unreachable", "time exceeded") then carries four bytes it does not use
// and the start of the packet it is about; a query (echo, timestamp,
// address mask) carries an identifier and a sequence number, which its
// reply repeats.
const (
	// ICMPv4EchoReply answers an echo request.
	ICMPv4EchoReply = 0
	// ICMPv4Unreachable is "destination unreachable" in IPv4.
	ICMPv4Unreachable = 3
	// ICMPv4Echo is an echo request.
	ICMPv4Echo = 8
	// ICMPv4TimeExceeded is "time exceeded": a router dropped a packet
	// whose time to live ran out.
	ICMPv4TimeExceeded = 11
	// ICMPv4Timestamp is a timestamp request.
	ICMPv4Timestamp = 13
	// ICMPv4TimestampReply answers a timestamp request.
	ICMPv4TimestampReply = 14
	// ICMPv4MaskRequest is an address mask request (RFC 950).
	ICMPv4MaskRequest = 17
	// ICMPv4MaskReply answers an address mask request.
	ICMPv4MaskReply = 18

	// ICMPv6Unreachable is "destination unreachable" in IPv6.
	ICMPv6Unreachable = 1
	// ICMPv6TimeExceeded is "time exceeded" in IPv6.
	ICMPv6TimeExceeded = 3
	// ICMPv6ParamProblem is "parameter problem": a host could not read a
	// field of the packet, among them a next header it does not know.
	ICMPv6ParamProblem = 4
	// ICMPv6Echo is an echo request in IPv6.
	ICMPv6Echo = 128
	// ICMPv6EchoReply answers an echo request in IPv6.
	ICMPv6EchoReply = 129
)

// Codes of "destination unreachable" a scan tells apart.
const (
	// CodeProtocolUnreachable says the host does not speak the protocol
	// of the packet (IPv4 only; RFC 792).
	CodeProtocolUnreachable = 2
	// CodePortUnreachable says nothing listens on the port (IPv4).
	CodePortUnreachable = 3
	// CodeV6PortUnreachable says nothing listens on the port (IPv6).
	CodeV6PortUnreachable = 4
	// CodeUnrecognisedNextHeader is the code of an IPv6 "parameter
	// problem" about a next header the host does not know: the IPv6 way of
	// saying a protocol is unreachable (RFC 4443 section 3.4).
	CodeUnrecognisedNextHeader = 1
	// CodeInTransit is the code of "time exceeded" that a router sends
	// when the time to live ran out on the way; the other code is about
	// reassembling fragments.
	CodeInTransit = 0
)

// Sizes and positions of an ICMP message.
const (
	// icmpHeaderLen is the type, the code, the checksum and four bytes
	// that an error does not use and a query fills with its identifier
	// and sequence number.
	icmpHeaderLen = 8
	// icmpTimestampData is the three 32-bit times of a timestamp message.
	icmpTimestampData = 12
	// icmpMaskData is the 32-bit mask of an address mask message.
	icmpMaskData = 4

	icmpOffType     = 0
	icmpOffCode     = 1
	icmpOffChecksum = 2
	icmpOffID       = 4
	icmpOffSeq      = 6
)

// ICMPQuery is an ICMP message that asks a host something: an echo, a
// timestamp or an address mask request.
type ICMPQuery struct {
	// Type is the request: ICMPv4Echo, ICMPv4Timestamp, ICMPv4MaskRequest
	// or ICMPv6Echo.
	Type uint8
	// ID and Seq are the identifier and sequence number, which the reply
	// repeats.
	ID, Seq uint16
	// Data follows the header. A timestamp request carries its three times
	// and a mask request its mask; NewICMPQuery fills them.
	Data []byte
}

// NewICMPQuery returns a request of the given type with the data its type
// requires. A timestamp request states when it was sent, in milliseconds
// since midnight UT, and leaves the two times the host fills at zero (RFC
// 792); an address mask request carries a mask of zero (RFC 950).
func NewICMPQuery(kind uint8, id, seq uint16, now time.Time) ICMPQuery {
	q := ICMPQuery{Type: kind, ID: id, Seq: seq}
	switch kind {
	case ICMPv4Timestamp:
		q.Data = make([]byte, icmpTimestampData)
		utc := now.UTC()
		midnight := time.Date(utc.Year(), utc.Month(), utc.Day(), 0, 0, 0, 0, time.UTC)
		binary.BigEndian.PutUint32(q.Data, uint32(utc.Sub(midnight)/time.Millisecond))
	case ICMPv4MaskRequest:
		q.Data = make([]byte, icmpMaskData)
	}
	return q
}

// Marshal writes the request as an ICMP message for IPv4, with its
// checksum, which covers the message alone (RFC 792).
func (q ICMPQuery) Marshal() []byte {
	b := q.bytes()
	binary.BigEndian.PutUint16(b[icmpOffChecksum:], Checksum(b))
	return b
}

// MarshalV6 writes the request as an ICMPv6 message travelling from src to
// dst, with its checksum, which covers a pseudo-header as TCP's does (RFC
// 4443 section 2.3).
func (q ICMPQuery) MarshalV6(src, dst netip.Addr) []byte {
	b := q.bytes()
	binary.BigEndian.PutUint16(b[icmpOffChecksum:], TransportChecksum(src, dst, ProtoICMPv6, b))
	return b
}

// bytes lays the request out with its checksum at zero.
func (q ICMPQuery) bytes() []byte {
	b := make([]byte, icmpHeaderLen, icmpHeaderLen+len(q.Data))
	b[icmpOffType] = q.Type
	binary.BigEndian.PutUint16(b[icmpOffID:], q.ID)
	binary.BigEndian.PutUint16(b[icmpOffSeq:], q.Seq)
	return append(b, q.Data...)
}

// errShortICMP is returned for bytes too few to hold an ICMP message, or an
// error and as much of the packet it quotes as a scan needs.
var errShortICMP = errors.New("packet: too short for an ICMP message, or for the packet it quotes")

// DecodeICMPv4 reads an ICMP message that arrived from src. A reply to a
// query, and an error that quotes a packet, are replies; anything else
// gives errNotForUs.
func DecodeICMPv4(src netip.Addr, message []byte, at time.Time) (Reply, error) {
	if len(message) < icmpHeaderLen {
		return Reply{}, errShortICMP
	}
	switch message[icmpOffType] {
	case ICMPv4EchoReply, ICMPv4TimestampReply, ICMPv4MaskReply:
		return queryReply(src, ProtoICMP, message, at), nil
	case ICMPv4Unreachable:
		return errorAbout(src, KindUnreachable, message, at)
	case ICMPv4TimeExceeded:
		if message[icmpOffCode] == CodeInTransit {
			return errorAbout(src, KindTimeExceeded, message, at)
		}
	}
	return Reply{}, errNotForUs
}

// DecodeICMPv6 reads an ICMPv6 message that arrived from src, as
// DecodeICMPv4 does for IPv4. A quoted packet whose transport header sits
// behind an extension header is not read: RaadMap's probes carry none.
func DecodeICMPv6(src netip.Addr, message []byte, at time.Time) (Reply, error) {
	if len(message) < icmpHeaderLen {
		return Reply{}, errShortICMP
	}
	switch message[icmpOffType] {
	case ICMPv6EchoReply:
		return queryReply(src, ProtoICMPv6, message, at), nil
	case ICMPv6Unreachable:
		return errorAbout(src, KindUnreachable, message, at)
	case ICMPv6TimeExceeded:
		if message[icmpOffCode] == CodeInTransit {
			return errorAbout(src, KindTimeExceeded, message, at)
		}
	case ICMPv6ParamProblem:
		// Its four unused bytes hold a pointer instead; the quoted packet
		// follows as in the other errors. It is read as a report that the
		// destination cannot be reached, which is what it says of the
		// packet.
		if message[icmpOffCode] == CodeUnrecognisedNextHeader {
			return errorAbout(src, KindUnreachable, message, at)
		}
	}
	return Reply{}, errNotForUs
}

// queryReply builds the reply for an answer to a query. Its flow is the
// query's: the protocol, the host asked, and the identifier in the place
// of the local port.
func queryReply(src netip.Addr, proto uint8, message []byte, at time.Time) Reply {
	id := binary.BigEndian.Uint16(message[icmpOffID:])
	return Reply{
		Flow: NewFlow(proto, src, 0, id), Kind: KindICMPReply, From: plain(src),
		ICMPType: message[icmpOffType], ICMPCode: message[icmpOffCode],
		ICMPID: id, ICMPSeq: binary.BigEndian.Uint16(message[icmpOffSeq:]), At: at,
	}
}

// errorAbout builds the reply for an ICMP error from src: the flow is that
// of the packet it quotes, which went from this machine to the
// destination named in the quoted header.
func errorAbout(src netip.Addr, kind Kind, message []byte, at time.Time) (Reply, error) {
	quoted := message[icmpHeaderLen:]
	var dst netip.Addr
	var proto uint8
	var data []byte
	if len(quoted) > 0 && quoted[0]>>4 == ipv6Version {
		h, rest, err := ParseIPv6(quoted)
		if err != nil {
			return Reply{}, err
		}
		dst, proto, data = h.Dst, h.NextHeader, rest
	} else {
		h, rest, err := ParseIPv4(quoted)
		if err != nil {
			return Reply{}, err
		}
		dst, proto, data = h.Dst, h.Protocol, rest
	}
	r := Reply{Kind: kind, From: plain(src), ICMPType: message[icmpOffType], ICMPCode: message[icmpOffCode], At: at}
	if err := r.quote(proto, dst, data); err != nil {
		return Reply{}, err
	}
	return r, nil
}

// quotedLeast is how many bytes of a quoted transport header a scan needs
// to name the flow: for TCP the ports and the sequence number, for SCTP
// the ports and the verification tag, for an ICMP query its identifier
// and sequence number, all within the first 64 bits RFC 792 promises; for
// UDP the ports.
var quotedLeast = map[uint8]int{ProtoTCP: tcpProbeLen, ProtoSCTP: 8, ProtoICMP: icmpHeaderLen, ProtoICMPv6: icmpHeaderLen, ProtoUDP: 4}

// quote fills the flow and the quoted header of an error about a packet of
// proto that was on its way to dst and carried data. A packet of a
// protocol with no ports is one flow per host and protocol, and so is an
// ICMP message of the other address family (ICMPv6 inside IPv4, ICMP
// inside IPv6): no stack reads it as a query, and the IP protocol scan
// sends it empty.
func (r *Reply) quote(proto uint8, dst netip.Addr, data []byte) error {
	if proto == ProtoICMP && !dst.Is4() || proto == ProtoICMPv6 && dst.Is4() {
		r.Flow = NewFlow(proto, dst, 0, 0)
		return nil
	}
	if len(data) < quotedLeast[proto] {
		return errShortICMP
	}
	switch proto {
	case ProtoTCP:
		r.TCP = parseTCPStart(data)
		r.Flow = NewFlow(proto, dst, r.TCP.DstPort, r.TCP.SrcPort)
	case ProtoUDP:
		r.UDP = UDPHeader{SrcPort: binary.BigEndian.Uint16(data), DstPort: binary.BigEndian.Uint16(data[2:])}
		if len(data) >= udpOffChecksum {
			r.UDP.Length = binary.BigEndian.Uint16(data[udpOffLength:])
		}
		r.Flow = NewFlow(proto, dst, r.UDP.DstPort, r.UDP.SrcPort)
	case ProtoSCTP:
		r.SCTP = SCTPHeader{SrcPort: binary.BigEndian.Uint16(data), DstPort: binary.BigEndian.Uint16(data[2:]), Tag: binary.BigEndian.Uint32(data[sctpOffTag:])}
		r.Flow = NewFlow(proto, dst, r.SCTP.DstPort, r.SCTP.SrcPort)
	case ProtoICMP, ProtoICMPv6:
		r.ICMPID = binary.BigEndian.Uint16(data[icmpOffID:])
		r.ICMPSeq = binary.BigEndian.Uint16(data[icmpOffSeq:])
		r.Flow = NewFlow(proto, dst, 0, r.ICMPID)
	default:
		r.Flow = NewFlow(proto, dst, 0, 0)
	}
	return nil
}
