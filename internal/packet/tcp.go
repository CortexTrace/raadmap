package packet

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// TCPFlags are the control bits of a TCP header (RFC 9293 section 3.1).
type TCPFlags uint8

// The control bits, by their value in the header.
const (
	FlagFIN TCPFlags = 1 << iota
	FlagSYN
	FlagRST
	FlagPSH
	FlagACK
	FlagURG
	FlagECE
	FlagCWR
)

// flagNames gives each control bit its name, in the order a reader of a
// trace expects: the bit that says what the segment is for first.
var flagNames = []struct {
	bit  TCPFlags
	name string
}{
	{FlagSYN, "SYN"}, {FlagFIN, "FIN"}, {FlagRST, "RST"}, {FlagPSH, "PSH"},
	{FlagACK, "ACK"}, {FlagURG, "URG"}, {FlagECE, "ECE"}, {FlagCWR, "CWR"},
}

// Has reports whether every bit of want is set.
func (f TCPFlags) Has(want TCPFlags) bool {
	return f&want == want
}

// String names the bits that are set, joined by hyphens: "SYN-ACK".
func (f TCPFlags) String() string {
	var names []string
	for _, flag := range flagNames {
		if f.Has(flag.bit) {
			names = append(names, flag.name)
		}
	}
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, "-")
}

// Sizes and positions of the TCP header (RFC 9293 section 3.1).
const (
	// TCPHeaderLen is the header with no option.
	TCPHeaderLen = 20
	// tcpWordBytes is the unit the data offset counts in.
	tcpWordBytes = 4
	// tcpMaxHeaderLen is the largest header the 4-bit data offset allows.
	tcpMaxHeaderLen = 15 * tcpWordBytes
	// tcpProbeLen is the part of a TCP header an ICMP error is sure to
	// quote: the first 64 bits, which hold both ports and the sequence
	// number (RFC 792).
	tcpProbeLen = 8

	tcpOffSrcPort  = 0
	tcpOffDstPort  = 2
	tcpOffSeq      = 4
	tcpOffAck      = 8
	tcpOffDataOff  = 12
	tcpOffFlags    = 13
	tcpOffWindow   = 14
	tcpOffChecksum = 16
	tcpOffUrgent   = 18
)

// TCP options (RFC 9293 section 3.2).
const (
	tcpOptEnd = 0
	tcpOptNop = 1
	tcpOptMSS = 2
	// tcpOptMSSLen is the whole option: kind, length and a 16-bit value.
	tcpOptMSSLen = 4
)

// TCPHeader is the header of one TCP segment.
type TCPHeader struct {
	// SrcPort and DstPort are the two ends of the segment.
	SrcPort, DstPort uint16
	// Seq and Ack are the sequence and acknowledgement numbers.
	Seq, Ack uint32
	// Flags are the control bits.
	Flags TCPFlags
	// Window is the receive window offered.
	Window uint16
	// Checksum is the value read from a parsed header. Marshal computes
	// its own and ignores this field.
	Checksum uint16
	// Urgent is the urgent pointer.
	Urgent uint16
	// MSS is the maximum segment size option, or zero for none. A header
	// that opens a connection carries one (RFC 9293 section 3.7.1).
	MSS uint16
}

// headerLen is the length Marshal writes: the fixed header and the option.
func (h TCPHeader) headerLen() int {
	if h.MSS != 0 {
		return TCPHeaderLen + tcpOptMSSLen
	}
	return TCPHeaderLen
}

// Marshal writes the header as the bytes of a segment with no data, with
// the checksum for a segment travelling from src to dst.
func (h TCPHeader) Marshal(src, dst netip.Addr) []byte {
	b := make([]byte, h.headerLen())
	binary.BigEndian.PutUint16(b[tcpOffSrcPort:], h.SrcPort)
	binary.BigEndian.PutUint16(b[tcpOffDstPort:], h.DstPort)
	binary.BigEndian.PutUint32(b[tcpOffSeq:], h.Seq)
	binary.BigEndian.PutUint32(b[tcpOffAck:], h.Ack)
	b[tcpOffDataOff] = uint8(len(b)/tcpWordBytes) << 4
	b[tcpOffFlags] = uint8(h.Flags)
	binary.BigEndian.PutUint16(b[tcpOffWindow:], h.Window)
	binary.BigEndian.PutUint16(b[tcpOffUrgent:], h.Urgent)
	if h.MSS != 0 {
		b[TCPHeaderLen] = tcpOptMSS
		b[TCPHeaderLen+1] = tcpOptMSSLen
		binary.BigEndian.PutUint16(b[TCPHeaderLen+2:], h.MSS)
	}
	binary.BigEndian.PutUint16(b[tcpOffChecksum:], TransportChecksum(src, dst, ProtoTCP, b))
	return b
}

// errShortTCP is returned for bytes too few to hold a TCP header.
var errShortTCP = errors.New("packet: too short for a TCP header")

// ParseTCP reads the header at the start of a segment and returns it with
// the data that follows. The checksum is read and not verified: a segment
// that reached a socket was verified by the kernel, and one read from a
// loopback or offloading interface often carries a checksum the hardware
// was still to fill in.
func ParseTCP(segment []byte) (TCPHeader, []byte, error) {
	if len(segment) < TCPHeaderLen {
		return TCPHeader{}, nil, errShortTCP
	}
	length := int(segment[tcpOffDataOff]>>4) * tcpWordBytes
	if length < TCPHeaderLen || length > tcpMaxHeaderLen || length > len(segment) {
		return TCPHeader{}, nil, fmt.Errorf("packet: a TCP header of %d bytes in a segment of %d", length, len(segment))
	}
	h := parseTCPStart(segment)
	h.Ack = binary.BigEndian.Uint32(segment[tcpOffAck:])
	h.Flags = TCPFlags(segment[tcpOffFlags])
	h.Window = binary.BigEndian.Uint16(segment[tcpOffWindow:])
	h.Checksum = binary.BigEndian.Uint16(segment[tcpOffChecksum:])
	h.Urgent = binary.BigEndian.Uint16(segment[tcpOffUrgent:])
	h.MSS = mssOption(segment[TCPHeaderLen:length])
	return h, segment[length:], nil
}

// parseTCPStart reads the ports and the sequence number, the part of a
// header that its first 64 bits hold.
func parseTCPStart(segment []byte) TCPHeader {
	return TCPHeader{
		SrcPort: binary.BigEndian.Uint16(segment[tcpOffSrcPort:]),
		DstPort: binary.BigEndian.Uint16(segment[tcpOffDstPort:]),
		Seq:     binary.BigEndian.Uint32(segment[tcpOffSeq:]),
	}
}

// mssOption finds the maximum segment size among a header's options, or
// returns zero. Options it does not know are stepped over by their length.
func mssOption(options []byte) uint16 {
	for len(options) > 0 {
		switch options[0] {
		case tcpOptEnd:
			return 0
		case tcpOptNop:
			options = options[1:]
			continue
		}
		if len(options) < 2 || int(options[1]) < 2 || int(options[1]) > len(options) {
			return 0
		}
		if options[0] == tcpOptMSS && options[1] == tcpOptMSSLen {
			return binary.BigEndian.Uint16(options[2:])
		}
		options = options[options[1]:]
	}
	return 0
}

// String describes the header for a trace: the control bits, then the
// numbers that matter for them.
func (h TCPHeader) String() string {
	text := fmt.Sprintf("%s seq=%d", h.Flags, h.Seq)
	if h.Flags.Has(FlagACK) {
		text += fmt.Sprintf(" ack=%d", h.Ack)
	}
	text += fmt.Sprintf(" win=%d", h.Window)
	if h.MSS != 0 {
		text += fmt.Sprintf(" mss=%d", h.MSS)
	}
	return text
}
