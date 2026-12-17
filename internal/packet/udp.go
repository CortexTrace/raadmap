package packet

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

// Sizes and positions of the UDP header (RFC 768).
const (
	// UDPHeaderLen is the whole header: two ports, the length and the
	// checksum.
	UDPHeaderLen = 8

	udpOffSrcPort  = 0
	udpOffDstPort  = 2
	udpOffLength   = 4
	udpOffChecksum = 6

	// udpNoChecksum is what a checksum that came to zero is sent as, since
	// zero in the field means that no checksum was computed (RFC 768).
	udpNoChecksum = 0xffff
)

// UDPHeader is the header of one UDP datagram.
type UDPHeader struct {
	// SrcPort and DstPort are the two ends of the datagram.
	SrcPort, DstPort uint16
	// Length is the header and the data, as read from a parsed header.
	// Marshal computes its own.
	Length uint16
	// Checksum is the value read from a parsed header. Marshal computes its
	// own.
	Checksum uint16
}

// Marshal writes the header and data as one datagram travelling from src
// to dst, with its checksum. The checksum is optional in IPv4 and required
// in IPv6 (RFC 8200 section 8.1); RaadMap always sends one.
func (h UDPHeader) Marshal(src, dst netip.Addr, data []byte) []byte {
	b := make([]byte, UDPHeaderLen, UDPHeaderLen+len(data))
	binary.BigEndian.PutUint16(b[udpOffSrcPort:], h.SrcPort)
	binary.BigEndian.PutUint16(b[udpOffDstPort:], h.DstPort)
	binary.BigEndian.PutUint16(b[udpOffLength:], uint16(UDPHeaderLen+len(data)))
	b = append(b, data...)
	sum := TransportChecksum(src, dst, ProtoUDP, b)
	if sum == 0 {
		sum = udpNoChecksum
	}
	binary.BigEndian.PutUint16(b[udpOffChecksum:], sum)
	return b
}

// errShortUDP is returned for bytes too few to hold a UDP header.
var errShortUDP = errors.New("packet: too short for a UDP header")

// ParseUDP reads the header at the start of a datagram and returns it with
// the data that follows. Like ParseTCP it does not verify the checksum.
func ParseUDP(datagram []byte) (UDPHeader, []byte, error) {
	if len(datagram) < UDPHeaderLen {
		return UDPHeader{}, nil, errShortUDP
	}
	h := UDPHeader{
		SrcPort:  binary.BigEndian.Uint16(datagram[udpOffSrcPort:]),
		DstPort:  binary.BigEndian.Uint16(datagram[udpOffDstPort:]),
		Length:   binary.BigEndian.Uint16(datagram[udpOffLength:]),
		Checksum: binary.BigEndian.Uint16(datagram[udpOffChecksum:]),
	}
	return h, datagram[UDPHeaderLen:], nil
}
