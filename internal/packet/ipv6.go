package packet

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

// Sizes and positions of the IPv6 header (RFC 8200 section 3).
const (
	// IPv6HeaderLen is the fixed header.
	IPv6HeaderLen = 40
	// ipv6Version is the value of the version field.
	ipv6Version = 6
	// DefaultHopLimit is the hop limit an IPv6 header is given when none is
	// set, the same value as DefaultTTL.
	DefaultHopLimit = DefaultTTL

	ipv6OffVersion    = 0
	ipv6OffPayloadLen = 4
	ipv6OffNextHeader = 6
	ipv6OffHopLimit   = 7
	ipv6OffSrc        = 8
	ipv6OffDst        = 24

	// ipv6FlowLabel masks the 20 bits of the flow label.
	ipv6FlowLabel = 0xfffff
	// ipv6AddrLen is the size of an IPv6 address.
	ipv6AddrLen = 16
)

// IPv6Header is the fixed header of one IPv6 packet.
type IPv6Header struct {
	// TrafficClass is the traffic class byte.
	TrafficClass uint8
	// FlowLabel is the 20-bit flow label.
	FlowLabel uint32
	// PayloadLen is the length of everything after this header. Marshal
	// sets it from the length of the data it is given.
	PayloadLen uint16
	// NextHeader names what follows: ProtoTCP, ProtoICMPv6, or an
	// extension header.
	NextHeader uint8
	// HopLimit is the number of routers the packet may still cross.
	HopLimit uint8
	// Src and Dst are the two ends.
	Src, Dst netip.Addr
}

// Marshal writes the header for a packet that carries dataLen bytes. A hop
// limit of zero is written as DefaultHopLimit. The IPv6 header has no
// checksum of its own.
func (h IPv6Header) Marshal(dataLen int) []byte {
	b := make([]byte, IPv6HeaderLen)
	first := uint32(ipv6Version)<<28 | uint32(h.TrafficClass)<<20 | h.FlowLabel&ipv6FlowLabel
	binary.BigEndian.PutUint32(b[ipv6OffVersion:], first)
	binary.BigEndian.PutUint16(b[ipv6OffPayloadLen:], uint16(dataLen))
	b[ipv6OffNextHeader] = h.NextHeader
	b[ipv6OffHopLimit] = h.HopLimit
	if h.HopLimit == 0 {
		b[ipv6OffHopLimit] = DefaultHopLimit
	}
	src, dst := h.Src.As16(), h.Dst.As16()
	copy(b[ipv6OffSrc:], src[:])
	copy(b[ipv6OffDst:], dst[:])
	return b
}

// errShortIPv6 is returned for bytes too few to hold an IPv6 header.
var errShortIPv6 = errors.New("packet: too short for an IPv6 header")

// ParseIPv6 reads the fixed header at the start of a packet and returns it
// with what follows. Extension headers are not stepped over: NextHeader
// says what the data begins with. The data returned ends where the payload
// length says, or where the bytes do when fewer were captured.
func ParseIPv6(packet []byte) (IPv6Header, []byte, error) {
	if len(packet) < IPv6HeaderLen {
		return IPv6Header{}, nil, errShortIPv6
	}
	first := binary.BigEndian.Uint32(packet[ipv6OffVersion:])
	if version := first >> 28; version != ipv6Version {
		return IPv6Header{}, nil, fmt.Errorf("packet: IP version %d where 6 was expected", version)
	}
	h := IPv6Header{
		TrafficClass: uint8(first >> 20),
		FlowLabel:    first & ipv6FlowLabel,
		PayloadLen:   binary.BigEndian.Uint16(packet[ipv6OffPayloadLen:]),
		NextHeader:   packet[ipv6OffNextHeader],
		HopLimit:     packet[ipv6OffHopLimit],
		Src:          netip.AddrFrom16([ipv6AddrLen]byte(packet[ipv6OffSrc:])),
		Dst:          netip.AddrFrom16([ipv6AddrLen]byte(packet[ipv6OffDst:])),
	}
	end := len(packet)
	if total := IPv6HeaderLen + int(h.PayloadLen); total < end {
		end = total
	}
	return h, packet[IPv6HeaderLen:end], nil
}
