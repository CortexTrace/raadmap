package packet

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

// Sizes and positions of the IPv4 header (RFC 791 section 3.1).
const (
	// IPv4HeaderLen is the header with no option.
	IPv4HeaderLen = 20
	// ipv4Version is the value of the version field.
	ipv4Version = 4
	// ipWordBytes is the unit the header length field counts in.
	ipWordBytes = 4
	// DefaultTTL is the time to live an IPv4 header is given when none is
	// set, the value RFC 1700 recommends for a host.
	DefaultTTL = 64

	ipv4OffVersion  = 0
	ipv4OffTOS      = 1
	ipv4OffTotalLen = 2
	ipv4OffID       = 4
	ipv4OffFragment = 6
	ipv4OffTTL      = 8
	ipv4OffProtocol = 9
	ipv4OffChecksum = 10
	ipv4OffSrc      = 12
	ipv4OffDst      = 16

	// ipv4DontFragment is the "don't fragment" bit of the fragment field.
	ipv4DontFragment = 0x4000
	// ipv4FragmentOffset masks the offset of a fragment within its packet.
	ipv4FragmentOffset = 0x1fff
	// ipv4AddrLen is the size of an IPv4 address.
	ipv4AddrLen = 4
)

// IPv4Header is the header of one IPv4 packet, without options.
type IPv4Header struct {
	// TOS is the type of service byte.
	TOS uint8
	// TotalLen is the length of the whole packet, header included. Marshal
	// sets it from the length of the data it is given.
	TotalLen uint16
	// ID identifies the packet among its sender's.
	ID uint16
	// DontFragment forbids routers from splitting the packet.
	DontFragment bool
	// FragmentOffset is where this fragment belongs in its packet, in units
	// of eight bytes; zero for a whole packet and for a first fragment.
	FragmentOffset uint16
	// TTL is the number of routers the packet may still cross.
	TTL uint8
	// Protocol names what the packet carries: ProtoTCP, ProtoICMP.
	Protocol uint8
	// Checksum is the value read from a parsed header. Marshal computes
	// its own and ignores this field.
	Checksum uint16
	// Src and Dst are the two ends.
	Src, Dst netip.Addr
}

// Marshal writes the header for a packet that carries dataLen bytes, with
// its checksum. A TTL of zero is written as DefaultTTL.
func (h IPv4Header) Marshal(dataLen int) []byte {
	b := make([]byte, IPv4HeaderLen)
	b[ipv4OffVersion] = ipv4Version<<4 | IPv4HeaderLen/ipWordBytes
	b[ipv4OffTOS] = h.TOS
	binary.BigEndian.PutUint16(b[ipv4OffTotalLen:], uint16(IPv4HeaderLen+dataLen))
	binary.BigEndian.PutUint16(b[ipv4OffID:], h.ID)
	fragment := h.FragmentOffset & ipv4FragmentOffset
	if h.DontFragment {
		fragment |= ipv4DontFragment
	}
	binary.BigEndian.PutUint16(b[ipv4OffFragment:], fragment)
	b[ipv4OffTTL] = h.TTL
	if h.TTL == 0 {
		b[ipv4OffTTL] = DefaultTTL
	}
	b[ipv4OffProtocol] = h.Protocol
	src, dst := h.Src.Unmap().As4(), h.Dst.Unmap().As4()
	copy(b[ipv4OffSrc:], src[:])
	copy(b[ipv4OffDst:], dst[:])
	binary.BigEndian.PutUint16(b[ipv4OffChecksum:], Checksum(b))
	return b
}

// errShortIPv4 is returned for bytes too few to hold an IPv4 header.
var errShortIPv4 = errors.New("packet: too short for an IPv4 header")

// ParseIPv4 reads the header at the start of a packet and returns it with
// what the packet carries. Options are stepped over. The data returned ends
// where the header's total length says, or where the bytes do when fewer
// were captured, as in the packet an ICMP error quotes.
func ParseIPv4(packet []byte) (IPv4Header, []byte, error) {
	if len(packet) < IPv4HeaderLen {
		return IPv4Header{}, nil, errShortIPv4
	}
	if version := packet[ipv4OffVersion] >> 4; version != ipv4Version {
		return IPv4Header{}, nil, fmt.Errorf("packet: IP version %d where 4 was expected", version)
	}
	length := int(packet[ipv4OffVersion]&0x0f) * ipWordBytes
	if length < IPv4HeaderLen || length > len(packet) {
		return IPv4Header{}, nil, fmt.Errorf("packet: an IPv4 header of %d bytes in a packet of %d", length, len(packet))
	}
	fragment := binary.BigEndian.Uint16(packet[ipv4OffFragment:])
	h := IPv4Header{
		TOS:            packet[ipv4OffTOS],
		TotalLen:       binary.BigEndian.Uint16(packet[ipv4OffTotalLen:]),
		ID:             binary.BigEndian.Uint16(packet[ipv4OffID:]),
		DontFragment:   fragment&ipv4DontFragment != 0,
		FragmentOffset: fragment & ipv4FragmentOffset,
		TTL:            packet[ipv4OffTTL],
		Protocol:       packet[ipv4OffProtocol],
		Checksum:       binary.BigEndian.Uint16(packet[ipv4OffChecksum:]),
		Src:            netip.AddrFrom4([ipv4AddrLen]byte(packet[ipv4OffSrc:])),
		Dst:            netip.AddrFrom4([ipv4AddrLen]byte(packet[ipv4OffDst:])),
	}
	end := len(packet)
	if total := int(h.TotalLen); total >= length && total < end {
		end = total
	}
	return h, packet[length:end], nil
}
