package packet

import (
	"encoding/binary"
	"net/netip"
)

// Protocol numbers of the IP header, from the IANA registry of assigned
// Internet protocol numbers.
const (
	// ProtoICMP is the Internet Control Message Protocol for IPv4.
	ProtoICMP = 1
	// ProtoTCP is the Transmission Control Protocol.
	ProtoTCP = 6
	// ProtoUDP is the User Datagram Protocol.
	ProtoUDP = 17
	// ProtoICMPv6 is the Internet Control Message Protocol for IPv6.
	ProtoICMPv6 = 58
	// ProtoSCTP is the Stream Control Transmission Protocol.
	ProtoSCTP = 132
)

// wordBytes is the size of the words the Internet checksum adds up.
const wordBytes = 2

// sum adds data to a running one's complement sum, as 16-bit words in
// network byte order. A last odd byte is taken as the high half of a word
// whose low half is zero (RFC 1071 section 4.1).
func sum(running uint32, data []byte) uint32 {
	for len(data) >= wordBytes {
		running += uint32(binary.BigEndian.Uint16(data))
		data = data[wordBytes:]
	}
	if len(data) == 1 {
		running += uint32(data[0]) << 8
	}
	return running
}

// fold brings a running sum down to 16 bits by adding the carries back in,
// and returns its one's complement: the value the checksum field carries.
func fold(running uint32) uint16 {
	for running>>16 != 0 {
		running = running&0xffff + running>>16
	}
	return ^uint16(running)
}

// Checksum returns the Internet checksum of data (RFC 1071): the one's
// complement of the one's complement sum of its 16-bit words. Data that
// holds its own correct checksum gives zero.
func Checksum(data []byte) uint16 {
	return fold(sum(0, data))
}

// pseudoSum starts the sum of a transport checksum with the pseudo-header
// that ties the segment to its addresses: for IPv4 the two addresses, a
// zero byte, the protocol and the length (RFC 9293 section 3.1), and for
// IPv6 the two addresses, the length in 32 bits and the next header (RFC
// 8200 section 8.1). Both addresses must be of the same family.
func pseudoSum(src, dst netip.Addr, proto uint8, length int) uint32 {
	var running uint32
	running = sum(running, src.AsSlice())
	running = sum(running, dst.AsSlice())
	// The length is at most 65,535 here, so its high 16 bits are zero in
	// the 32-bit field of IPv6 and it adds the same to either sum.
	running += uint32(length)
	running += uint32(proto)
	return running
}

// TransportChecksum returns the checksum of a TCP segment, a UDP datagram or
// an ICMPv6 message (each uses the same pseudo-header) travelling from src
// to dst.
// The segment's own checksum field must be zero when the value is being
// computed; a segment that already holds its correct checksum gives zero.
func TransportChecksum(src, dst netip.Addr, proto uint8, segment []byte) uint16 {
	return fold(sum(pseudoSum(src.Unmap(), dst.Unmap(), proto, len(segment)), segment))
}
