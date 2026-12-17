package packet

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// LinkType says what precedes the IP packet in a frame read from an
// interface. The numbers are those bpf(4) reports for an interface
// (BIOCGDLT), which are the values of the public registry of link-layer
// header types.
type LinkType uint32

// The link types RaadMap reads.
const (
	// LinkNull is the loopback interface of the BSD family: four bytes
	// that name the address family, in the byte order of the machine.
	LinkNull LinkType = 0
	// LinkEthernet is Ethernet: two hardware addresses and a 16-bit type.
	LinkEthernet LinkType = 1
	// LinkRaw has nothing before the IP packet.
	LinkRaw LinkType = 12
	// LinkLoop is LinkNull with its four bytes in network byte order.
	LinkLoop LinkType = 108
)

// Sizes and values of the link headers.
const (
	// nullHeaderLen is the address family of LinkNull and LinkLoop.
	nullHeaderLen = 4
	// etherHeaderLen is two 6-byte addresses and the type.
	etherHeaderLen = 14
	// etherOffType is where the type is.
	etherOffType = 12
	// vlanTagLen is the tag an IEEE 802.1Q virtual network puts before the
	// real type.
	vlanTagLen = 4
	// The Ethernet types read, from the IEEE registry of EtherType values.
	etherTypeIPv4 = 0x0800
	etherTypeIPv6 = 0x86dd
	etherTypeVLAN = 0x8100
)

// errNotIP is returned for a frame that carries something other than IP:
// address resolution, for one.
var errNotIP = errors.New("packet: the frame does not carry an IP packet")

// Supported reports whether RaadMap can read frames of this link type.
func (l LinkType) Supported() bool {
	switch l {
	case LinkNull, LinkLoop, LinkEthernet, LinkRaw:
		return true
	}
	return false
}

// StripLink returns the IP packet inside a frame of the given link type.
func StripLink(link LinkType, frame []byte) ([]byte, error) {
	switch link {
	case LinkRaw:
		return frame, nil
	case LinkNull, LinkLoop:
		// The four bytes differ by system and byte order; what follows is
		// an IP packet either way, and its first half-byte says which.
		if len(frame) < nullHeaderLen {
			return nil, errNotIP
		}
		return frame[nullHeaderLen:], nil
	case LinkEthernet:
		return stripEthernet(frame)
	default:
		return nil, fmt.Errorf("packet: link type %d is not one RaadMap reads", link)
	}
}

// stripEthernet returns the IP packet of an Ethernet frame, stepping over
// one virtual network tag when there is one.
func stripEthernet(frame []byte) ([]byte, error) {
	if len(frame) < etherHeaderLen {
		return nil, errNotIP
	}
	kind := binary.BigEndian.Uint16(frame[etherOffType:])
	rest := frame[etherHeaderLen:]
	if kind == etherTypeVLAN {
		if len(rest) < vlanTagLen {
			return nil, errNotIP
		}
		kind = binary.BigEndian.Uint16(rest[vlanTagLen-2:])
		rest = rest[vlanTagLen:]
	}
	if kind != etherTypeIPv4 && kind != etherTypeIPv6 {
		return nil, errNotIP
	}
	return rest, nil
}
