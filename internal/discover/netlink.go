package discover

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
)

// This file reads the answer Linux gives when asked for its neighbour table
// over netlink (rtnetlink(7), message RTM_GETNEIGH): IPv4 and IPv6 entries
// alike, each with the state the kernel holds it in. It only parses bytes,
// so it is tested on every system from a recorded answer; table_linux.go
// asks the kernel.

// Sizes and offsets of the netlink structures, from netlink(7) and
// rtnetlink(7). Every number is in the byte order of the machine.
const (
	// A message begins with nlmsghdr: length, type, flags, sequence, sender.
	nlHeaderSize = 16
	nlLengthAt   = 0
	nlTypeAt     = 4
	// A neighbour message continues with ndmsg: family, two pads, interface
	// index, state, flags, type.
	ndHeaderSize = 12
	ndFamilyAt   = 0
	ndIndexAt    = 4
	ndStateAt    = 8
	// An attribute begins with rtattr: length, type. Attributes and
	// messages are padded to a multiple of nlAlign bytes.
	attrHeaderSize = 4
	nlAlign        = 4
	// nda_cacheinfo holds four 32-bit counters; the first is the time since
	// the entry was last confirmed, in clock ticks.
	cacheInfoSize = 16
)

// Message and attribute types (netlink(7), rtnetlink(7)).
const (
	nlMsgError  = 2
	nlMsgDone   = 3
	rtmNewNeigh = 28
	ndaDst      = 1
	ndaLLAddr   = 2
	ndaCache    = 3
)

// States of a neighbour entry (rtnetlink(7)); they follow the states of
// neighbour unreachability detection in RFC 4861 section 7.3.2.
const (
	nudIncomplete = 0x01
	nudReachable  = 0x02
	nudStale      = 0x04
	nudDelay      = 0x08
	nudProbe      = 0x10
	nudFailed     = 0x20
	nudNoARP      = 0x40
	nudPermanent  = 0x80
)

// Address families as Linux numbers them (address_families(7)).
const (
	linuxFamilyIPv4 = 2
	linuxFamilyIPv6 = 10
)

// linuxTicksPerSecond is the clock tick Linux reports times to programs in,
// the same on every architecture (sysconf(_SC_CLK_TCK), time(7)).
const linuxTicksPerSecond = 100

// errNetlinkRefused is returned when the kernel answers the request with an
// error message.
var errNetlinkRefused = errors.New("the kernel refused the request for its neighbour table")

// parseNeighbourDump reads the kernel's answer to a request for its
// neighbour table. order is the machine's byte order, now the moment the
// answer was read and name turns an interface index into its name.
func parseNeighbourDump(b []byte, order binary.ByteOrder, now time.Time, name func(index int) string) ([]Entry, error) {
	var entries []Entry
	for len(b) >= nlHeaderSize {
		length := int(order.Uint32(b[nlLengthAt:]))
		if length < nlHeaderSize || length > len(b) {
			return nil, fmt.Errorf("neighbour table: a message of %d bytes in %d", length, len(b))
		}
		switch order.Uint16(b[nlTypeAt:]) {
		case nlMsgDone:
			return entries, nil
		case nlMsgError:
			return nil, errNetlinkRefused
		case rtmNewNeigh:
			if entry, ok := parseNeighbour(b[nlHeaderSize:length], order, now, name); ok {
				entries = append(entries, entry)
			}
		}
		b = b[min(aligned(length), len(b)):]
	}
	return entries, nil
}

// aligned rounds a length up to the padding netlink uses.
func aligned(length int) int {
	return (length + nlAlign - 1) &^ (nlAlign - 1)
}

// parseNeighbour reads one neighbour message, without its netlink header.
// ok is false for an entry that describes no device: one with no address,
// or one for a destination that needs no resolution, such as a multicast
// group or the loopback interface.
func parseNeighbour(b []byte, order binary.ByteOrder, now time.Time, name func(index int) string) (Entry, bool) {
	if len(b) < ndHeaderSize {
		return Entry{}, false
	}
	family := b[ndFamilyAt]
	index := int(int32(order.Uint32(b[ndIndexAt:])))
	state := order.Uint16(b[ndStateAt:])
	if state&nudNoARP != 0 {
		return Entry{}, false
	}
	entry := Entry{Interface: name(index), Permanent: state&nudPermanent != 0, Verifying: state&(nudDelay|nudProbe) != 0}
	var confirmedTicks uint32
	hasCache := false
	for attrs := b[ndHeaderSize:]; len(attrs) >= attrHeaderSize; {
		length := int(order.Uint16(attrs))
		if length < attrHeaderSize || length > len(attrs) {
			break
		}
		value := attrs[attrHeaderSize:length]
		switch order.Uint16(attrs[2:]) {
		case ndaDst:
			entry.Addr = neighbourAddr(family, value, entry.Interface)
		case ndaLLAddr:
			entry.Hardware = net.HardwareAddr(append([]byte(nil), value...))
		case ndaCache:
			if len(value) >= cacheInfoSize {
				confirmedTicks, hasCache = order.Uint32(value), true
			}
		}
		attrs = attrs[min(aligned(length), len(attrs)):]
	}
	if !entry.Addr.IsValid() || entry.Addr.IsMulticast() {
		return Entry{}, false
	}
	if state&(nudIncomplete|nudFailed) != 0 || state == 0 {
		entry.Hardware = nil
	}
	entry.Confirmed = confirmedAt(state, confirmedTicks, hasCache, now)
	return entry, true
}

// neighbourAddr reads the address of an entry. A link-local IPv6 address is
// given the interface as its zone, without which it cannot be reached.
func neighbourAddr(family byte, value []byte, iface string) netip.Addr {
	addr, ok := netip.AddrFromSlice(value)
	switch {
	case !ok, family == linuxFamilyIPv4 && !addr.Is4(), family == linuxFamilyIPv6 && !addr.Is6():
		return netip.Addr{}
	case addr.Is6() && addr.IsLinkLocalUnicast():
		return addr.WithZone(iface)
	}
	return addr
}

// confirmedAt works out when the kernel last confirmed an entry. A
// reachable entry was confirmed within the reachable time, by definition
// (RFC 4861 section 7.3.2), which is recent enough to call now. For the
// other states the kernel's own count of ticks since the confirmation says
// when; without it the moment is unknown.
func confirmedAt(state uint16, ticks uint32, hasCache bool, now time.Time) time.Time {
	switch {
	case state&nudReachable != 0:
		return now
	case state&(nudStale|nudDelay|nudProbe) != 0 && hasCache:
		return now.Add(-time.Duration(ticks) * time.Second / linuxTicksPerSecond)
	}
	return time.Time{}
}
