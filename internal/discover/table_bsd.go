//go:build darwin || dragonfly || freebsd || netbsd || openbsd

package discover

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"

	"golang.org/x/net/route"
)

// This file reads the neighbour table of macOS and the BSDs. Those systems
// keep each resolved neighbour as a host route whose gateway is a
// link-layer address, and hand the list to any program that asks the
// routing information base for the routes carrying link-layer information
// (route(4), sysctl(3) with NET_RT_FLAGS). No privileges are needed.

// routeLengthSize is the size of the field every routing message begins
// with: its own length, in the byte order of the machine (route(4)).
const routeLengthSize = 2

// tableSupported reports that this system has a neighbour table reader.
const tableSupported = true

// systemTable reads the neighbour table of this machine, IPv4 then IPv6.
// unread counts the routing messages it could not make sense of and passed
// over (see parseRouteDump).
func systemTable(_ context.Context) (entries []Entry, unread int, err error) {
	for _, family := range []int{syscall.AF_INET, syscall.AF_INET6} {
		dump, err := route.FetchRIB(family, route.RIBType(syscall.NET_RT_FLAGS), syscall.RTF_LLINFO)
		if err != nil {
			return nil, 0, fmt.Errorf("cannot read the neighbour table: %w", err)
		}
		found, skipped, err := parseRouteDump(dump, interfaceName, systemConfirmed())
		if err != nil {
			return nil, 0, fmt.Errorf("cannot read the neighbour table: %w", err)
		}
		entries = append(entries, found...)
		unread += skipped
	}
	return entries, unread, nil
}

// confirmedFunc works out, from one routing message as the kernel wrote it,
// when the system last confirmed the entry; zero when it cannot tell.
type confirmedFunc func(message []byte, addr netip.Addr) time.Time

// parseRouteDump reads the routing messages of a neighbour table. name
// turns an interface index into its name. A message that is not a
// neighbour entry is passed over.
//
// So is a message the routing parser rejects, and unread counts those: each
// message says how long it is, so the ones after it can still be found and
// read, and one message in a form this build does not know must not hide
// every other device. Two things are still errors. A message whose length
// cannot be right leaves no way to find the next one. And a table of which
// no message at all could be read is not a table with a fault in it but
// one this build cannot read, which the caller needs to be told plainly.
func parseRouteDump(dump []byte, name func(index int) string, confirmed confirmedFunc) (entries []Entry, unread int, err error) {
	messages := 0
	var firstFault error
	for len(dump) > routeLengthSize {
		length := int(binary.NativeEndian.Uint16(dump))
		if length <= routeLengthSize || length > len(dump) {
			return nil, 0, fmt.Errorf("a routing message of %d bytes in %d", length, len(dump))
		}
		message := dump[:length]
		dump = dump[length:]
		messages++
		parsed, err := route.ParseRIB(route.RIBTypeRoute, message)
		if err != nil {
			unread++
			if firstFault == nil {
				firstFault = err
			}
			continue
		}
		if len(parsed) != 1 {
			continue
		}
		m, isRoute := parsed[0].(*route.RouteMessage)
		if !isRoute {
			continue
		}
		if entry, ok := routeEntry(m, name); ok {
			entry.Confirmed = confirmed(message, entry.Addr)
			entries = append(entries, entry)
		}
	}
	if unread > 0 && unread == messages {
		return nil, 0, fmt.Errorf("none of its %d routing message(s) could be read: %w", messages, firstFault)
	}
	return entries, unread, nil
}

// routeEntry turns one routing message into a neighbour entry. ok is false
// when the message is not one: its destination is not another device's
// address (it is a group's, or this machine's own), or its gateway is not a
// link-layer address.
func routeEntry(m *route.RouteMessage, name func(index int) string) (Entry, bool) {
	if len(m.Addrs) <= syscall.RTAX_GATEWAY {
		return Entry{}, false
	}
	link, isLink := m.Addrs[syscall.RTAX_GATEWAY].(*route.LinkAddr)
	if !isLink {
		return Entry{}, false
	}
	if m.Flags&ownAddressFlag != 0 {
		return Entry{}, false
	}
	entry := Entry{
		Hardware:  net.HardwareAddr(append([]byte(nil), link.Addr...)),
		Interface: name(link.Index),
		Permanent: m.Flags&syscall.RTF_STATIC != 0,
	}
	switch dst := m.Addrs[syscall.RTAX_DST].(type) {
	case *route.Inet4Addr:
		entry.Addr = netip.AddrFrom4(dst.IP)
	case *route.Inet6Addr:
		entry.Addr = netip.AddrFrom16(dst.IP)
		if dst.ZoneID != 0 {
			entry.Addr = entry.Addr.WithZone(name(dst.ZoneID))
		}
	default:
		return Entry{}, false
	}
	if entry.Addr.IsMulticast() || isBroadcast(entry.Hardware) {
		return Entry{}, false
	}
	return entry, true
}

// isBroadcast reports whether a hardware address is the all-ones address
// every device on a link listens to, which is no device's own.
func isBroadcast(hardware net.HardwareAddr) bool {
	if len(hardware) == 0 {
		return false
	}
	for _, b := range hardware {
		if b != 0xff {
			return false
		}
	}
	return true
}
