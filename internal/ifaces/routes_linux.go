//go:build linux

package ifaces

import (
	"encoding/binary"
	"net"
	"net/netip"
	"syscall"
)

// This file reads the routing table of Linux through the route netlink
// socket, which any program may ask for a dump of the routes
// (rtnetlink(7), RTM_GETROUTE). Each route is a header (struct rtmsg) and
// attributes: the destination, the gateway, the index of the interface and
// the priority, which is the metric.

// systemRoutes reads the routes of this machine: those of the main table,
// which is the one a person sets and "ip route" shows. The local table
// holds the machine's own addresses and broadcast addresses, which are not
// routes to anywhere.
func systemRoutes() ([]Route, error) {
	dump, err := syscall.NetlinkRIB(syscall.RTM_GETROUTE, syscall.AF_UNSPEC)
	if err != nil {
		return nil, err
	}
	messages, err := syscall.ParseNetlinkMessage(dump)
	if err != nil {
		return nil, err
	}
	names := make(map[int]string)
	var routes []Route
	for _, message := range messages {
		if message.Header.Type != syscall.RTM_NEWROUTE || len(message.Data) < syscall.SizeofRtMsg {
			continue
		}
		header := readHeader(message.Data)
		if header.table != syscall.RT_TABLE_MAIN || header.kind != syscall.RTN_UNICAST {
			continue
		}
		attrs, err := syscall.ParseNetlinkRouteAttr(&message)
		if err != nil {
			continue
		}
		if entry, ok := routeOf(header, attrs, names); ok {
			routes = append(routes, entry)
		}
	}
	return routes, nil
}

// routeOf converts one route. names remembers the name of each interface
// index already looked up.
func routeOf(header routeHeader, attrs []syscall.NetlinkRouteAttr, names map[int]string) (Route, bool) {
	destination, ok := unspecified(header.family)
	if !ok {
		return Route{}, false
	}
	entry := Route{}
	for _, attr := range attrs {
		switch attr.Attr.Type {
		case syscall.RTA_DST:
			if addr, ok := netip.AddrFromSlice(attr.Value); ok {
				destination = addr
			}
		case syscall.RTA_GATEWAY:
			entry.Gateway, _ = netip.AddrFromSlice(attr.Value)
		case syscall.RTA_OIF:
			if len(attr.Value) >= uint32Size {
				entry.Interface = interfaceName(int(binary.NativeEndian.Uint32(attr.Value)), names)
			}
		case syscall.RTA_PRIORITY:
			if len(attr.Value) >= uint32Size {
				entry.Metric, entry.HasMetric = int(binary.NativeEndian.Uint32(attr.Value)), true
			}
		}
	}
	prefix, err := destination.Prefix(int(header.prefixBits))
	if err != nil {
		return Route{}, false
	}
	entry.Destination = prefix
	return entry, true
}

// routeHeader is what this file reads of the header of a route (struct
// rtmsg in rtnetlink(7)): one byte each for the address family, the length
// of the destination's prefix, the table the route is in and its type.
type routeHeader struct {
	family, prefixBits, table, kind uint8
}

// Where those bytes lie in the header.
const (
	headerFamily     = 0
	headerPrefixBits = 1
	headerTable      = 4
	headerKind       = 7
)

// readHeader reads the header of a route from the start of its message.
// The caller has checked that the message is long enough.
func readHeader(data []byte) routeHeader {
	return routeHeader{
		family: data[headerFamily], prefixBits: data[headerPrefixBits],
		table: data[headerTable], kind: data[headerKind],
	}
}

// uint32Size is the size of the number an interface index and a priority
// are carried as.
const uint32Size = 4

// unspecified returns the address a route with no destination attribute
// leads to: every address of its family, which makes it the default route.
func unspecified(family uint8) (netip.Addr, bool) {
	switch family {
	case syscall.AF_INET:
		return netip.IPv4Unspecified(), true
	case syscall.AF_INET6:
		return netip.IPv6Unspecified(), true
	}
	return netip.Addr{}, false
}

// interfaceName returns the name of an interface by its index.
func interfaceName(index int, names map[int]string) string {
	if name, known := names[index]; known {
		return name
	}
	name := ""
	if iface, err := net.InterfaceByIndex(index); err == nil {
		name = iface.Name
	}
	names[index] = name
	return name
}
