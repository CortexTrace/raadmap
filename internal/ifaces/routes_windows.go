//go:build windows

package ifaces

import (
	"encoding/binary"
	"net"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

// This file reads the routing table of Windows: the forwarding table the
// system hands to any program (GetIpForwardTable2 of the IP Helper
// library), freed again with FreeMibTable.

// systemRoutes reads the routes of this machine.
func systemRoutes() ([]Route, error) {
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_UNSPEC, &table); err != nil {
		return nil, err
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	names := make(map[int]string)
	var routes []Route
	for _, row := range table.Rows() {
		destination, ok := addrOf(row.DestinationPrefix.Prefix)
		if !ok {
			continue
		}
		prefix, err := destination.Prefix(int(row.DestinationPrefix.PrefixLength))
		if err != nil {
			continue
		}
		entry := Route{Destination: prefix, Interface: interfaceName(int(row.InterfaceIndex), names), Metric: int(row.Metric), HasMetric: true}
		if gateway, ok := addrOf(row.NextHop); ok && !gateway.IsUnspecified() {
			entry.Gateway = gateway
		}
		routes = append(routes, entry)
	}
	return routes, nil
}

// Where the address lies in the union Windows carries a socket address in
// (SOCKADDR_INET): an IPv4 address is the first four bytes after the
// family and the port, and an IPv6 address the sixteen bytes after its
// flow information.
const (
	wordSize       = 4
	ipv6FirstWord  = 1
	ipv6WordsCount = 4
)

// addrOf reads the address out of that union. The words are in the byte
// order of the machine, which on every system Windows runs on puts the
// lowest byte first, so writing each back in that order gives the bytes of
// the address as they are sent.
func addrOf(raw windows.RawSockaddrInet) (netip.Addr, bool) {
	switch raw.Family {
	case windows.AF_INET:
		var ip [wordSize]byte
		binary.LittleEndian.PutUint32(ip[:], raw.Data[0])
		return netip.AddrFrom4(ip), true
	case windows.AF_INET6:
		var ip [ipv6WordsCount * wordSize]byte
		for i := range ipv6WordsCount {
			binary.LittleEndian.PutUint32(ip[i*wordSize:], raw.Data[ipv6FirstWord+i])
		}
		return netip.AddrFrom16(ip), true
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
