//go:build darwin || dragonfly || freebsd || netbsd || openbsd

package ifaces

import (
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/net/route"
)

// This file reads the routing table of macOS and the BSDs: the routing
// information base, which any program may ask for (route(4), sysctl(3)
// with NET_RT_DUMP). Each entry gives its destination, its gateway and its
// netmask as socket addresses, and the index of its interface.

// systemRoutes reads the routes of this machine.
func systemRoutes() ([]Route, error) {
	dump, err := route.FetchRIB(syscall.AF_UNSPEC, route.RIBTypeRoute, 0)
	if err != nil {
		return nil, err
	}
	messages, err := route.ParseRIB(route.RIBTypeRoute, dump)
	if err != nil {
		return nil, err
	}
	names := interfaceNames()
	var routes []Route
	for _, message := range messages {
		m, ok := message.(*route.RouteMessage)
		if !ok {
			continue
		}
		if entry, ok := routeOf(m, names); ok {
			routes = append(routes, entry)
		}
	}
	return routes, nil
}

// interfaceNames maps the index of each interface to its name.
func interfaceNames() map[int]string {
	names := make(map[int]string)
	system, _ := net.Interfaces()
	for _, iface := range system {
		names[iface.Index] = iface.Name
	}
	return names
}

// routeOf converts one entry of the routing information base. An entry
// that is not in use, or that is a resolved neighbour kept as a host route
// (it carries link-layer information, or was made from another route when
// a neighbour was first spoken to), is no route a person set and is left
// out.
func routeOf(m *route.RouteMessage, names map[int]string) (Route, bool) {
	if m.Flags&syscall.RTF_UP == 0 || m.Flags&learntFlags != 0 || len(m.Addrs) <= syscall.RTAX_NETMASK {
		return Route{}, false
	}
	destination, ok := addrOf(m.Addrs[syscall.RTAX_DST])
	if !ok {
		return Route{}, false
	}
	bits := destination.BitLen()
	if m.Flags&syscall.RTF_HOST == 0 {
		bits = maskBits(m.Addrs[syscall.RTAX_NETMASK], destination)
	}
	prefix, err := destination.WithZone("").Prefix(bits)
	if err != nil {
		return Route{}, false
	}
	entry := Route{Destination: prefix, Interface: names[m.Index]}
	if m.Flags&syscall.RTF_GATEWAY != 0 {
		entry.Gateway, _ = addrOf(m.Addrs[syscall.RTAX_GATEWAY])
	}
	return entry, true
}

// addrOf reads a socket address of the routing information base as an IP
// address.
func addrOf(addr route.Addr) (netip.Addr, bool) {
	switch a := addr.(type) {
	case *route.Inet4Addr:
		return netip.AddrFrom4(a.IP), true
	case *route.Inet6Addr:
		return netip.AddrFrom16(a.IP), true
	}
	return netip.Addr{}, false
}

// maskBits counts the leading one bits of a netmask. A route with no
// netmask of the destination's family covers every address: it is the
// default route.
func maskBits(mask route.Addr, destination netip.Addr) int {
	var raw []byte
	switch m := mask.(type) {
	case *route.Inet4Addr:
		raw = m.IP[:]
	case *route.Inet6Addr:
		raw = m.IP[:]
	default:
		return 0
	}
	ones, _ := net.IPMask(raw).Size()
	return min(ones, destination.BitLen())
}
