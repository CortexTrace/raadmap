package discover

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/cortextrace/raadmap/internal/output"
)

// This file works out which networks this machine is directly attached to:
// the blocks of addresses whose devices it reaches without a router, and so
// the only ones whose devices appear in its neighbour table.

// Network is one block of addresses this machine is directly attached to.
type Network struct {
	// Interface names the local interface the block is reached through.
	Interface string
	// Prefix is the block, for example 192.168.1.0/24.
	Prefix netip.Prefix
	// Local is this machine's own address in the block.
	Local netip.Addr
	// Loopback marks a block of the loopback interface: its addresses are
	// this machine itself and have no hardware address.
	Loopback bool
}

// String describes the network for a message, for example
// "192.168.1.0/24 on en0".
func (n Network) String() string {
	return fmt.Sprintf("%s on %s", n.Prefix, n.Interface)
}

// link is what the search for networks needs to know of one interface.
type link struct {
	name  string
	flags net.Flags
	// hardware reports that the interface has a link-layer address, as an
	// interface whose neighbours need resolving does.
	hardware bool
	// addrs are the interface's own addresses, each with the length of its
	// block.
	addrs []netip.Prefix
}

// SystemNetworks returns every network this machine is attached to, the
// loopback interface's among them.
func SystemNetworks() ([]Network, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("cannot list this machine's network interfaces: %w", err)
	}
	links := make([]link, 0, len(interfaces))
	for _, iface := range interfaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		l := link{name: iface.Name, flags: iface.Flags, hardware: len(iface.HardwareAddr) > 0}
		for _, addr := range addrs {
			if block, ok := addr.(*net.IPNet); ok {
				if prefix, ok := prefixOf(block); ok {
					l.addrs = append(l.addrs, prefix)
				}
			}
		}
		links = append(links, l)
	}
	return networksOf(links), nil
}

// prefixOf converts an interface address to an address and the length of
// its block.
func prefixOf(block *net.IPNet) (netip.Prefix, bool) {
	addr, ok := netip.AddrFromSlice(block.IP)
	if !ok {
		return netip.Prefix{}, false
	}
	ones, bits := block.Mask.Size()
	if addr = addr.Unmap(); addr.Is4() && bits == net.IPv6len*bitsPerByte {
		// A mask written in its 16-byte form counts the 96 bits of the
		// IPv4 mapping; the block is the remainder.
		ones -= bits - net.IPv4len*bitsPerByte
	}
	if ones < 0 || ones > addr.BitLen() {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(addr, ones), true
}

// bitsPerByte is the number of bits in one byte of an address.
const bitsPerByte = 8

// networksOf picks the networks whose devices this machine reaches
// directly: those of every interface that is up and resolves hardware
// addresses, and those of the loopback interface. An interface that joins
// two machines point to point (a tunnel, most virtual private networks)
// has no neighbours to resolve and is left out.
func networksOf(links []link) []Network {
	var networks []Network
	for _, l := range links {
		loopback := l.flags&net.FlagLoopback != 0
		switch {
		case l.flags&net.FlagUp == 0:
			continue
		case loopback:
		case l.flags&net.FlagPointToPoint != 0, !l.hardware, l.flags&(net.FlagBroadcast|net.FlagMulticast) == 0:
			continue
		}
		for _, addr := range l.addrs {
			local := addr.Addr()
			if local.Is6() && local.IsLinkLocalUnicast() {
				local = local.WithZone(l.name)
			}
			networks = append(networks, Network{Interface: l.name, Prefix: addr.Masked(), Local: local, Loopback: loopback})
		}
	}
	return networks
}

// Select returns the networks local discovery may use: those of the
// interface named, or every network when none is named. The networks of
// the loopback interface are among them, marked as such; an Engine uses
// them only when its Config says so. Naming an interface that carries no
// network is an error that lists the ones that do.
func Select(networks []Network, iface string) ([]Network, error) {
	if iface == "" {
		return slices.Clone(networks), nil
	}
	var chosen []Network
	for _, n := range networks {
		if n.Interface == iface {
			chosen = append(chosen, n)
		}
	}
	if len(chosen) == 0 {
		return nil, fmt.Errorf("no network is attached through an interface named %s; this machine's are: %s", output.EchoQuoted(iface), interfaceNames(networks))
	}
	return chosen, nil
}

// interfaceNames lists the interfaces of a set of networks, each once.
func interfaceNames(networks []Network) string {
	var names []string
	for _, n := range networks {
		if !slices.Contains(names, n.Interface) {
			names = append(names, n.Interface)
		}
	}
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ", ")
}

// sweepable reports whether a network may be swept without being named: it
// lies wholly in a range set aside for private use (RFC 1918), for
// link-local use (RFC 3927) or for unique local use (RFC 4193). A network
// of public addresses is swept only when the operator names it.
func (n Network) sweepable() bool {
	first, last := n.Prefix.Addr(), lastAddr(n.Prefix)
	private := first.IsPrivate() && last.IsPrivate()
	linkLocal := first.IsLinkLocalUnicast() && last.IsLinkLocalUnicast()
	return private || linkLocal
}

// lastAddr returns the highest address of a block.
func lastAddr(prefix netip.Prefix) netip.Addr {
	bytes := prefix.Masked().Addr().AsSlice()
	for bit := prefix.Bits(); bit < len(bytes)*bitsPerByte; bit++ {
		bytes[bit/bitsPerByte] |= 1 << (bitsPerByte - 1 - bit%bitsPerByte)
	}
	last, _ := netip.AddrFromSlice(bytes)
	return last
}

// pointToPointBits is the length of an IPv4 block of two addresses, which
// has neither a network address nor a broadcast address (RFC 3021).
const pointToPointBits = 31

// reserved reports whether an IPv4 address is the network address or the
// broadcast address of its block: no device's own, and never sent to.
func (n Network) reserved(addr netip.Addr) bool {
	if !n.Prefix.Addr().Is4() || n.Prefix.Bits() >= pointToPointBits {
		return false
	}
	return addr == n.Prefix.Masked().Addr() || addr == lastAddr(n.Prefix)
}

// SweptNetworks sorts the IPv4 networks outside the loopback interface into
// those a sweep may cover without being told to and the networks of public
// addresses, which it leaves out unless the operator names them.
func SweptNetworks(networks []Network) (swept, public []Network) {
	for _, n := range networks {
		switch {
		case n.Loopback || !n.Prefix.Addr().Is4():
		case n.sweepable():
			swept = append(swept, n)
		default:
			public = append(public, n)
		}
	}
	return swept, public
}

// SweepRanges returns target expressions that cover the IPv4 networks a
// sweep may cover without being told to: each sweepable network less its
// network address, its broadcast address and this machine's own address.
// The networks of public addresses, which are left out, are returned
// beside them so the operator can be told. IPv6 networks are far too large
// to sweep address by address; their devices are found through the
// all-nodes group instead (see Engine.Multicast).
func SweepRanges(networks []Network) (exprs []string, public []Network) {
	swept, public := SweptNetworks(networks)
	for _, n := range swept {
		for _, expr := range n.hostRanges() {
			if !slices.Contains(exprs, expr) {
				exprs = append(exprs, expr)
			}
		}
	}
	return exprs, public
}

// hostRanges writes the addresses of an IPv4 network that a device other
// than this machine may hold, as one or two ranges around the machine's
// own address.
func (n Network) hostRanges() []string {
	first, last := n.Prefix.Masked().Addr(), lastAddr(n.Prefix)
	if n.Prefix.Bits() < pointToPointBits {
		first, last = first.Next(), last.Prev()
	}
	var ranges []string
	add := func(from, to netip.Addr) {
		switch from.Compare(to) {
		case 0:
			ranges = append(ranges, from.String())
		case -1:
			ranges = append(ranges, from.String()+"-"+to.String())
		}
	}
	if !n.Prefix.Contains(n.Local) || n.Local.Less(first) || last.Less(n.Local) {
		add(first, last)
		return ranges
	}
	if first.Less(n.Local) {
		add(first, n.Local.Prev())
	}
	if n.Local.Less(last) {
		add(n.Local.Next(), last)
	}
	return ranges
}
