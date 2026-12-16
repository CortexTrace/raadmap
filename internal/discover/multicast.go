package discover

import (
	"context"
	"net/netip"
	"slices"
	"time"
)

// This file finds IPv6 devices. An IPv6 network is far too large to sweep
// address by address, so the sweep asks instead: one echo request to the
// group every IPv6 node on a link listens to. Each node that answers must
// first resolve this machine's address, and so tells the system its own
// hardware address, which the sweep then reads from the neighbour table.

// allNodes is the link-local group of every IPv6 node (RFC 4291 section
// 2.7.1).
var allNodes = netip.MustParseAddr("ff02::1")

// Enumeration is what Multicast learned: the IPv6 devices a sweep may go on
// to look for, and how many others it saw and left out.
type Enumeration struct {
	// Found are the addresses for the sweep that follows, in ascending
	// order: link-local and unique local ones, the only kinds a sweep
	// covers without being told to, each on a network this machine is
	// attached to.
	Found []netip.Addr
	// Public counts the neighbours on an attached network whose addresses
	// are of another kind (public ones), which a sweep covers only when
	// the operator names them.
	Public int
	// Elsewhere counts the addresses on no network this machine is attached
	// to. The neighbour table holds no such device, and the sender of an
	// answer chooses the address it answers from, so these are never taken
	// as targets.
	Elsewhere int
}

// Multicast asks the all-nodes group of each interface discovery may use
// which IPv6 devices are there, and adds the IPv6 neighbours the system
// already knows of on those interfaces. It returns the addresses for the
// sweep that follows and counts the ones it left out (see Enumeration).
// pace, when set, waits for the caller's rate limit before each request.
// When the neighbour table cannot be read, the devices that answered are
// returned without the ones the system knew of; a note says so, and the
// report of the run says the same in a caveat of its own (see searchUnread).
//
// An address is kept only when it is on an attached network. Whoever
// answers the group chooses the address the answer comes from, so an
// answer alone must never be able to add an address this machine has no
// network for.
func (e *Engine) Multicast(ctx context.Context, wait time.Duration, pace func(ctx context.Context) error) Enumeration {
	interfaces := e.multicastInterfaces()
	if len(interfaces) == 0 {
		return Enumeration{}
	}
	if wait <= 0 {
		wait = defaultWait
	}
	var result Enumeration
	seen := make(map[netip.Addr]bool)
	for _, iface := range interfaces {
		for _, reply := range e.askAllNodes(ctx, iface, wait, pace) {
			if e.enumerate(&result, seen, reply.from) {
				e.rememberAnswer(reply)
			}
		}
	}
	entries, err := e.readTable(ctx)
	if err != nil {
		e.searchUnread(err)
	}
	for _, entry := range entries {
		if entry.Addr.Is6() && entry.Complete() && !entry.Permanent && slices.Contains(interfaces, entry.Interface) {
			e.enumerate(&result, seen, entry.Addr)
		}
	}
	slices.SortFunc(result.Found, func(a, b netip.Addr) int { return a.Compare(b) })
	return result
}

// enumerate files one address Multicast came upon, once: among the found,
// or under the count of the kind it was left out for. This machine's own
// addresses are passed over. It reports whether the address was kept.
func (e *Engine) enumerate(result *Enumeration, seen map[netip.Addr]bool, addr netip.Addr) bool {
	if seen[addr] || e.Own(addr) {
		return false
	}
	seen[addr] = true
	switch {
	case !e.Attached(addr):
		result.Elsewhere++
	case !sweptUnasked(addr):
		result.Public++
	default:
		result.Found = append(result.Found, addr)
		return true
	}
	return false
}

// rememberAnswer keeps the answer of a device to the all-nodes query for
// the sweep that follows, which reports the device as found by it. Only
// the answers of addresses Multicast kept are remembered, so a flood of
// answers from made-up addresses leaves nothing behind.
func (e *Engine) rememberAnswer(reply echoReply) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, known := e.multicast[reply.from]; !known {
		e.multicast[reply.from] = reply.latency
	}
}

// sweptUnasked reports whether an IPv6 address is of a kind a sweep covers
// without being told to: a link-local address that names its interface, or
// a unique local one (RFC 4193).
func sweptUnasked(addr netip.Addr) bool {
	return (addr.IsLinkLocalUnicast() && addr.Zone() != "") || addr.IsPrivate()
}

// askAllNodes sends one echo request to the all-nodes group of an
// interface and returns the answers that came from that link, each
// link-local address with the interface as its zone.
func (e *Engine) askAllNodes(ctx context.Context, iface string, wait time.Duration, pace func(ctx context.Context) error) []echoReply {
	group := allNodes.WithZone(iface)
	if !e.echo.usable(group) {
		return nil
	}
	if pace != nil && pace(ctx) != nil {
		return nil
	}
	answers, strays := fromLink(e.echo.gather(ctx, group, wait), iface)
	e.logf("%d device(s) answered the IPv6 all-nodes query on %s", len(answers), iface)
	if strays > 0 {
		e.logf("%d answer(s) to the IPv6 all-nodes query on %s arrived on another interface and were ignored", strays, iface)
	}
	return answers
}

// fromLink keeps the answers to a request sent on one interface that came
// in on that interface, and counts the others. One that arrived elsewhere
// is from a link that was not asked, and taking it would put a device of
// that link among the targets although the rules for which links are
// questioned (see multicastInterfaces) left it alone.
//
// Where an answer arrived is read from the socket, which says so beside
// every answer of any kind of address (echoReply.iface), and from the zone
// of the sender's address, which a link-local address carries; an answer
// either of them places on another interface is a stray. A link-local
// address with no zone is given the interface, and any other address loses
// its zone, which it has no use for.
func fromLink(replies []echoReply, iface string) (answers []echoReply, strays int) {
	for _, reply := range replies {
		if reply.arrivedElsewhere(iface) {
			strays++
			continue
		}
		if reply.from.IsLinkLocalUnicast() {
			reply.from = reply.from.WithZone(iface)
		} else {
			reply.from = reply.from.WithZone("")
		}
		answers = append(answers, reply)
	}
	return answers, strays
}

// arrivedElsewhere reports whether an answer is known to have come in on
// another interface than iface: the socket said so, or the zone of the
// sender's address does. An answer neither places anywhere (a system that
// hands over no interface, and an address with no zone) is not known to be
// a stray, and is kept.
func (r echoReply) arrivedElsewhere(iface string) bool {
	if r.iface != "" && r.iface != iface {
		return true
	}
	zone := r.from.Zone()
	return zone != "" && zone != iface
}

// multicastInterfaces names the interfaces the all-nodes query goes out
// on: each one that has an IPv6 link-local address to send from and that
// carries, as well, a network a sweep may cover without being told to (see
// Network.sweepable). An interface with nothing but a link-local address (a
// peer-to-peer wireless link, for example), or whose only other network is
// one of public addresses (a hosting provider's, say), is queried only when
// the operator named it: nobody should question a link that may not be
// theirs by leaving an argument out.
func (e *Engine) multicastInterfaces() []string {
	linkLocal := make(map[string]bool)
	other := make(map[string]bool)
	var order []string
	for _, n := range e.cfg.Networks {
		if n.Loopback {
			continue
		}
		if !slices.Contains(order, n.Interface) {
			order = append(order, n.Interface)
		}
		switch {
		case n.Prefix.Addr().Is6() && n.Prefix.Addr().IsLinkLocalUnicast():
			linkLocal[n.Interface] = true
		case n.sweepable():
			other[n.Interface] = true
		}
	}
	var interfaces []string
	for _, name := range order {
		if linkLocal[name] && (other[name] || e.cfg.Named) {
			interfaces = append(interfaces, name)
		}
	}
	return interfaces
}

// multicastAnswer reports whether a device answered the all-nodes query,
// and how quickly.
func (e *Engine) multicastAnswer(addr netip.Addr) (time.Duration, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	latency, answered := e.multicast[addr]
	return latency, answered
}
