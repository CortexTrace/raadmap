// Package ifaces lists the network interfaces of this machine and its
// routes, for --iflist. It reads what the operating system keeps and sends
// nothing.
//
// The interfaces come from the Go standard library, which asks every
// system the same way. The routes are read as each system offers them to a
// program without privileges: the routing information base of macOS and
// the BSDs (route(4)), the route netlink socket of Linux (rtnetlink(7)),
// and the forwarding table of Windows (GetIpForwardTable2). On any other
// system the interfaces are listed and the routes are said to be
// unavailable.
package ifaces

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/cortextrace/raadmap/internal/colour"
	"github.com/cortextrace/raadmap/internal/terminal"
)

// Interface is one network interface of this machine.
type Interface struct {
	// Name is the interface as the system names it ("en0", "eth0", "lo").
	Name string
	// Index is the number the system gives it.
	Index int
	// Up reports that the interface is switched on, and Loopback that it
	// is the machine's own loopback interface.
	Up       bool
	Loopback bool
	// MTU is the largest packet it carries, in bytes.
	MTU int
	// HardwareAddress is its link-layer address in lower case with colons,
	// or "" when it has none (a loopback interface, a tunnel).
	HardwareAddress string
	// Addresses are the addresses it holds, each with the length of its
	// network's prefix.
	Addresses []netip.Prefix
}

// Route is one entry of the machine's routing table.
type Route struct {
	// Destination is the block of addresses the route leads to; the block
	// of every address (0.0.0.0/0 or ::/0) is the default route.
	Destination netip.Prefix
	// Gateway is the router packets are handed to. It is the zero Addr for
	// a destination on a network the interface is attached to, which is
	// reached without a router.
	Gateway netip.Addr
	// Interface is the name of the interface packets leave by.
	Interface string
	// Metric is the cost the system puts on the route, where it states
	// one; a lower cost is preferred. HasMetric is false where it does
	// not.
	Metric    int
	HasMetric bool
}

// ErrRoutesUnavailable is returned by Routes on a system whose routing
// table this build of RaadMap cannot read.
var ErrRoutesUnavailable = errors.New("this build of RaadMap cannot read the routing table of this system")

// Interfaces lists the interfaces of this machine, in the system's order.
func Interfaces() ([]Interface, error) {
	system, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]Interface, 0, len(system))
	for _, iface := range system {
		entry := Interface{
			Name: iface.Name, Index: iface.Index, MTU: iface.MTU,
			Up:              iface.Flags&net.FlagUp != 0,
			Loopback:        iface.Flags&net.FlagLoopback != 0,
			HardwareAddress: iface.HardwareAddr.String(),
		}
		// An interface whose addresses cannot be read is still listed,
		// with none: the list is of interfaces first.
		addrs, _ := iface.Addrs()
		for _, addr := range addrs {
			if prefix, ok := prefixOf(addr); ok {
				entry.Addresses = append(entry.Addresses, prefix)
			}
		}
		out = append(out, entry)
	}
	return out, nil
}

// prefixOf reads an address of an interface as the standard library gives
// it: an address with the mask of its network.
func prefixOf(addr net.Addr) (netip.Prefix, bool) {
	network, ok := addr.(*net.IPNet)
	if !ok {
		return netip.Prefix{}, false
	}
	ip, ok := netip.AddrFromSlice(network.IP)
	if !ok {
		return netip.Prefix{}, false
	}
	ones, _ := network.Mask.Size()
	return netip.PrefixFrom(ip.Unmap(), ones), true
}

// Routes lists the routes of this machine: IPv4 first, then IPv6, each
// family from the widest destination to the narrowest, so the default
// route of a family opens it.
func Routes() ([]Route, error) {
	routes, err := systemRoutes()
	if err != nil {
		return nil, err
	}
	slices.SortStableFunc(routes, compareRoutes)
	return routes, nil
}

// compareRoutes orders routes as Routes describes.
func compareRoutes(a, b Route) int {
	switch {
	case a.Destination.Addr().Is4() != b.Destination.Addr().Is4():
		if a.Destination.Addr().Is4() {
			return -1
		}
		return 1
	case a.Destination.Bits() != b.Destination.Bits():
		return a.Destination.Bits() - b.Destination.Bits()
	}
	return a.Destination.Addr().Compare(b.Destination.Addr())
}

// Words of the listing.
const (
	stateUp   = "up"
	stateDown = "down"
	// none stands in a column that has nothing to say.
	none = "-"
	// onLink stands for the gateway of a destination that needs no router.
	onLink = "on link"
	// tablePadding is the number of spaces between two columns.
	tablePadding = 2
)

// Write prints the interfaces and the routes as two tables. routesErr is
// why the routes could not be read, when they could not: the listing then
// says so in their place. Every line is made safe for a terminal, because
// the name of an interface is whatever the system or a driver made it. The
// title of each table and the row that names its columns are in the colour
// of a label where paint is on.
func Write(w io.Writer, paint colour.Palette, interfaces []Interface, routes []Route, routesErr error) {
	terminal.WriteStyled(w, paint, colour.Label, fmt.Sprintf("Interfaces of this machine (%d):", len(interfaces)))
	rows := [][]string{{"NAME", "STATE", "MTU", "HARDWARE ADDRESS", "ADDRESSES"}}
	for _, iface := range interfaces {
		rows = append(rows, []string{iface.Name, stateOf(iface), mtuText(iface.MTU), orNone(iface.HardwareAddress), addressesOf(iface)})
	}
	writeTable(w, paint, rows)
	terminal.WriteLines(w, "")
	if routesErr != nil {
		terminal.WriteLines(w, fmt.Sprintf("Routes: not listed (%v).", routesErr))
		return
	}
	terminal.WriteStyled(w, paint, colour.Label, fmt.Sprintf("Routes of this machine (%d):", len(routes)))
	rows = [][]string{{"DESTINATION", "GATEWAY", "INTERFACE", "METRIC"}}
	for _, route := range routes {
		rows = append(rows, []string{route.Destination.String(), gatewayOf(route), orNone(route.Interface), metricOf(route)})
	}
	writeTable(w, paint, rows)
}

// writeTable writes rows as a table whose columns line up, the first row,
// which names the columns, in the colour of a label as the scan's tables
// name theirs. Every line leaves through the writer of the screen, which
// makes each one safe for a terminal.
func writeTable(w io.Writer, paint colour.Palette, rows [][]string) {
	var aligned bytes.Buffer
	table := tabwriter.NewWriter(&aligned, 0, 0, tablePadding, ' ', 0)
	for _, row := range rows {
		fmt.Fprintln(table, strings.Join(row, "\t"))
	}
	_ = table.Flush()
	for i, line := range strings.Split(strings.TrimSuffix(aligned.String(), "\n"), "\n") {
		if i == 0 {
			terminal.WriteStyled(w, paint, colour.Label, line)
			continue
		}
		terminal.WriteLines(w, line)
	}
}

// stateOf says whether an interface is switched on, and marks the loopback
// interface.
func stateOf(iface Interface) string {
	state := stateDown
	if iface.Up {
		state = stateUp
	}
	if iface.Loopback {
		state += ", loopback"
	}
	return state
}

// addressesOf lists the addresses of an interface.
func addressesOf(iface Interface) string {
	if len(iface.Addresses) == 0 {
		return none
	}
	words := make([]string, len(iface.Addresses))
	for i, prefix := range iface.Addresses {
		words[i] = prefix.String()
	}
	return strings.Join(words, ", ")
}

// gatewayOf names the router of a route, or says that it needs none.
func gatewayOf(route Route) string {
	if !route.Gateway.IsValid() {
		return onLink
	}
	return route.Gateway.String()
}

// metricOf writes the cost of a route, where the system states one.
func metricOf(route Route) string {
	if !route.HasMetric {
		return none
	}
	return fmt.Sprint(route.Metric)
}

// orNone returns text, or the mark of an empty column.
func orNone(text string) string {
	if text == "" {
		return none
	}
	return text
}

// mtuText writes an interface's MTU. Windows reports its loopback interface's
// MTU as the all-ones value, which reads as -1: that interface has no limit
// to state, so it is written like a missing value rather than as a negative
// size.
func mtuText(mtu int) string {
	if mtu <= 0 {
		return orNone("")
	}
	return strconv.Itoa(mtu)
}
