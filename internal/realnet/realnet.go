// Package realnet keeps the tests off the real network.
//
// RaadMap leaves this machine in a handful of places: a connection of the
// scan, a segment of the half-open scan, an echo request or a datagram of local network discovery, a
// datagram or an HTTP request of the lookup of names, a question to the
// system's resolver, about an address or about a name, and a download of
// the two update commands. Most tests run on a scripted machine whose
// addresses belong to nobody here. A test that handed one of those
// addresses to the real engine would look for it on whatever network the
// tests happen to run on, and a test of an update that forgot its server
// would download from the real one.
//
// So each of those places asks this package first. In a program built for
// use the answer is always yes, at the cost of one comparison. Where the
// guard is on, the answer is yes for a loopback address, for an address of
// one link on the loopback interface, and for the name localhost; for
// anything else the program is stopped with a message that names what was
// about to be reached and how.
//
// The guard is on only where Guard was called. The tests of every package
// that can reach one of those places call it before any test runs, from an
// init function in a test file, and a test of this package reads the source
// of the module and fails for a package that does not. Nothing a released
// program is built from calls Guard, and this package does not import the
// testing package, so none of it is linked into the program.
//
// A panic and not an error, on purpose. The places that ask treat a
// failure as silence: a device that does not answer, a name that does not
// resolve. An error would therefore let a wrongly wired test pass with
// nobody the wiser.
//
// A test that wants another address gives the code under test a scripted
// network or a scripted resolver, which never come here.
package realnet

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
)

// guarded says whether the guard is on. It is set by Guard and never
// cleared.
var guarded atomic.Bool

// Guard switches the guard on for the rest of the life of the program. The
// tests of a package call it from an init function, so it is on before the
// first of them runs:
//
//	func init() { realnet.Guard() }
func Guard() {
	guarded.Store(true)
}

// Guarded reports whether the guard is on.
func Guarded() bool {
	return guarded.Load()
}

// localName is the one host name a test may ask the system's resolver
// about: every system answers it from its own files, with a loopback
// address, and asks no server.
const localName = "localhost"

// rootDot ends a host name written in full ("localhost.").
const rootDot = "."

// Reachable reports whether the real network may be used for addr, with
// the guard on or off: always in a program built for use, where it is off,
// and in a test only for an address that stays on this machine (see local).
func Reachable(guardOn bool, addr netip.Addr) bool {
	return !guardOn || local(addr)
}

// local reports whether what is sent to addr stays on this machine. That is
// so for a loopback address, and for a link-scoped address (a link-local
// one, or a group of one link) on an interface nothing else is attached to:
// the loopback interface, or one a test declared with LeadsNowhere. Such an
// address is written with its interface ("ff02::1%lo0"), and the system
// sends to it on that interface and on no other. An interface named beside
// an address of any other kind decides nothing about where a packet goes,
// so it is not taken into account.
func local(addr netip.Addr) bool {
	addr = addr.Unmap()
	if addr.IsLoopback() {
		return true
	}
	linkScoped := addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast()
	if !linkScoped || addr.Zone() == "" {
		return false
	}
	if deadEnds.holds(addr.Zone()) {
		return true
	}
	iface, err := net.InterfaceByName(addr.Zone())
	return err == nil && iface.Flags&net.FlagLoopback != 0
}

// interfaceSet is a set of interface names that several tests may change
// at once.
type interfaceSet struct {
	mu    sync.Mutex
	names map[string]int
}

// deadEnds are the interfaces tests have declared to lead nowhere, each
// with how many tests declare it now.
var deadEnds interfaceSet

// holds reports whether an interface is in the set.
func (s *interfaceSet) holds(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.names[name] > 0
}

// change adds one declaration of an interface to the set, or takes one away.
func (s *interfaceSet) change(name string, by int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.names == nil {
		s.names = make(map[string]int)
	}
	s.names[name] += by
}

// Test is what LeadsNowhere needs of the test that calls it. A *testing.T
// has both methods; naming them here keeps the testing package out of a
// program built for use.
type Test interface {
	// Helper marks the caller as a helper of the test.
	Helper()
	// Cleanup runs a function when the test ends.
	Cleanup(func())
}

// LeadsNowhere declares, until the test ends, that only this machine is on
// an interface: a dummy interface made for the test, say. A link-scoped
// address on it may then be reached as one on the loopback interface may.
// It is for a test that must send through a real socket on a system whose
// loopback interface cannot carry what it sends, and the test that calls it
// answers for the interface being what it says.
func LeadsNowhere(t Test, iface string) {
	t.Helper()
	deadEnds.change(iface, 1)
	t.Cleanup(func() { deadEnds.change(iface, -1) })
}

// Resolvable reports whether the system's resolver may be asked about a
// host name, with the guard on or off: always in a program built for use,
// where it is off, and in a test only about localhost, in any case of
// letters and with or without its final dot.
func Resolvable(guardOn bool, name string) bool {
	return !guardOn || strings.EqualFold(strings.TrimSuffix(name, rootDot), localName)
}

// MayReach lets the real network be used for addr. It returns at once in a
// program built for use. In a test it returns for an address that stays on
// this machine and stops the program for any other; way says which way out
// was about to be taken, for example "discover: a datagram".
func MayReach(way string, addr netip.Addr) {
	if Reachable(Guarded(), addr) {
		return
	}
	panic(fmt.Sprintf("realnet: a test was about to use the real network for %s (%s). "+
		"Tests may reach loopback addresses only: give the code under test a scripted network or a scripted resolver, "+
		"or keep the run to a loopback address", addr, way))
}

// MayReachText is MayReach for an address held as text, with or without a
// port ("192.0.2.7", "[::1]:80"). Text that is no address at all is
// treated as an address that is not a loopback one: a test may not send
// what it cannot show to be local.
func MayReachText(way, address string) {
	if !Guarded() {
		return
	}
	if addr, ok := parse(address); ok {
		MayReach(way, addr)
		return
	}
	panic(fmt.Sprintf("realnet: a test was about to use the real network for %q (%s), which does not read as an address. "+
		"Tests may reach loopback addresses only", address, way))
}

// parse reads an address written alone or with a port.
func parse(address string) (netip.Addr, bool) {
	if addr, err := netip.ParseAddr(address); err == nil {
		return addr, true
	}
	if peer, err := netip.ParseAddrPort(address); err == nil {
		return peer.Addr(), true
	}
	return netip.Addr{}, false
}

// MayResolve lets the system's resolver be asked about a host name. It
// returns at once in a program built for use. In a test it returns for
// localhost and stops the program for any other name; way says who was
// about to ask, for example "targets: the system's resolver".
func MayResolve(way, name string) {
	if Resolvable(Guarded(), name) {
		return
	}
	panic(fmt.Sprintf("realnet: a test was about to ask the real network about the name %q (%s). "+
		"Tests may resolve localhost only: give the code under test a scripted resolver, "+
		"or name a loopback address", name, way))
}

// MayReachHost lets the real network be used for a host as an address of
// the web names it: an IP address, or a name the system's resolver is asked
// about before the connection is made ("127.0.0.1", "::1", "localhost"). It
// returns at once in a program built for use. In a test it returns for an
// address that stays on this machine and for localhost, and stops the
// program for any other host; way says which way out was about to be
// taken, for example "vuln: a download".
func MayReachHost(way, host string) {
	if !Guarded() {
		return
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		MayReach(way, addr)
		return
	}
	MayResolve(way, host)
}
