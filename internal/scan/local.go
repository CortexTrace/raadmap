package scan

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/cortextrace/raadmap/internal/discover"
	"github.com/cortextrace/raadmap/internal/targets"
)

// This file joins host discovery to the networks this machine is directly
// attached to. A device there must answer address resolution to be spoken
// to at all, so the operating system's neighbour table shows it even when
// it filters every port; internal/discover reads that table and sends the
// echo requests and datagrams that go with it.

// MaxDiscoveryPasses is the most passes local network discovery may be
// asked to make.
const MaxDiscoveryPasses = 10

// LocalFinder finds devices on the networks this machine is attached to.
// The Engine of internal/discover is one; tests supply their own.
type LocalFinder interface {
	// Attached reports whether addr is on such a network.
	Attached(addr netip.Addr) bool
	// Sweep looks for every target of the request and returns one finding
	// for each, in the order given. A finding says whether the sweep could
	// read the neighbour table (discover.Finding.TableUnread): where it
	// could not, a message about what that host gave no answer to must not
	// name the table (see Config.DiscoveryMethodsWithoutTable).
	Sweep(ctx context.Context, req discover.Request) []discover.Finding
	// TableSupported reports whether the finder has a way to read the
	// neighbour table at all. A build for a system it has no reader for
	// has none, and a message about what host discovery tries must not
	// then name the table (see methodsSaid).
	TableSupported() bool
}

// LocalDiscovery configures host discovery on attached networks. The zero
// value leaves it off: hosts are then found by connection alone.
type LocalDiscovery struct {
	// Finder does the finding; nil switches local discovery off.
	Finder LocalFinder
	// Passes is how many times discovery goes over the addresses that have
	// not answered; zero means one.
	Passes int
	// Echo sends each such address an echo request, where the system
	// allows it.
	Echo bool
	// Datagram sends an empty datagram to each address that is sent no
	// echo request, so that the system resolves its hardware address.
	Datagram bool
	// ConnectionPasses makes every second pass one connection attempt to a
	// discovery port in place of the datagram.
	ConnectionPasses bool
	// Names asks each device found what it calls itself, when the finder
	// has a way to. The asking sends more to a device than finding it did,
	// so it is for a run that looks for devices, not one that scans ports.
	Names bool
	// SkipConnections leaves out the connection attempts to every
	// discovery port that otherwise open host discovery, for a run that
	// named the neighbour methods and no other.
	SkipConnections bool
}

// on reports whether local discovery is configured.
func (l LocalDiscovery) on() bool {
	return l.Finder != nil
}

// connects reports whether a sweep under these settings makes a connection
// attempt of its own to one of the discovery ports: connection passes were
// asked for, there is a port to try, and the sweep has a pass to try it on.
// A sweep of one pass sends its echo request or datagram and no more.
func (l LocalDiscovery) connects(discoveryPorts []int) bool {
	return l.ConnectionPasses && len(discoveryPorts) > 0 && discover.ConnectionPasses(l.Passes) > 0
}

// What local discovery tries, in the words of a message.
const (
	saidTable          = "the neighbour table"
	saidEcho           = "an echo request"
	saidDatagram       = "a datagram"
	saidEchoOrDatagram = saidEcho + " or " + saidDatagram
	saidConnectionTo   = "a connection to one of port(s) "
	saidThenSeparator  = ", then "
)

// methodsSaid says in words what local discovery tries under these
// settings, for a message: for example "the neighbour table and an echo
// request". It returns "" when local discovery is off, or has nothing left
// to name.
//
// table says whether the neighbour table is among the methods. It is not
// for a host whose sweep could not read it: the host was then judged by its
// answers alone, and "gave no answer to the neighbour table" would be a
// claim about a table nobody could read. And whatever table says, the table
// is left out when the finder has no way to read one: a run must not
// announce a method its build cannot use.
func (l LocalDiscovery) methodsSaid(discoveryPorts []int, table bool) string {
	if !l.on() {
		return ""
	}
	said := l.sendsSaid()
	if table && l.Finder.TableSupported() {
		said = withTable(said, l.Echo && l.Datagram)
	}
	if !l.SkipConnections || !l.connects(discoveryPorts) {
		return said
	}
	connection := saidConnectionTo + joinPorts(discoveryPorts)
	if said == "" {
		return connection
	}
	return said + saidThenSeparator + connection
}

// sendsSaid names what a pass of local discovery sends an address: an echo
// request, a datagram, either, or "" when it sends neither.
func (l LocalDiscovery) sendsSaid() string {
	switch {
	case l.Echo && l.Datagram:
		return saidEchoOrDatagram
	case l.Echo:
		return saidEcho
	case l.Datagram:
		return saidDatagram
	}
	return ""
}

// withTable puts the neighbour table before what a pass sends. The two are
// joined by "and", or by a comma when what is sent is itself a choice
// ("an echo request or a datagram"), so the sentence stays readable.
func withTable(sends string, choice bool) string {
	switch {
	case sends == "":
		return saidTable
	case choice:
		return saidTable + ", " + sends
	}
	return saidTable + " and " + sends
}

// validate checks the settings against one another.
func (l LocalDiscovery) validate() error {
	switch {
	case l.Passes < 0 || l.Passes > MaxDiscoveryPasses:
		return fmt.Errorf("discovery passes must be between 0 and %d", MaxDiscoveryPasses)
	case !l.on() && l.SkipConnections:
		// The other settings are merely unused without a finder; this one
		// would leave host discovery with no way to find a host at all.
		return fmt.Errorf("host discovery that makes no connection needs a finder for attached networks")
	}
	return nil
}

// sweepLocal runs local discovery over the hosts of a group that are on an
// attached network, and takes in what it finds: a host that answered is
// up, and every host it learned something of carries a neighbour. A host
// that has already answered a connection is sent nothing more.
func (r *run) sweepLocal(group []*hostState) {
	local := r.s.cfg.Local
	if !local.on() || r.ctx.Err() != nil {
		return
	}
	var hosts []*hostState
	var wanted []discover.Target
	for _, h := range group {
		if local.Finder.Attached(h.target.Addr) {
			hosts = append(hosts, h)
			wanted = append(wanted, discover.Target{Addr: h.target.Addr, Answered: h.isUp()})
		}
	}
	if len(wanted) == 0 {
		return
	}
	req := discover.Request{
		Targets:  wanted,
		Passes:   local.Passes,
		Echo:     local.Echo,
		Datagram: local.Datagram,
		Names:    local.Names,
		Wait:     r.s.cfg.ConnectTimeout,
		Pace:     r.s.limiter.wait,
		InFlight: r.s.cfg.Concurrency,
	}
	if local.connects(r.s.cfg.DiscoveryPorts) {
		req.Connect = r.connectOnce
	}
	for i, found := range local.Finder.Sweep(r.ctx, req) {
		if i < len(hosts) {
			r.takeFinding(hosts[i], found)
		}
	}
}

// methodsTried says in words what host discovery tried on one host, for a
// message about a host that gave no answer. It names the neighbour table
// unless the sweep that looked for this host could not read it.
func (r *run) methodsTried(h *hostState) string {
	if h.sweptWithoutTable() {
		return r.s.cfg.DiscoveryMethodsWithoutTable()
	}
	return r.s.cfg.DiscoveryMethods()
}

// connectOnce makes the one connection attempt of a connection pass: to
// the discovery ports in turn, a different one each such pass. The device
// answered if it accepted the connection or refused it.
func (r *run) connectOnce(ctx context.Context, addr netip.Addr, pass int) (time.Duration, bool) {
	ports := r.s.cfg.DiscoveryPorts
	port := ports[(pass/2-1+len(ports))%len(ports)]
	out := r.s.connect(ctx, job{target: targets.Target{Addr: addr}, port: port, index: notListed, discovery: true})
	if out.conn != nil {
		_ = out.conn.Close()
	}
	return out.latency, out.fromHost()
}

// takeFinding records what local discovery learned of a host. The first
// answer of any kind makes the host up, which is reported and, when asked
// for, starts its reverse lookup.
func (r *run) takeFinding(h *hostState, found discover.Finding) {
	if found.Neighbour != nil {
		h.setNeighbour(found.Neighbour)
	}
	if found.TableUnread {
		h.setSweptWithoutTable()
	}
	if !found.Up || !h.found(found.Latency) {
		return
	}
	how := "local network discovery"
	if found.Neighbour != nil && len(found.Neighbour.Methods) > 0 {
		how = strings.Join(found.Neighbour.Methods, ", ")
	}
	r.s.logf(LogInfo, "Host %s is up: found by %s", h.ip, how)
	if r.s.cfg.Reverse == ReverseUp {
		r.reverse.request(h)
	}
}
