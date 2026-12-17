package scan

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/internal/discover"
	"github.com/cortextrace/raadmap/internal/output"
)

// fakeFinder is local network discovery that exists only in memory. Like
// the in-memory network it sends nothing anywhere.
type fakeFinder struct {
	// attached is the network this machine is taken to be on.
	attached netip.Prefix
	// neighbours are the devices the finder knows of: each answers the
	// sweep with the finding listed for it.
	neighbours map[string]discover.Finding

	// withoutTable lists the addresses whose sweep could not read the
	// neighbour table: the finding of each says so.
	withoutTable []string
	// noTableReader makes this the finder of a build that has no reader
	// for the neighbour table of its system.
	noTableReader bool

	mu sync.Mutex
	// requests are the sweeps asked for, in order.
	requests []discover.Request
}

// newFakeFinder returns a finder for a machine attached to 192.0.2.0/24.
func newFakeFinder(neighbours map[string]discover.Finding) *fakeFinder {
	return &fakeFinder{attached: netip.MustParsePrefix("192.0.2.0/24"), neighbours: neighbours}
}

// Attached implements LocalFinder.
func (f *fakeFinder) Attached(addr netip.Addr) bool {
	return f.attached.Contains(addr)
}

// Sweep implements LocalFinder. A target that had already answered a
// connection is reported as up, as the real finder does.
func (f *fakeFinder) Sweep(_ context.Context, req discover.Request) []discover.Finding {
	f.mu.Lock()
	f.requests = append(f.requests, req)
	f.mu.Unlock()
	findings := make([]discover.Finding, len(req.Targets))
	for i, target := range req.Targets {
		found := f.neighbours[target.Addr.String()]
		found.Addr = target.Addr
		found.Up = found.Up || target.Answered
		found.TableUnread = slices.Contains(f.withoutTable, target.Addr.String())
		findings[i] = found
	}
	return findings
}

// TableSupported implements LocalFinder.
func (f *fakeFinder) TableSupported() bool {
	return !f.noTableReader
}

// asked returns the addresses of every target of every sweep, and whether
// each had answered a connection by then.
func (f *fakeFinder) asked() map[string]bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make(map[string]bool)
	for _, req := range f.requests {
		for _, target := range req.Targets {
			out[target.Addr.String()] = target.Answered
		}
	}
	return out
}

// device is a finding for a device that answered address resolution.
func device(hardware string, methods ...string) discover.Finding {
	return discover.Finding{Up: true, Neighbour: &output.Neighbour{
		HardwareAddress: hardware, AddressKind: output.AddressUniversal, Interface: "en0", Methods: methods,
	}}
}

// TestAHostThatFiltersEveryPortIsScannedWhenItsNeighbourEntryShowsIt is
// what local discovery is for: no discovery port answers, the neighbour
// table shows the device, and so it is up and its ports are scanned.
func TestAHostThatFiltersEveryPortIsScannedWhenItsNeighbourEntryShowsIt(t *testing.T) {
	network := newFakeNet(func(string, int, int) fakeAnswer { return fakeSilent })
	finder := newFakeFinder(map[string]discover.Finding{hostA: device("00:00:5e:00:53:01", output.MethodNeighbourTable)})
	portList := portRange(8000, 8009)
	got := scanFake(t, context.Background(), network, Config{Discover: true, Local: LocalDiscovery{Finder: finder, Echo: true}},
		[]string{hostA, hostB}, portList)

	a, b := got.host(t, hostA), got.host(t, hostB)
	if !a.Up || a.Filtered != len(portList) {
		t.Errorf("host A = %+v, want up with every port filtered", a)
	}
	if a.Neighbour == nil || a.Neighbour.HardwareAddress != "00:00:5e:00:53:01" || a.LatencyMS != 0 {
		t.Errorf("host A's neighbour = %+v, latency %v", a.Neighbour, a.LatencyMS)
	}
	if b.Up || b.Neighbour != nil || network.attemptsOnHost(hostB) != len(DefaultDiscoveryPorts()) {
		t.Errorf("host B = %+v after %d attempts, want down and unscanned", b, network.attemptsOnHost(hostB))
	}
	if !slices.ContainsFunc(got.logs, func(format string) bool { return strings.Contains(format, "is up: found by") }) {
		t.Errorf("no message says the host was found: %q", got.logs)
	}
	req := finder.requests[0]
	if !req.Echo || req.Datagram || req.Connect != nil || req.Wait != fakeTimeout || req.Pace == nil || req.InFlight == 0 {
		t.Errorf("the sweep asked for = %+v", req)
	}
}

// TestLocalDiscoveryFollowsTheConnectionAttempts checks the order of the
// default: connections first, then the finder is told which hosts have
// already answered, and only hosts on the attached network are asked about.
func TestLocalDiscoveryFollowsTheConnectionAttempts(t *testing.T) {
	const elsewhere = "198.51.100.9"
	network := newFakeNet(func(host string, port, _ int) fakeAnswer {
		if host == hostA && port == discoverySSH {
			return fakeRefused
		}
		return fakeSilent
	})
	finder := newFakeFinder(map[string]discover.Finding{hostA: device("00:00:5e:00:53:01", output.MethodConnection, output.MethodNeighbourTable)})
	got := scanFake(t, context.Background(), network, Config{Discover: true, DiscoveryOnly: true, Local: LocalDiscovery{Finder: finder}},
		[]string{hostA, hostB, elsewhere}, nil)
	asked := finder.asked()
	if answered, was := asked[hostA]; !was || !answered {
		t.Errorf("the finder was not told that host A had answered a connection: %v", asked)
	}
	if answered, was := asked[hostB]; !was || answered {
		t.Errorf("host B, silent, should be asked about as not yet answered: %v", asked)
	}
	if _, was := asked[elsewhere]; was {
		t.Error("the finder was asked about a host that is not on an attached network")
	}
	if a := got.host(t, hostA); !a.Up || a.Neighbour == nil || a.LatencyMS <= 0 {
		t.Errorf("host A = %+v: the hardware address is added to a host found by connection", a)
	}
	if got.host(t, elsewhere).Up || got.host(t, hostB).Up {
		t.Error("a silent host was taken to be up")
	}
}

// TestNamedNeighbourMethodsLeaveTheConnectionsOut covers a run that named
// the neighbour methods and no other: discovery makes no connection of its
// own, and runs however few ports are scanned.
func TestNamedNeighbourMethodsLeaveTheConnectionsOut(t *testing.T) {
	network := newFakeNet(func(_ string, port, _ int) fakeAnswer {
		if port == 8000 {
			return fakeOpen
		}
		return fakeSilent
	})
	finder := newFakeFinder(map[string]discover.Finding{hostA: device("00:00:5e:00:53:01", output.MethodDatagram, output.MethodNeighbourTable)})
	local := LocalDiscovery{Finder: finder, Datagram: true, Passes: 2, SkipConnections: true}
	got := scanFake(t, context.Background(), network, Config{Discover: true, Local: local}, []string{hostA, hostB}, []int{8000})
	for _, port := range DefaultDiscoveryPorts() {
		if n := network.attemptsOn(hostA, port) + network.attemptsOn(hostB, port); n != 0 {
			t.Errorf("discovery port %d was tried %d times; the run named the neighbour methods alone", port, n)
		}
	}
	if a := got.host(t, hostA); !a.Up || a.Open != 1 {
		t.Errorf("host A = %+v, want up with its port scanned", a)
	}
	if network.attemptsOnHost(hostB) != 0 || got.host(t, hostB).Up {
		t.Error("a host the neighbour methods did not find was scanned")
	}
	if req := finder.requests[0]; req.Passes != 2 || !req.Datagram || req.Echo || req.Names {
		t.Errorf("the sweep asked for = %+v", req)
	}
}

// TestTheSweepIsAskedForNamesOnlyWhenTheRunIs checks that the setting
// reaches the finder as given, and is off unless set.
func TestTheSweepIsAskedForNamesOnlyWhenTheRunIs(t *testing.T) {
	for _, names := range []bool{false, true} {
		finder := newFakeFinder(nil)
		cfg := Config{Discover: true, DiscoveryOnly: true, Local: LocalDiscovery{Finder: finder, Echo: true, Names: names}}
		scanFake(t, context.Background(), newFakeNet(func(string, int, int) fakeAnswer { return fakeSilent }), cfg, []string{hostA}, nil)
		if len(finder.requests) != 1 || finder.requests[0].Names != names {
			t.Errorf("with Names %v the sweeps asked for were %+v", names, finder.requests)
		}
	}
}

// TestConnectionPassesTryOneDiscoveryPortEach checks the connection attempt
// the scan lends to local discovery: one port a pass, the discovery ports
// in turn, and an answer whether the port accepts or refuses.
func TestConnectionPassesTryOneDiscoveryPortEach(t *testing.T) {
	network := newFakeNet(func(_ string, port, _ int) fakeAnswer {
		switch port {
		case discoverySSH:
			return fakeRefused
		case discoveryHTTP:
			return fakeOpen
		}
		return fakeSilent
	})
	var connect discover.ConnectFunc
	finder := newFakeFinder(nil)
	local := LocalDiscovery{Finder: finder, Datagram: true, Passes: 2, ConnectionPasses: true, SkipConnections: true}
	scanFake(t, context.Background(), network, Config{Discover: true, DiscoveryOnly: true, Local: local}, []string{hostA}, nil)
	if connect = finder.requests[0].Connect; connect == nil {
		t.Fatal("the sweep was offered no way to connect")
	}
	addr := netip.MustParseAddr(hostA)
	for pass, want := range map[int]struct {
		port     int
		answered bool
	}{2: {discoverySSH, true}, 4: {discoveryHTTP, true}, 6: {discoveryHTTPS, false}, 8: {discoverySMB, false}, 10: {discoverySSH, true}} {
		before := network.attemptsOn(hostA, want.port)
		latency, answered := connect(context.Background(), addr, pass)
		if answered != want.answered || network.attemptsOn(hostA, want.port) != before+1 {
			t.Errorf("pass %d: answered = %v after %d attempt(s) on port %d, want %v after one", pass, answered,
				network.attemptsOn(hostA, want.port)-before, want.port, want.answered)
		}
		if answered && latency < 0 {
			t.Errorf("pass %d: latency = %s", pass, latency)
		}
	}
	if network.attemptsOnHost(hostA) != 5 {
		t.Errorf("%d attempts in all, want the five asked for here and none from discovery itself", network.attemptsOnHost(hostA))
	}
}

// TestAOnePassDiscoveryIsOfferedNoConnection checks the discovery of one
// pass: its sweep sends an echo request or a datagram and has no second
// pass to connect on, so it is offered no way to connect, and the message
// that says what discovery tried names no connection either.
func TestAOnePassDiscoveryIsOfferedNoConnection(t *testing.T) {
	network := newFakeNet(func(string, int, int) fakeAnswer { return fakeSilent })
	for _, passes := range []int{0, 1} {
		finder := newFakeFinder(nil)
		local := LocalDiscovery{Finder: finder, Datagram: true, Passes: passes, ConnectionPasses: true, SkipConnections: true}
		cfg := Config{Discover: true, DiscoveryOnly: true, Local: local}
		scanFake(t, context.Background(), network, cfg, []string{hostA}, nil)
		if finder.requests[0].Connect != nil {
			t.Errorf("%d pass(es): the sweep was offered a way to connect, and has no pass to use it on", passes)
		}
		if said := cfg.DiscoveryMethods(); strings.Contains(said, "connection") {
			t.Errorf("%d pass(es): discovery is said to try %q, and makes no connection", passes, said)
		}
	}
	if network.attemptsOnHost(hostA) != 0 {
		t.Errorf("%d connection attempt(s) were made by discoveries of one pass", network.attemptsOnHost(hostA))
	}
}

// TestADeviceHeldFromEarlierIsReportedButNotScanned checks the entry the
// system remembers: the host carries what is known of the device, and stays
// down.
func TestADeviceHeldFromEarlierIsReportedButNotScanned(t *testing.T) {
	network := newFakeNet(func(string, int, int) fakeAnswer { return fakeSilent })
	held := discover.Finding{Neighbour: &output.Neighbour{HardwareAddress: "00:00:5e:00:53:04", Interface: "en0", Methods: []string{output.MethodNeighbourCache}}}
	finder := newFakeFinder(map[string]discover.Finding{hostA: held})
	got := scanFake(t, context.Background(), network, Config{Discover: true, Local: LocalDiscovery{Finder: finder}}, []string{hostA}, portRange(8000, 8009))
	a := got.host(t, hostA)
	if a.Up || a.Open+a.Closed+a.Filtered != 0 {
		t.Errorf("host = %+v, want down and unscanned", a)
	}
	if a.Neighbour == nil || !slices.Equal(a.Neighbour.Methods, []string{output.MethodNeighbourCache}) {
		t.Errorf("neighbour = %+v", a.Neighbour)
	}
}

// TestTheNeighbourTableIsReadAfterAScanThatSkippedDiscovery covers a scan
// of so few ports that discovery is left out: the scan's own connections
// made the system resolve each host, and what it learned is read at the
// end.
func TestTheNeighbourTableIsReadAfterAScanThatSkippedDiscovery(t *testing.T) {
	network := newFakeNet(func(string, int, int) fakeAnswer { return fakeSilent })
	finder := newFakeFinder(map[string]discover.Finding{hostA: device("00:00:5e:00:53:01", output.MethodNeighbourTable)})
	cfg := Config{Discover: true, Local: LocalDiscovery{Finder: finder}}
	if cfg.Discovers(1) {
		t.Fatal("a one-port scan should need no discovery pass")
	}
	got := scanFake(t, context.Background(), network, cfg, []string{hostA, hostB}, []int{8000})
	if a := got.host(t, hostA); !a.Up || a.Filtered != 1 || a.Neighbour == nil {
		t.Errorf("host A = %+v with %+v, want up, its port filtered and its hardware address known", a, a.Neighbour)
	}
	if b := got.host(t, hostB); b.Up || b.Filtered != 1 {
		t.Errorf("host B = %+v, want scanned and silent", b)
	}
	if len(finder.requests) != 1 {
		t.Errorf("%d sweeps, want one after the scan", len(finder.requests))
	}
}

func TestWithoutAFinderDiscoveryIsByConnectionAlone(t *testing.T) {
	network := newFakeNet(func(string, int, int) fakeAnswer { return fakeSilent })
	got := scanFake(t, context.Background(), network, Config{Discover: true}, []string{hostA}, portRange(8000, 8009))
	if a := got.host(t, hostA); a.Up || a.Neighbour != nil {
		t.Errorf("host = %+v", a)
	}
}

func TestLocalDiscoveryIsValidated(t *testing.T) {
	base := Config{Rate: 10, Concurrency: 1, ConnectTimeout: time.Second, ProbeTimeout: time.Second, Discover: true}
	for name, local := range map[string]LocalDiscovery{
		"connections left out with nothing to find hosts": {SkipConnections: true, Datagram: true},
		"a negative number of passes":                     {Finder: newFakeFinder(nil), Passes: -1},
		"too many passes":                                 {Finder: newFakeFinder(nil), Passes: MaxDiscoveryPasses + 1},
	} {
		cfg := base
		cfg.Local = local
		if cfg.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A plan is made before its finder is: the settings alone are no error.
	cfg := base
	cfg.Local = LocalDiscovery{Echo: true, Passes: 1}
	if err := cfg.Validate(); err != nil {
		t.Errorf("settings waiting for their finder were refused: %v", err)
	}
	cfg.Local = LocalDiscovery{Finder: newFakeFinder(nil), Passes: MaxDiscoveryPasses, Echo: true, Datagram: true, SkipConnections: true, ConnectionPasses: true}
	if err := cfg.Validate(); err != nil {
		t.Errorf("a complete configuration was refused: %v", err)
	}
}

func TestDiscoversAlwaysRunsWhenNoConnectionIsMade(t *testing.T) {
	cfg := Config{Discover: true, Local: LocalDiscovery{Finder: newFakeFinder(nil), SkipConnections: true}}
	if !cfg.Discovers(1) {
		t.Error("discovery by the neighbour methods alone must run however few ports are scanned")
	}
	cfg.Discover = false
	if cfg.Discovers(1000) {
		t.Error("discovery that was skipped still ran")
	}
}

func TestDiscoveryMethodsAreSaidInWords(t *testing.T) {
	finder := newFakeFinder(nil)
	cases := []struct {
		cfg  Config
		want string
	}{
		{Config{}, "a connection to port(s) 22, 80, 443, 445"},
		{Config{DiscoveryPorts: []int{3389, 22}}, "a connection to port(s) 22, 3389"},
		{Config{Local: LocalDiscovery{Finder: finder, Echo: true}},
			"a connection to port(s) 22, 80, 443, 445; the neighbour table and an echo request, on attached networks"},
		{Config{Local: LocalDiscovery{Finder: finder, Datagram: true, SkipConnections: true}},
			"the neighbour table and a datagram, on attached networks"},
		{Config{DiscoveryPorts: []int{80}, Local: LocalDiscovery{Finder: finder, Echo: true, Datagram: true, SkipConnections: true, ConnectionPasses: true, Passes: 2}},
			"the neighbour table, an echo request or a datagram, then a connection to one of port(s) 80, on attached networks"},
		// The ports of a plan are unset until the scan is made, and mean
		// the default ones.
		{Config{Local: LocalDiscovery{Finder: finder, Datagram: true, SkipConnections: true, ConnectionPasses: true, Passes: 3}},
			"the neighbour table and a datagram, then a connection to one of port(s) 22, 80, 443, 445, on attached networks"},
		// A discovery of one pass sends its echo request or datagram and
		// makes no connection, so its message names none.
		{Config{DiscoveryPorts: []int{80}, Local: LocalDiscovery{Finder: finder, Echo: true, Datagram: true, SkipConnections: true, ConnectionPasses: true, Passes: 1}},
			"the neighbour table, an echo request or a datagram, on attached networks"},
		{Config{DiscoveryPorts: []int{80}, Local: LocalDiscovery{Finder: finder, Echo: true, Datagram: true, SkipConnections: true, ConnectionPasses: true}},
			"the neighbour table, an echo request or a datagram, on attached networks"},
		// Nor does a discovery that has no port to try.
		{Config{DiscoveryPorts: []int{}, Local: LocalDiscovery{Finder: finder, Datagram: true, SkipConnections: true, ConnectionPasses: true, Passes: 2}},
			"the neighbour table and a datagram, on attached networks"},
		// Methods by packet come after the connections; the echo request
		// of RaadMap's own making goes only where local discovery sends
		// none, so it is named after it.
		{Config{SkipPortDiscovery: true, Probes: []Probe{{Kind: ProbeACK}, {Kind: ProbeEcho}}, Local: LocalDiscovery{Finder: finder, Echo: true}},
			"an ACK to port(s) 80; the neighbour table and an echo request, on attached networks; an echo request, elsewhere"},
		{Config{Probes: []Probe{{Kind: ProbeUDP, Ports: []int{53, 161}}, {Kind: ProbeEcho}}},
			"a SYN to port(s) 22, 80, 443, 445; a UDP datagram to port(s) 53, 161; an echo request"},
	}
	// connectionFirst and synFirst are how the methods begin when host
	// discovery opens with an attempt on every discovery port: a
	// connection, or a SYN in a run that sends packets of its own.
	const connectionFirst, synFirst = "a connection to port(s) ", "a SYN to port(s) "
	for _, c := range cases {
		if got := c.cfg.DiscoveryMethods(); got != c.want {
			t.Errorf("DiscoveryMethods() = %q, want %q", got, c.want)
		}
		// Whoever asks whether discovery connects is told what the
		// methods say: yes exactly when they open with the connections.
		if got, want := c.cfg.DiscoveryConnects(), strings.HasPrefix(c.want, connectionFirst) || strings.HasPrefix(c.want, synFirst); got != want {
			t.Errorf("DiscoveryConnects() = %v for a discovery that tries %q, want %v", got, c.want, want)
		}
	}
}

// TestDiscoveryMethodsWithoutTheTable covers the messages about a host
// whose sweep could not read the neighbour table. The host was judged by
// its answers alone, so the table is not among the things it "gave no
// answer to": saying so would be a claim about a table nobody could read.
// Everything else the run tried is still named, and reads as a sentence
// with the table gone.
func TestDiscoveryMethodsWithoutTheTable(t *testing.T) {
	finder := newFakeFinder(nil)
	cases := []struct {
		local LocalDiscovery
		ports []int
		want  string
	}{
		{LocalDiscovery{Echo: true}, nil,
			"a connection to port(s) 22, 80, 443, 445; an echo request, on attached networks"},
		{LocalDiscovery{Datagram: true, SkipConnections: true}, nil,
			"a datagram, on attached networks"},
		{LocalDiscovery{Echo: true, Datagram: true, SkipConnections: true, ConnectionPasses: true, Passes: 2}, []int{80},
			"an echo request or a datagram, then a connection to one of port(s) 80, on attached networks"},
		// With nothing sent, the connection of the second pass is all
		// that is left to name.
		{LocalDiscovery{SkipConnections: true, ConnectionPasses: true, Passes: 2}, []int{80},
			"a connection to one of port(s) 80, on attached networks"},
		// A discovery that only read the table tried nothing on attached
		// networks when the table could not be read.
		{LocalDiscovery{}, []int{80}, "a connection to port(s) 80"},
		// And one that made no connection either has no method left to
		// name. Its messages must still be sentences.
		{LocalDiscovery{SkipConnections: true}, []int{80}, "host discovery"},
	}
	for _, c := range cases {
		c.local.Finder = finder
		cfg := Config{DiscoveryPorts: c.ports, Local: c.local}
		if got := cfg.DiscoveryMethodsWithoutTable(); got != c.want {
			t.Errorf("DiscoveryMethodsWithoutTable() of %+v = %q, want %q", c.local, got, c.want)
		}
		if got := cfg.DiscoveryMethodsWithoutTable(); strings.Contains(got, "neighbour table") {
			t.Errorf("DiscoveryMethodsWithoutTable() = %q names the table", got)
		}
	}

	// The same settings name the table for a host whose sweep read it.
	readable := Config{Local: LocalDiscovery{Finder: finder, Echo: true}}
	if got, want := readable.DiscoveryMethods(), "a connection to port(s) 22, 80, 443, 445; the neighbour table and an echo request, on attached networks"; got != want {
		t.Errorf("DiscoveryMethods() = %q, want %q", got, want)
	}
}

// TestABuildWithNoTableReaderNeverNamesTheTable covers a system RaadMap
// has no neighbour table reader for. The message at the start of a run says
// what host discovery is about to try, and on such a build it cannot try
// the table: naming it would announce a method the build cannot use. So
// the table is left out of every message there, before any reading has
// been tried and failed, and what is left still reads as a sentence.
func TestABuildWithNoTableReaderNeverNamesTheTable(t *testing.T) {
	without := newFakeFinder(nil)
	without.noTableReader = true
	cases := []struct {
		local LocalDiscovery
		ports []int
		want  string
	}{
		{LocalDiscovery{Echo: true}, nil,
			"a connection to port(s) 22, 80, 443, 445; an echo request, on attached networks"},
		{LocalDiscovery{Echo: true, Datagram: true, SkipConnections: true, ConnectionPasses: true, Passes: 2}, []int{80},
			"an echo request or a datagram, then a connection to one of port(s) 80, on attached networks"},
		{LocalDiscovery{}, []int{80}, "a connection to port(s) 80"},
	}
	for _, c := range cases {
		c.local.Finder = without
		cfg := Config{DiscoveryPorts: c.ports, Local: c.local}
		if got := cfg.DiscoveryMethods(); got != c.want {
			t.Errorf("on a build with no table reader, DiscoveryMethods() of %+v = %q, want %q", c.local, got, c.want)
		}
		if got, same := cfg.DiscoveryMethods(), cfg.DiscoveryMethodsWithoutTable(); got != same {
			t.Errorf("on a build with no table reader the two must say the same: %q and %q", got, same)
		}
	}

	// The same settings name the table on a build that can read it: the
	// difference above is the build's, not the settings'.
	with := Config{Local: LocalDiscovery{Finder: newFakeFinder(nil), Echo: true}}
	if got, want := with.DiscoveryMethods(), "a connection to port(s) 22, 80, 443, 445; the neighbour table and an echo request, on attached networks"; got != want {
		t.Errorf("on a build that reads the table, DiscoveryMethods() = %q, want %q", got, want)
	}
}

// Messages about the two hosts of TestTheTableIsNamedForAHostWhoseSweepReadIt.
const (
	downWithTable    = "is down: no answer to the neighbour table and an echo request, on attached networks"
	downWithoutTable = "is down: no answer to an echo request, on attached networks"
)

// TestTheTableIsNamedForAHostWhoseSweepReadIt scans two hosts that give no
// answer, each in a sweep of its own. One sweep could not read the
// neighbour table and the other could, in either order.
//
// What a host gave no answer to is a fact of the sweep that looked for it.
// The host of the sweep that read the table gave no answer to the table,
// and is said to. The other was judged by its answers alone, and the table
// is left out for it. A failed reading must not take the table out of the
// messages for the rest of the run, nor a reading that succeeded put it
// back for a host that went without.
func TestTheTableIsNamedForAHostWhoseSweepReadIt(t *testing.T) {
	network := newFakeNet(func(string, int, int) fakeAnswer { return fakeSilent })
	for _, without := range []string{hostA, hostB} {
		finder := newFakeFinder(nil)
		finder.withoutTable = []string{without}
		cfg := Config{Discover: true, HostGroup: 1, Local: LocalDiscovery{Finder: finder, Echo: true, SkipConnections: true}}
		got := scanFake(t, context.Background(), network, cfg, []string{hostA, hostB}, portRange(8000, 8009))
		if len(finder.requests) != 2 {
			t.Fatalf("the finder was asked for %d sweep(s); this test needs one for each host", len(finder.requests))
		}
		for _, host := range []string{hostA, hostB} {
			want := "Host " + host + " " + downWithTable
			if host == without {
				want = "Host " + host + " " + downWithoutTable
			}
			if !slices.Contains(got.messages, want) {
				t.Errorf("with %s swept without the table, the messages lack %q:\n%q", without, want, got.messages)
			}
		}
		if count := got.scanner.DownWithoutTable(); count != 1 {
			t.Errorf("with %s swept without the table, DownWithoutTable() = %d, want 1", without, count)
		}
	}
}

// TestPaceTakesItsTurnInTheScansRateLimit checks the pace a caller is given
// for what it sends before the scan runs: each wait takes one slot of the
// scan's own limiter, and a caller that has stopped is told so.
func TestPaceTakesItsTurnInTheScansRateLimit(t *testing.T) {
	const perSecond = 20
	s, err := New(Config{Rate: perSecond, MinRate: perSecond, Concurrency: 1, ConnectTimeout: time.Second, ProbeTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	for range 3 {
		if err := s.Pace(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	// Three slots at twenty a second are a tenth of a second apart from
	// first to last; a pace that waited for nothing would take no time.
	if spent, least := time.Since(started), 2*time.Second/perSecond-timerSlack; spent < least {
		t.Errorf("three waits took %s, want at least %s: the pace did not use the rate limit", spent, least)
	}
	stopped, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.Pace(stopped); err == nil {
		t.Error("a caller that had stopped was told to go on")
	}
}
