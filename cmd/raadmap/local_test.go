package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/internal/cli"
	"github.com/cortextrace/raadmap/internal/colour"
	"github.com/cortextrace/raadmap/internal/discover"
	"github.com/cortextrace/raadmap/internal/discover/looptest"
	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/scan"
	"github.com/cortextrace/raadmap/internal/targets"
)

// The runs in this file reach this machine's own loopback address and no
// other: a local network discovery is only ever run here with that address
// named, never with none, which would look at the network the tests happen
// to run on.

// TestLocalNetworkDiscoveryOfThisMachine runs the whole command against the
// loopback address: it answers, it is reported as found, and the table of
// devices closes the report.
func TestLocalNetworkDiscoveryOfThisMachine(t *testing.T) {
	got := raadmap("", "--local-network", "-n", "127.0.0.1")
	if got.code != exitOK {
		t.Fatalf("exit code %d: %s", got.code, got.stderr)
	}
	wantAll(t, "the report of a local network discovery", got.stdout,
		"Scan report for 127.0.0.1", "Host is up", "Found by: ", "Devices on the local network",
		"1 device listed; 1 answered during the scan.", "1 address scanned (1 up), no port scanned.")
	if strings.Contains(got.stdout, "Hardware address:") {
		t.Errorf("a loopback address has no hardware address, yet one is reported:\n%s", got.stdout)
	}
	if got.stderr != "" {
		t.Errorf("a discovery that found its one address has nothing to remark on: %q", got.stderr)
	}
}

// hostLines decodes the JSON lines that describe hosts.
func hostLines(t *testing.T, lines string) []output.Host {
	t.Helper()
	var hosts []output.Host
	for _, line := range strings.Split(strings.TrimSpace(lines), "\n") {
		var probe struct {
			Record string `json:"record"`
		}
		if err := json.Unmarshal([]byte(line), &probe); err != nil {
			t.Fatalf("not a JSON line: %v\n%s", err, line)
		}
		if probe.Record != "host" {
			continue
		}
		var host output.Host
		if err := json.Unmarshal([]byte(line), &host); err != nil {
			t.Fatal(err)
		}
		hosts = append(hosts, host)
	}
	return hosts
}

// caveatLines returns the caveats among JSON lines: the lines of the run
// that say what can have left its results incomplete.
func caveatLines(t *testing.T, lines string) []output.Caveat {
	t.Helper()
	var caveats []output.Caveat
	for _, line := range strings.Split(strings.TrimSpace(lines), "\n") {
		var probe struct {
			Record string `json:"record"`
		}
		if err := json.Unmarshal([]byte(line), &probe); err != nil {
			t.Fatalf("not a JSON line: %v\n%s", err, line)
		}
		if probe.Record != "caveat" {
			continue
		}
		var caveat output.Caveat
		if err := json.Unmarshal([]byte(line), &caveat); err != nil {
			t.Fatal(err)
		}
		caveats = append(caveats, caveat)
	}
	return caveats
}

// Values of the test that needs this machine to answer a datagram.
const (
	// discardPort is the UDP port the datagram of local network discovery
	// is sent to (RFC 863).
	discardPort = 9
	// datagramAttempts is how many times the run is tried before the test
	// asks whether this machine answers such a datagram at all: a machine
	// limits how many reports of a closed port it sends a second, and the
	// tests of other packages, which run at the same time, use that
	// allowance too.
	datagramAttempts = 3
	// datagramWait is how long the check of the machine waits for the
	// report of a closed port.
	datagramWait = time.Second
)

// TestTheNeighbourMethodNamedAloneMakesNoConnection checks -PR on its own:
// the address is found by the datagram, and the run opens no connection to
// find it. The datagram is answered only by a machine that reports a closed
// UDP port on its loopback address; one that does not (a firewall that drops
// the report, a discard service on the port) gives the run nothing to find,
// and the test skips there instead of failing.
func TestTheNeighbourMethodNamedAloneMakesNoConnection(t *testing.T) {
	for range datagramAttempts {
		got := raadmap("", "-sn", "-PR", "-n", "-q", "-oJ", "-", "127.0.0.1")
		if got.code != exitOK {
			t.Fatalf("exit code %d: %s", got.code, got.stderr)
		}
		hosts := hostLines(t, got.stdout)
		if len(hosts) != 1 {
			t.Fatalf("hosts = %+v", hosts)
		}
		if !hosts[0].Up {
			// No answer to the datagram this time, and no connection was
			// tried in its place, which is the point of -PR alone.
			continue
		}
		n := hosts[0].Neighbour
		if n == nil || !slices.Equal(n.Methods, []string{output.MethodDatagram}) || n.Interface == "" || n.HardwareAddress != "" {
			t.Errorf("neighbour = %+v, want found by the datagram alone, on the loopback interface", n)
		}
		if hosts[0].LatencyMS <= 0 {
			t.Errorf("latency = %v; the answer to the datagram can be timed", hosts[0].LatencyMS)
		}
		return
	}
	if looptest.ClosedPortReported(discardPort, datagramWait) {
		t.Fatalf("-PR did not find this machine in %d runs, although it reports UDP port %d of its loopback address closed", datagramAttempts, discardPort)
	}
	t.Skipf("this machine does not report UDP port %d of its loopback address closed (a firewall that drops the report, or a discard service on the port), so the datagram of -PR has no answer to find", discardPort)
}

func TestAnOrdinaryScanOfThisMachineReportsNoNeighbour(t *testing.T) {
	port := greeter(t, "SSH-2.0-OpenSSH_9.6p1\r\n")
	got := raadmap("", "-n", "-p", port, "127.0.0.1")
	if got.code != exitOK {
		t.Fatalf("exit code %d: %s", got.code, got.stderr)
	}
	for _, unwanted := range []string{"Found by:", "Devices on the local network", "Hardware address:"} {
		if strings.Contains(got.stdout, unwanted) {
			t.Errorf("a scan of the loopback address reports %q:\n%s", unwanted, got.stdout)
		}
	}
}

// TestNeighbourMethodsRefuseATargetElsewhere checks the refusal that comes
// before anything is sent: an address behind a router cannot be in the
// neighbour table. The address is reserved for documentation. The echo
// request (-PE) is not refused there, since it reaches such a target with a
// packet of RaadMap's own making; beside --unprivileged, which forbids that
// packet, it is.
func TestNeighbourMethodsRefuseATargetElsewhere(t *testing.T) {
	elsewhere := "the address 192.0.2.1 is not on a network this machine is directly attached to"
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--local-network", "192.0.2.1"}, elsewhere},
		{[]string{"-sn", "-PR", "192.0.2.1"}, elsewhere},
		{[]string{"-sn", "-PE", "--unprivileged", "192.0.2.1"}, "-PE cannot be combined with --unprivileged for a target not on an attached network"},
	} {
		got := raadmap("", c.args...)
		if got.code != exitUsage || !strings.Contains(got.stderr, c.want) {
			t.Errorf("%v: exit code %d, %q, want a refusal that says %q", c.args, got.code, got.stderr, c.want)
		}
		if got.stdout != "" {
			t.Errorf("%v: a refused run printed a report: %q", c.args, got.stdout)
		}
	}
}

func TestAnUnknownInterfaceIsAMistake(t *testing.T) {
	got := raadmap("", "--local-network", "-e", "no-such-interface0", "127.0.0.1")
	if got.code != exitUsage || !strings.Contains(got.stderr, `no network is attached through an interface named "no-such-interface0"`) {
		t.Errorf("exit code %d, %q", got.code, got.stderr)
	}
}

// labNetworks is a machine attached to one private network, for the checks
// that send nothing.
func labNetworks() []discover.Network {
	return []discover.Network{
		{Interface: "lo0", Prefix: netip.MustParsePrefix("127.0.0.0/8"), Local: netip.MustParseAddr("127.0.0.1"), Loopback: true},
		{Interface: "en0", Prefix: netip.MustParsePrefix("192.168.1.0/24"), Local: netip.MustParseAddr("192.168.1.42")},
	}
}

// targetsOf builds targets from addresses.
func targetsOf(addresses ...string) []targets.Target {
	out := make([]targets.Target, len(addresses))
	for i, address := range addresses {
		out[i] = targets.Target{Addr: netip.MustParseAddr(address)}
	}
	return out
}

func TestKeepAttachedDropsThisMachineAndRefusesOtherNetworks(t *testing.T) {
	engine := discover.New(discover.Config{Networks: labNetworks(), Loopback: true})
	defer engine.Close()

	plan := &cli.Plan{Targets: targetsOf("192.168.1.7", "192.168.1.42", "127.0.0.1")}
	if err := keepAttached(plan, engine); err != nil {
		t.Fatal(err)
	}
	if len(plan.Targets) != 2 || plan.Targets[0].Addr.String() != "192.168.1.7" || plan.Targets[1].Addr.String() != "127.0.0.1" {
		t.Errorf("targets = %v", plan.Targets)
	}
	if len(plan.Notes) != 1 || !strings.Contains(plan.Notes[0], "The address 192.168.1.42 is this machine's own and left out: a machine is not its own neighbour.") {
		t.Errorf("notes = %q", plan.Notes)
	}

	elsewhere := &cli.Plan{Targets: targetsOf("192.168.1.7", "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4")}
	var usage *cli.UsageError
	err := keepAttached(elsewhere, engine)
	if !errors.As(err, &usage) || !strings.Contains(err.Error(), "the addresses 10.0.0.1, 10.0.0.2, 10.0.0.3 and 1 more are not on a network") {
		t.Errorf("err = %v", err)
	}

	// A run left with nothing but this machine's own address is refused
	// once its targets are settled, and before anything is sent.
	own := &cli.Plan{Targets: targetsOf("192.168.1.42"), Local: cli.LocalPlan{AttachedOnly: true}}
	if err := settleLocal(context.Background(), own, engine); !errors.As(err, &usage) || !strings.Contains(err.Error(), "no address left to look for") {
		t.Errorf("err = %v", err)
	}
}

func TestPrepareLocalWithNothingAttached(t *testing.T) {
	scr := newScreen(&bytes.Buffer{}, colour.Off(), &cli.Plan{})
	ordinary := &cli.Plan{Scan: scan.Config{Discover: true, Local: scan.LocalDiscovery{Echo: true, Passes: 1}},
		Local: cli.LocalPlan{Networks: labNetworks()[:1]}}
	engine, err := prepareLocal(context.Background(), ordinary, scr, systemFinder)
	if engine != nil || err != nil || ordinary.Scan.Local != (scan.LocalDiscovery{}) {
		t.Errorf("a machine attached to nothing scans by connection alone: %v, %v, %+v", engine, err, ordinary.Scan.Local)
	}
	asked := &cli.Plan{Scan: scan.Config{Discover: true}, Local: cli.LocalPlan{AttachedOnly: true}}
	var usage *cli.UsageError
	if _, err := prepareLocal(context.Background(), asked, scr, systemFinder); !errors.As(err, &usage) {
		t.Errorf("a run that named the neighbour methods on a machine attached to nothing: %v", err)
	}
	skipped := &cli.Plan{Local: cli.LocalPlan{Networks: labNetworks()}}
	if engine, err := prepareLocal(context.Background(), skipped, scr, systemFinder); engine != nil || err != nil {
		t.Errorf("with host discovery skipped there is no finder: %v, %v", engine, err)
	}
}

func TestPrepareLocalSetsTheFinder(t *testing.T) {
	plan := &cli.Plan{Targets: targetsOf("127.0.0.1"), Scan: scan.Config{Discover: true, Local: scan.LocalDiscovery{Echo: true, Passes: 1}},
		Local: cli.LocalPlan{Networks: labNetworks()}}
	engine, err := prepareLocal(context.Background(), plan, newScreen(&bytes.Buffer{}, colour.Off(), plan), systemFinder)
	if err != nil || engine == nil {
		t.Fatalf("engine %v, err %v", engine, err)
	}
	defer engine.Close()
	if plan.Scan.Local.Finder == nil || len(plan.Targets) != 1 {
		t.Errorf("plan = %+v", plan.Scan.Local)
	}
}

func TestSomeAddresses(t *testing.T) {
	addrs := []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("10.0.0.3"), netip.MustParseAddr("10.0.0.4")}
	for count, want := range map[int]string{
		1: "address 10.0.0.1 is",
		2: "addresses 10.0.0.1, 10.0.0.2 are",
		4: "addresses 10.0.0.1, 10.0.0.2, 10.0.0.3 and 1 more are",
	} {
		if got := someAddresses(addrs[:count], "is", "are"); got != want {
			t.Errorf("someAddresses of %d = %q, want %q", count, got, want)
		}
	}
}

func TestRefusalsOfThisSystemAreRefusals(t *testing.T) {
	err := refusedf("-PE", "is refused: %v", errors.New("no socket"))
	var refused *cli.RefusedError
	if !errors.As(err, &refused) || refused.Option != "-PE" || err.Error() != "-PE is refused: no socket." {
		t.Errorf("err = %v", err)
	}
	var out, errOut bytes.Buffer
	if code := fail(stdio{out: &out, err: &errOut}, err); code != exitUsage {
		t.Errorf("exit code %d for a refusal, want %d", code, exitUsage)
	}
}

// stubFinder is a finder that is never asked to find anything: the remarks
// only need to know that one is set, and whether it can read the neighbour
// table at all.
type stubFinder struct {
	// noTableReader makes it the finder of a build with no reader for the
	// neighbour table.
	noTableReader bool
}

func (stubFinder) Attached(netip.Addr) bool { return false }

func (stubFinder) Sweep(context.Context, discover.Request) []discover.Finding { return nil }

func (f stubFinder) TableSupported() bool { return !f.noTableReader }

func TestRemarksNameTheMethodsOfLocalDiscovery(t *testing.T) {
	report := output.Report{Stats: output.Stats{Hosts: 2, Ports: 100, HostDetails: []output.Host{{IP: "127.0.0.1", Up: true, Closed: 100}, {IP: "127.0.0.2"}}}}
	plan := discoveringPlan(100)
	plan.Scan.Local = scan.LocalDiscovery{Finder: stubFinder{}, Echo: true}
	want := "1 host(s) gave no answer to a connection to port(s) 22, 80; the neighbour table and an echo request, on attached networks, and were not scanned."
	if got := remarksOf(plan, report, remarkFacts{}); !strings.Contains(got, want) {
		t.Errorf("remarks = %q, want %q", got, want)
	}
	sweep := discoveringPlan(0)
	sweep.Scan.DiscoveryOnly = true
	sweep.Scan.Local = scan.LocalDiscovery{Finder: stubFinder{}, Echo: true, Datagram: true, SkipConnections: true, ConnectionPasses: true}
	sweep.Local.Sweep = true
	if got := remarksOf(sweep, report, remarkFacts{}); got != "1 address(es) gave no answer and are taken to hold no device.\n" {
		t.Errorf("remarks of a local network discovery = %q", got)
	}
}

// TestTheRemarkOfADiscoveryDoesNotCallAnAddressEmptyWithoutTheTable covers
// the closing remark of a local network discovery in which three addresses
// gave no answer. Silence means that no device holds an address only when
// the sweep that looked for it read the neighbour table. An address whose
// sweep could not read it may hold a device that answers nothing else, and
// the remark says that of those addresses and of no others.
func TestTheRemarkOfADiscoveryDoesNotCallAnAddressEmptyWithoutTheTable(t *testing.T) {
	report := output.Report{Stats: output.Stats{Hosts: 3, HostDetails: []output.Host{{IP: "192.0.2.1"}, {IP: "192.0.2.2"}, {IP: "192.0.2.3"}}}}
	sweep := discoveringPlan(0)
	sweep.Scan.DiscoveryOnly = true
	sweep.Scan.Local = scan.LocalDiscovery{Finder: stubFinder{}, Echo: true, Datagram: true, SkipConnections: true, ConnectionPasses: true}
	sweep.Local.Sweep = true
	const empty = " address(es) gave no answer and are taken to hold no device."
	const unknown = " address(es) gave no answer while the neighbour table could not be read, and may hold a device that answers nothing RaadMap sends."
	for _, c := range []struct {
		what         string
		withoutTable int64
		want         string
	}{
		{"every sweep read the table", 0, "3" + empty},
		{"one sweep could not", 2, "1" + empty + " 2" + unknown},
		{"no sweep could", 3, "3" + unknown},
		{"more counted than are down", 9, "3" + unknown},
	} {
		if got := remarksOf(sweep, report, remarkFacts{downWithoutTable: c.withoutTable}); got != c.want+"\n" {
			t.Errorf("%s: remarks = %q, want %q", c.what, got, c.want)
		}
	}
}

// TestRemarksPartTheHostsByWhetherTheirSweepReadTheTable covers the closing
// remark of a run in which three hosts gave no answer, two of them looked
// for by a sweep that could not read the neighbour table. Each group has a
// sentence that names what its hosts gave no answer to. On a build with no
// table reader the two sentences would name the same methods, so there is
// one, for all three.
func TestRemarksPartTheHostsByWhetherTheirSweepReadTheTable(t *testing.T) {
	report := output.Report{Stats: output.Stats{Hosts: 3, Ports: 100, HostDetails: []output.Host{{IP: "192.0.2.1"}, {IP: "192.0.2.2"}, {IP: "192.0.2.3"}}}}
	facts := remarkFacts{downWithoutTable: 2}
	const answersAlone = "a connection to port(s) 22, 80; an echo request, on attached networks"
	const hint = " A host that filters those ports can still be scanned with -Pn.\n"

	plan := discoveringPlan(100)
	plan.Scan.Local = scan.LocalDiscovery{Finder: stubFinder{}, Echo: true}
	want := "1 host(s) gave no answer to a connection to port(s) 22, 80; the neighbour table and an echo request, on attached networks, and were not scanned. " +
		"2 host(s) gave no answer to " + answersAlone + ", and were not scanned." + hint
	if got := remarksOf(plan, report, facts); got != want {
		t.Errorf("remarks = %q, want %q", got, want)
	}

	plan.Scan.Local.Finder = stubFinder{noTableReader: true}
	want = "3 host(s) gave no answer to " + answersAlone + ", and were not scanned." + hint
	if got := remarksOf(plan, report, facts); got != want {
		t.Errorf("remarks on a build with no table reader = %q, want %q", got, want)
	}
}

// TestTheHintAboutFilteredPortsFollowsOnlyARemarkThatNamesPorts covers the
// last sentence of the remark about hosts that gave no answer: "A host that
// filters those ports can still be scanned with -Pn". It is said where host
// discovery connected to ports and the run went on to scan. A run that
// named the neighbour methods alone connected to none, so the remark names
// no port and the sentence would point at nothing; such a run gets the
// remark without it. A run that scans no port (-sn) never has it.
func TestTheHintAboutFilteredPortsFollowsOnlyARemarkThatNamesPorts(t *testing.T) {
	report := output.Report{Stats: output.Stats{Hosts: 2, Ports: 100, HostDetails: []output.Host{{IP: "192.0.2.1", Up: true, Closed: 100}, {IP: "192.0.2.2"}}}}
	const hint = " A host that filters those ports can still be scanned with -Pn."
	neighbourOnly := scan.LocalDiscovery{Finder: stubFinder{}, Echo: true, SkipConnections: true}
	withConnections := scan.LocalDiscovery{Finder: stubFinder{}, Echo: true}
	for _, c := range []struct {
		what          string
		local         scan.LocalDiscovery
		discoveryOnly bool
		want          string
	}{
		{"connections alone", scan.LocalDiscovery{}, false,
			"1 host(s) gave no answer on port(s) 22, 80 and were not scanned." + hint},
		{"connections beside a neighbour method", withConnections, false,
			"1 host(s) gave no answer to a connection to port(s) 22, 80; the neighbour table and an echo request, on attached networks, and were not scanned." + hint},
		{"a neighbour method alone", neighbourOnly, false,
			"1 host(s) gave no answer to the neighbour table and an echo request, on attached networks, and were not scanned."},
		{"a neighbour method alone, no port scanned", neighbourOnly, true,
			"1 host(s) gave no answer to the neighbour table and an echo request, on attached networks, and are taken to be down."},
		{"connections, no port scanned", withConnections, true,
			"1 host(s) gave no answer to a connection to port(s) 22, 80; the neighbour table and an echo request, on attached networks, and are taken to be down."},
	} {
		plan := discoveringPlan(100)
		plan.Scan.Local, plan.Scan.DiscoveryOnly = c.local, c.discoveryOnly
		if got := remarksOf(plan, report, remarkFacts{}); got != c.want+"\n" {
			t.Errorf("%s: remarks = %q, want %q", c.what, got, c.want)
		}
	}
}

func TestStartSaysWhatLocalDiscoveryTries(t *testing.T) {
	var buf bytes.Buffer
	plan := discoveringPlan(1000)
	plan.Verbosity = 1
	plan.Scan.Local = scan.LocalDiscovery{Finder: stubFinder{}, Echo: true}
	newScreen(&buf, colour.Off(), plan).start(plan)
	if want := "Host discovery tries a connection to port(s) 22, 80; the neighbour table and an echo request, on attached networks"; !strings.Contains(buf.String(), want) {
		t.Errorf("start lacks %q:\n%s", want, buf.String())
	}
}

// TestTheVendorNoteFollowsAHardwareAddressWithNoRegistry checks the closing
// note about makers: it is added only when the report lists an address a
// maker could be named for and the registry says it cannot answer.
func TestTheVendorNoteFollowsAHardwareAddressWithNoRegistry(t *testing.T) {
	assigned := output.Host{IP: "192.0.2.1", Neighbour: &output.Neighbour{HardwareAddress: "00:00:5e:00:53:01", AddressKind: output.AddressUniversal}}
	setLocally := output.Host{IP: "192.0.2.2", Neighbour: &output.Neighbour{HardwareAddress: "02:00:5e:00:53:02", AddressKind: output.AddressLocal}}
	loopback := output.Host{IP: "127.0.0.1", Neighbour: &output.Neighbour{Interface: "lo0"}}
	reason := "not looked up in this test"
	cases := []struct {
		name  string
		note  func() string
		hosts []output.Host
		want  bool
	}{
		{"no registry joined in", nil, []output.Host{assigned}, false},
		{"a registry that can answer", func() string { return "" }, []output.Host{assigned}, false},
		{"no registry to consult", func() string { return reason }, []output.Host{setLocally, assigned}, true},
		{"only addresses no maker can be named for", func() string { return reason }, []output.Host{setLocally, loopback, {IP: "192.0.2.3"}}, false},
	}
	defer func(old func() string) { vendorNote = old }(vendorNote)
	for _, c := range cases {
		vendorNote = c.note
		report := output.Report{Stats: output.Stats{HostDetails: c.hosts}}
		addVendorNote(&report)
		if got := len(report.Notes) == 1; got != c.want {
			t.Errorf("%s: notes = %q", c.name, report.Notes)
		}
		if c.want && report.Notes[0] != "No maker is named for the hardware addresses (not looked up in this test)." {
			t.Errorf("%s: note = %q", c.name, report.Notes[0])
		}
	}
}

// TestTheNotesArePrintedWhenLocalDiscoveryCannotStart covers a run that is
// refused after its plan was made: the plan's notes say what was left out,
// which is often the reason nothing is left, so they come before the error.
func TestTheNotesArePrintedWhenLocalDiscoveryCannotStart(t *testing.T) {
	plan := &cli.Plan{
		Notes: []string{"The network en1 203.0.113.0/28 is not in a private range."},
		Scan:  scan.Config{Discover: true},
		Local: cli.LocalPlan{AttachedOnly: true},
	}
	var out, errOut bytes.Buffer
	err := execute(context.Background(), plan, nil, stdio{out: &out, err: &errOut}, systemFinder, nil, nil)
	var usage *cli.UsageError
	if !errors.As(err, &usage) {
		t.Fatalf("err = %v, want the refusal of a machine attached to nothing", err)
	}
	if !strings.Contains(errOut.String(), "Note: The network en1 203.0.113.0/28 is not in a private range.") || out.Len() != 0 {
		t.Errorf("standard error = %q, standard output = %q", errOut.String(), out.String())
	}
}
