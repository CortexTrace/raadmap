package main

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/internal/cli"
	"github.com/cortextrace/raadmap/internal/colour"
	"github.com/cortextrace/raadmap/internal/discover"
	"github.com/cortextrace/raadmap/internal/scan"
	"github.com/cortextrace/raadmap/internal/targets"
)

// sendsEcho reports whether a plan's host discovery carries the echo
// request of RaadMap's own making, the one -PE sends a target elsewhere.
func sendsEcho(plan *cli.Plan) bool {
	return slices.ContainsFunc(plan.Scan.Probes, func(p scan.Probe) bool { return p.Kind == scan.ProbeEcho })
}

// The tests in this file take a command line through everything the command
// does before the scan starts: the plan, the finder, the checks of what the
// system allows, the settling of the targets and the search for IPv6
// devices. The machine and its network are scripted (discover.NewScripted;
// local_scripted_test.go holds the machine), so the rules of
// internal/discover are the real ones and nothing is sent: a test reads
// what would have gone out from the scripted wire. Most of them call those
// steps one by one and stop short of the scan; the tests of
// local_run_test.go run the whole command, and say what keeps its scan off
// the network.

// TestALocalNetworkDiscoveryAddsTheIPv6DevicesItFinds is the ordinary case,
// which the tests below each change one thing of.
func TestALocalNetworkDiscoveryAddsTheIPv6DevicesItFinds(t *testing.T) {
	run := prepare(t, siteNetworks(), answering(), "--local-network")
	if run.err != nil {
		t.Fatal(run.err)
	}
	want := append(slices.Clone(en0Sweep), "fd00:db8::8", "fe80::1%en0", "fe80::7%en0")
	if got := run.addresses(); !slices.Equal(got, want) {
		t.Errorf("targets = %v, want %v", got, want)
	}
	if got, want := run.wire.Groups(), addrsOf("ff02::1%en0"); !slices.Equal(got, want) {
		t.Errorf("all-nodes requests = %v, want %v", got, want)
	}
	if run.paced != 1 {
		t.Errorf("the rate limit was waited on %d time(s), want once before the one request", run.paced)
	}
	if len(run.wire.Sent()) != 0 {
		t.Errorf("preparing a run sent to %v; only the all-nodes request goes out before the scan", run.wire.Sent())
	}
}

// TestAnIPv4OnlyDiscoverySendsNoIPv6Request guards -4: the all-nodes request
// is IPv6 traffic, and a run kept to IPv4 must send none, nor read the IPv6
// neighbours, nor remark on them.
func TestAnIPv4OnlyDiscoverySendsNoIPv6Request(t *testing.T) {
	run := prepare(t, siteNetworks(), answering(), "--local-network", "-4")
	if run.err != nil {
		t.Fatal(run.err)
	}
	if groups := run.wire.Groups(); len(groups) != 0 {
		t.Errorf("an IPv4-only run sent an all-nodes request to %v", groups)
	}
	if got := run.addresses(); !slices.Equal(got, en0Sweep) {
		t.Errorf("targets = %v, want the IPv4 sweep alone, %v", got, en0Sweep)
	}
	if run.noted("IPv6") || run.paced != 0 {
		t.Errorf("an IPv4-only run remarked on IPv6 or waited to send: notes %q, %d wait(s)", run.plan.Notes, run.paced)
	}
}

// TestAddressesOffTheAttachedNetworksNeverStopARun guards a run against
// what it finds for itself. The sender of an answer to the all-nodes group
// chooses the address it answers from, and the neighbour table may hold a
// device of a block this machine has no address in. Neither was typed by
// the operator, so neither may be refused as a target elsewhere would be:
// each is left out and counted, and the run goes on.
func TestAddressesOffTheAttachedNetworksNeverStopARun(t *testing.T) {
	script := discover.Script{
		AllNodes: addrsOf("fd12:3456::1", "fe80:1::1%en0", "fe80::1%en0"),
		Table:    []discover.Entry{neighbour("fd00:1::5", "en0"), neighbour("fd00:db8::8", "en0")},
	}
	run := prepare(t, siteNetworks(), script, "--local-network")
	if run.err != nil {
		t.Fatalf("the run was refused over addresses nobody typed: %v", run.err)
	}
	want := append(slices.Clone(en0Sweep), "fd00:db8::8", "fe80::1%en0")
	if got := run.addresses(); !slices.Equal(got, want) {
		t.Errorf("targets = %v, want %v", got, want)
	}
	if !run.noted("The run left out 3 IPv6 address(es) seen on the local links: they are on no network") {
		t.Errorf("notes = %q, want the three addresses on no attached network counted", run.plan.Notes)
	}
}

// madeUpFinder is a finder that hands back whatever addresses it is told
// to, attached or not, as a finder with a fault would.
type madeUpFinder struct {
	stubFinder
	attached netip.Prefix
	found    []netip.Addr
}

func (f madeUpFinder) Attached(addr netip.Addr) bool { return f.attached.Contains(addr) }

func (madeUpFinder) Own(addr netip.Addr) bool { return addr == netip.MustParseAddr("fd00:db8::2") }

func (madeUpFinder) TableError(context.Context) error { return nil }

func (madeUpFinder) TableReading() discover.TableReading { return discover.TableReading{} }

func (madeUpFinder) EchoError(discover.Family) error { return nil }

func (f madeUpFinder) Multicast(context.Context, time.Duration, func(context.Context) error) discover.Enumeration {
	return discover.Enumeration{Found: f.found, Elsewhere: 1}
}

func (madeUpFinder) Close() error { return nil }

// TestTheCommandTakesOnlyAttachedAddressesFromItsFinder checks the
// command's own guard, apart from the finder's: an address the finder
// returns that is on no attached network, or is this machine's own, does
// not become a target. It is counted with the addresses left out, and the
// run goes on.
func TestTheCommandTakesOnlyAttachedAddressesFromItsFinder(t *testing.T) {
	finder := madeUpFinder{
		attached: netip.MustParsePrefix("fd00:db8::/64"),
		found:    addrsOf("fd00:db8::7", "fd00:db8::2", "fd12:3456::1", "2001:db8::1"),
	}
	plan := sitePlan(t, "--local-network")
	if err := findIPv6Devices(context.Background(), plan, finder, nil); err != nil {
		t.Fatal(err)
	}
	var added []string
	for _, target := range plan.Targets[len(en0Sweep):] {
		added = append(added, target.Addr.String())
	}
	if !slices.Equal(added, []string{"fd00:db8::7"}) {
		t.Errorf("added %v, want the one attached address that is not this machine's own", added)
	}
	if len(plan.Notes) == 0 || !strings.Contains(plan.Notes[len(plan.Notes)-1], "The run left out 3 IPv6 address(es) seen on the local links: they are on no network") {
		t.Errorf("notes = %q, want the finder's one address elsewhere counted with the two it wrongly returned", plan.Notes)
	}
}

// TestTheAllNodesRequestGoesOnlyWhereASweepCoversOrANameSendsIt checks the
// links that are questioned: with no interface named, only one that carries
// a network a sweep covers; a link with nothing but a link-local block, or
// whose other network is of public addresses, only when it is named.
func TestTheAllNodesRequestGoesOnlyWhereASweepCoversOrANameSendsIt(t *testing.T) {
	script := discover.Script{AllNodes: addrsOf("fe80::1%en0", "fe80::9%awdl0", "fe80::5%en1")}
	for _, c := range []struct {
		args   []string
		groups []string
		found  []string
	}{
		{[]string{"--local-network"}, []string{"ff02::1%en0"}, []string{"fe80::1%en0"}},
		{[]string{"--local-network", "-e", "en0"}, []string{"ff02::1%en0"}, []string{"fe80::1%en0"}},
		{[]string{"--local-network", "-e", "awdl0"}, []string{"ff02::1%awdl0"}, []string{"fe80::9%awdl0"}},
		{[]string{"--local-network", "--interface", "en1"}, []string{"ff02::1%en1"}, []string{"fe80::5%en1"}},
	} {
		run := prepare(t, siteNetworks(), script, c.args...)
		if run.err != nil {
			t.Errorf("%v: %v", c.args, run.err)
			continue
		}
		if got := run.wire.Groups(); !slices.Equal(got, addrsOf(c.groups...)) {
			t.Errorf("%v: all-nodes requests = %v, want %v", c.args, got, c.groups)
		}
		var found []string
		for _, target := range run.plan.Targets {
			if target.Addr.Is6() {
				found = append(found, target.Addr.String())
			}
		}
		if !slices.Equal(found, c.found) {
			t.Errorf("%v: IPv6 devices added = %v, want %v", c.args, found, c.found)
		}
		if named := len(c.args) > 1; run.config.Named != named {
			t.Errorf("%v: the finder was told the interface was named: %v", c.args, run.config.Named)
		}
	}
}

// TestFoundDevicesKeepToTheLimitAndTheirKinds checks the two notes about
// devices that were left out although they are attached: those past
// --max-targets, and neighbours with public addresses.
func TestFoundDevicesKeepToTheLimitAndTheirKinds(t *testing.T) {
	networks := append(siteNetworks(),
		discover.Network{Interface: "en0", Prefix: netip.MustParsePrefix("2001:db8::/64"), Local: netip.MustParseAddr("2001:db8::2")})
	run := prepare(t, networks, answering(), "--local-network", "--max-targets", "7")
	if run.err != nil {
		t.Fatal(run.err)
	}
	if got := run.addresses(); len(got) != 7 || !slices.Equal(got[5:], []string{"fd00:db8::8", "fe80::1%en0"}) {
		t.Errorf("targets = %v, want the sweep and the first two devices found", got)
	}
	if !run.noted("The run left out 1 IPv6 device(s): it already covers as many addresses as --max-targets allows.") {
		t.Errorf("notes = %q, want the device past the limit counted", run.plan.Notes)
	}
	if !run.noted("The run left out 1 IPv6 neighbour(s) with public addresses; name an address as a target to include it.") {
		t.Errorf("notes = %q, want the neighbour with a public address counted", run.plan.Notes)
	}
}

// TestADiscoveryThatFindsNoAddressIsRefused covers a machine with no
// private IPv4 network on a link where no IPv6 device answers.
func TestADiscoveryThatFindsNoAddressIsRefused(t *testing.T) {
	run := prepare(t, siteNetworks(), discover.Script{}, "--local-network", "-6")
	var usage *cli.UsageError
	if !errors.As(run.err, &usage) || !strings.Contains(run.err.Error(), "found no address to look for") {
		t.Errorf("err = %v", run.err)
	}
	if run.err != nil && strings.Contains(run.err.Error(), "output file") {
		t.Errorf("the refusal %q speaks of output files, and this run named none", run.err)
	}
	if got := run.wire.Groups(); !slices.Equal(got, addrsOf("ff02::1%en0")) {
		t.Errorf("all-nodes requests = %v: the run is refused only after it has asked", got)
	}
}

// TestEchoByNameIsRefusedForTheFamilyThatCannotSendIt checks -PE on a
// system that allows echo requests for one address family and not the
// other: the run is refused when it reaches the family that cannot, and
// served when it does not. Before, the answer for IPv4 was taken for both.
func TestEchoByNameIsRefusedForTheFamilyThatCannotSendIt(t *testing.T) {
	noIPv6 := discover.Script{NoEcho: []discover.Family{discover.IPv6}}
	for _, c := range []struct {
		args    []string
		refused bool
	}{
		{[]string{"-sn", "-PE", "192.168.1.5"}, false},
		{[]string{"-sn", "-6", "-PE", "fd00:db8::7"}, true},
		{[]string{"-sn", "-PE", "192.168.1.5", "fd00:db8::7"}, true},
		// A discovery with no target reaches IPv6 through the all-nodes
		// group, unless it is kept to IPv4.
		{[]string{"--local-network", "-PE"}, true},
		{[]string{"--local-network", "-PE", "-4"}, false},
	} {
		run := prepare(t, siteNetworks(), noIPv6, c.args...)
		var refused *cli.RefusedError
		switch {
		case c.refused && (!errors.As(run.err, &refused) || !strings.Contains(run.err.Error(), "-PE is refused for IPv6 addresses")):
			t.Errorf("%v: %v, want -PE refused for IPv6", c.args, run.err)
		case !c.refused && run.err != nil:
			t.Errorf("%v: %v, want the run served", c.args, run.err)
		}
		if c.refused && len(run.wire.Groups())+len(run.wire.Sent()) != 0 {
			t.Errorf("%v: a refused run sent something", c.args)
		}
	}
	noIPv4 := discover.Script{NoEcho: []discover.Family{discover.IPv4}}
	if run := prepare(t, siteNetworks(), noIPv4, "-sn", "-PE", "192.168.1.5"); run.err == nil ||
		!strings.Contains(run.err.Error(), "-PE is refused for IPv4 addresses") {
		t.Errorf("err = %v, want -PE refused for IPv4", run.err)
	}
}

// TestANeighbourMethodThatReachesNoTargetSaysSo checks -PR and -PE named
// beside connections (-PS). Such a run may name a target beyond the
// attached networks, which its connections reach. The neighbour table
// (-PR) sends that target nothing, and an option is never dropped in
// silence, so a note names the targets it does not apply to. The echo
// request (-PE) reaches such a target with a packet of RaadMap's own
// making instead, so it has no note, and the run carries that probe.
// Nothing is refused, and a run whose every target is attached has nothing
// to be told.
func TestANeighbourMethodThatReachesNoTargetSaysSo(t *testing.T) {
	const onlyAttached = "only to targets on a network this machine is directly attached to"
	for _, c := range []struct {
		args  []string
		notes []string
		// echo reports that a target is sent the echo request of
		// RaadMap's own making.
		echo bool
	}{
		{[]string{"-sn", "-PS22", "-PE", "192.168.1.5", "192.0.2.1"}, nil, true},
		{[]string{"-sn", "-PS22", "-PR", "192.168.1.5", "192.0.2.1", "198.51.100.7"},
			[]string{"The option -PR applies " + onlyAttached + ". The addresses 192.0.2.1, 198.51.100.7 are not on one, and are found by connection alone."}, false},
		{[]string{"-sn", "-PS22", "-PR", "-PE", "192.0.2.1-5"},
			[]string{"The option -PR applies " + onlyAttached + ". The addresses 192.0.2.1, 192.0.2.2, 192.0.2.3 and 2 more are not on one, and are found by connection alone."}, true},
		// The loopback addresses are attached only for a run that names the
		// neighbour methods alone, so here the echo request is RaadMap's.
		{[]string{"-sn", "-PS22", "-PE", "127.0.0.1"}, nil, true},
		{[]string{"-sn", "-PS22", "-PR", "-PE", "192.168.1.2", "192.168.1.5"},
			[]string{"The address 192.168.1.2 is this machine's own and is found by connection alone: -PR and -PE send it nothing, because a machine is not its own neighbour."}, false},
		{[]string{"-sn", "-PS22", "-PE", "192.168.1.5"}, nil, false},
		// No neighbour method was named, so none can have been dropped.
		{[]string{"-sn", "-PS22", "192.0.2.1"}, nil, false},
		{[]string{"-sn", "192.0.2.1"}, nil, false},
	} {
		run := prepare(t, siteNetworks(), discover.Script{}, c.args...)
		if run.err != nil {
			t.Errorf("%v: %v, want the run served", c.args, run.err)
			continue
		}
		if !slices.Equal(run.plan.Notes, c.notes) {
			t.Errorf("%v: notes = %q, want %q", c.args, run.plan.Notes, c.notes)
		}
		if echo := sendsEcho(run.plan); echo != c.echo {
			t.Errorf("%v: echo request of RaadMap's own = %t, want %t", c.args, echo, c.echo)
		}
	}
}

// TestANeighbourMethodOnAMachineAttachedToNothingSaysSo is the same rule
// where the method reaches no target at all: the machine has no network but
// its loopback interface, so no finder is made, and the note says that the
// neighbour table does nothing here. The echo request goes all the same, as
// a packet of RaadMap's own making.
func TestANeighbourMethodOnAMachineAttachedToNothingSaysSo(t *testing.T) {
	loopbackOnly := siteNetworks()[:1]
	run := prepare(t, loopbackOnly, discover.Script{}, "-sn", "-PS22", "-PR", "-PE", "192.0.2.1")
	if run.err != nil {
		t.Fatal(run.err)
	}
	want := []string{"The option -PR applies only to targets on a network this machine is directly attached to, and it is attached to none: every target is found by connection alone."}
	if !slices.Equal(run.plan.Notes, want) {
		t.Errorf("notes = %q, want %q", run.plan.Notes, want)
	}
	if !sendsEcho(run.plan) {
		t.Error("-PE sends no echo request of RaadMap's own making to a target elsewhere")
	}
	if run.wire != nil || run.plan.Scan.Local.Finder != nil {
		t.Error("a finder was made on a machine attached to nothing")
	}
	if quiet := prepare(t, loopbackOnly, discover.Script{}, "-sn", "-PS22", "192.0.2.1"); len(quiet.plan.Notes) != 0 {
		t.Errorf("notes = %q for a run that named no neighbour method", quiet.plan.Notes)
	}
}

// TestTheLoopbackAddressesAreAttachedOnlyForTheNeighbourMethodsAlone checks
// what the command tells its finder about the loopback interface. A run
// that names the neighbour methods and no other may be pointed at this
// machine's own loopback address, the safe way to see a report, so the
// address counts as attached there. In every other run it does not: the
// loopback addresses have no neighbour entry, and a scan of them is by
// connection, as it always was.
func TestTheLoopbackAddressesAreAttachedOnlyForTheNeighbourMethodsAlone(t *testing.T) {
	for _, c := range []struct {
		args     []string
		loopback bool
	}{
		{[]string{"--local-network", "127.0.0.1"}, true},
		{[]string{"-sn", "-PR", "127.0.0.1"}, true},
		{[]string{"-sn", "-PE", "127.0.0.1"}, true},
		{[]string{"-sn", "-PS22", "-PR", "127.0.0.1"}, false},
		{[]string{"-sn", "127.0.0.1"}, false},
		{[]string{"-p", "80", "127.0.0.1", "192.168.1.5"}, false},
	} {
		run := prepare(t, siteNetworks(), discover.Script{}, c.args...)
		if run.err != nil {
			t.Errorf("%v: %v, want the run served", c.args, run.err)
			continue
		}
		if run.config.Loopback != c.loopback {
			t.Errorf("%v: the finder was told the loopback addresses are attached: %v, want %v", c.args, run.config.Loopback, c.loopback)
		}
		if attached := run.plan.Scan.Local.Finder.Attached(netip.MustParseAddr("127.0.0.1")); attached != c.loopback {
			t.Errorf("%v: 127.0.0.1 is attached for the scan: %v, want %v", c.args, attached, c.loopback)
		}
		if got := run.addresses(); !slices.Contains(got, "127.0.0.1") {
			t.Errorf("%v: targets = %v; the loopback address the operator named was dropped", c.args, got)
		}
	}
}

// TestNothingIsSentBeforeTheOutputsAreOpen runs the whole command with an
// output file that cannot be written. The run fails, as it must, and must
// have sent nothing first: the all-nodes request waits until every reason
// to stop without the network has been checked.
func TestNothingIsSentBeforeTheOutputsAreOpen(t *testing.T) {
	if !discover.TableSupported() {
		t.Skip("RaadMap refuses local network discovery on this system")
	}
	unwritable := filepath.Join(t.TempDir(), "no-such-directory", "devices.jsonl")
	args := []string{"--local-network", "-oJ", unwritable}
	plan := sitePlan(t, args...)
	run := &scriptedRun{}
	var out, errOut bytes.Buffer
	err := execute(context.Background(), plan, args, stdio{out: &out, err: &errOut}, makerOf(run, answering()), nil, nil)
	if err == nil || !strings.Contains(err.Error(), "cannot write the jsonl output") {
		t.Fatalf("err = %v, want the output file refused", err)
	}
	if run.wire == nil {
		t.Fatal("the run made no finder, so this test checked nothing")
	}
	if groups, sent := run.wire.Groups(), run.wire.Sent(); len(groups)+len(sent) != 0 {
		t.Errorf("a run that could not open its output sent an all-nodes request to %v and probes to %v", groups, sent)
	}
	if slices.ContainsFunc(plan.Targets, func(t targets.Target) bool { return t.Addr.Is6() }) {
		t.Errorf("targets = %v: IPv6 devices were looked for", plan.Targets)
	}
}

// TestAPaceThatStopsHoldsTheRequestBack checks that the all-nodes request
// waits its turn in the rate limit: when the wait ends in the caller
// stopping, the request is not sent.
func TestAPaceThatStopsHoldsTheRequestBack(t *testing.T) {
	if !discover.TableSupported() {
		t.Skip("RaadMap refuses local network discovery on this system")
	}
	run := &scriptedRun{}
	plan := sitePlan(t, "--local-network")
	finder, err := prepareLocal(context.Background(), plan, newScreen(&bytes.Buffer{}, colour.Off(), plan), makerOf(run, answering()))
	if err != nil {
		t.Fatal(err)
	}
	defer finder.Close()
	stopped := func(context.Context) error { return context.Canceled }
	if err := findIPv6Devices(context.Background(), plan, finder, stopped); err != nil {
		t.Fatal(err)
	}
	if groups := run.wire.Groups(); len(groups) != 0 {
		t.Errorf("the all-nodes request went to %v without its turn in the rate limit", groups)
	}
}
