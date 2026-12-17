package main

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/cli"
	"github.com/cortextrace/raadmap/internal/colour"
	"github.com/cortextrace/raadmap/internal/discover"
)

// This file is the scripted machine of the tests in local_ipv6_test.go: its
// networks, its neighbours, and the taking of a command line as far as the
// start of the scan on it.

// scriptedRun is one command line prepared on a scripted machine.
type scriptedRun struct {
	plan *cli.Plan
	// wire records what the finder would have sent; nil when the run made
	// no finder.
	wire *discover.Wire
	// config is what the command made its finder from.
	config discover.Config
	// names is the lookup of names the scripted finder asks, set by a test
	// before the run; nil asks none (see makerOf).
	names discover.NameLookup
	// paced counts the waits for the rate limit before a request.
	paced int
	// err is the refusal of the run, from whichever step refused it.
	err error
}

// siteNetworks is the machine most of these tests run on: a wireless network
// with a private IPv4 block, a link-local IPv6 block and a unique local one;
// a peer-to-peer link that carries nothing but a link-local block; and a
// hosting provider's link of public addresses.
func siteNetworks() []discover.Network {
	return []discover.Network{
		{Interface: "lo0", Prefix: netip.MustParsePrefix("127.0.0.0/8"), Local: netip.MustParseAddr("127.0.0.1"), Loopback: true},
		{Interface: "en0", Prefix: netip.MustParsePrefix("192.168.1.0/29"), Local: netip.MustParseAddr("192.168.1.2")},
		{Interface: "en0", Prefix: netip.MustParsePrefix("fe80::/64"), Local: netip.MustParseAddr("fe80::2%en0")},
		{Interface: "en0", Prefix: netip.MustParsePrefix("fd00:db8::/64"), Local: netip.MustParseAddr("fd00:db8::2")},
		{Interface: "awdl0", Prefix: netip.MustParsePrefix("fe80::/64"), Local: netip.MustParseAddr("fe80::3%awdl0")},
		{Interface: "en1", Prefix: netip.MustParsePrefix("203.0.113.0/28"), Local: netip.MustParseAddr("203.0.113.9")},
		{Interface: "en1", Prefix: netip.MustParsePrefix("fe80::/64"), Local: netip.MustParseAddr("fe80::4%en1")},
	}
}

// neighbour is a row of the scripted neighbour table: a device that has
// answered address resolution on an interface.
func neighbour(address, iface string) discover.Entry {
	return discover.Entry{
		Addr:      netip.MustParseAddr(address),
		Hardware:  net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0x01},
		Interface: iface,
	}
}

// addrsOf parses addresses.
func addrsOf(texts ...string) []netip.Addr {
	out := make([]netip.Addr, len(texts))
	for i, text := range texts {
		out[i] = netip.MustParseAddr(text)
	}
	return out
}

// makerOf returns a finderMaker whose finder follows the script, and that
// leaves the wire and the configuration it was given in run.
//
// The finder is never given the lookup of names the command chose. A
// scripted machine's addresses are not this machine's, and the lookup of a
// real run would look for them on the network the tests run on. The
// configuration kept in run still holds the command's choice, for a test
// that asks what the command would have used; the finder asks the lookup
// the test set in run.names, or none.
func makerOf(run *scriptedRun, script discover.Script) finderMaker {
	return func(cfg discover.Config) localFinder {
		run.config = cfg
		cfg.Names = run.names
		engine, wire := discover.NewScripted(cfg, script)
		run.wire = wire
		return engine
	}
}

// prepare takes a command line as far as the start of the scan on a machine
// attached to networks, whose network behaves as the script says.
func prepare(t *testing.T, networks []discover.Network, script discover.Script, args ...string) *scriptedRun {
	t.Helper()
	if !discover.TableSupported() {
		t.Skip("RaadMap cannot read the neighbour table of this system, so it refuses local network discovery here")
	}
	opts, err := cli.Parse(args)
	if err != nil {
		t.Fatalf("%v: %v", args, err)
	}
	env := cli.Env{Networks: func() ([]discover.Network, error) { return networks, nil }}
	run := &scriptedRun{}
	if run.plan, run.err = cli.Build(context.Background(), opts, env); run.err != nil {
		return run
	}
	scr := newScreen(&bytes.Buffer{}, colour.Off(), run.plan)
	finder, err := prepareLocal(context.Background(), run.plan, scr, makerOf(run, script))
	if err != nil {
		run.err = err
		return run
	}
	if finder != nil {
		t.Cleanup(func() { _ = finder.Close() })
	}
	pace := func(context.Context) error { run.paced++; return nil }
	run.err = findIPv6Devices(context.Background(), run.plan, finder, pace)
	return run
}

// sitePlan plans a command line on siteNetworks and goes no further.
func sitePlan(t *testing.T, args ...string) *cli.Plan {
	t.Helper()
	opts, err := cli.Parse(args)
	if err != nil {
		t.Fatalf("%v: %v", args, err)
	}
	plan, err := cli.Build(context.Background(), opts, cli.Env{Networks: func() ([]discover.Network, error) { return siteNetworks(), nil }})
	if err != nil {
		t.Fatalf("%v: %v", args, err)
	}
	return plan
}

// addresses lists the targets of a prepared run.
func (r *scriptedRun) addresses() []string {
	out := make([]string, len(r.plan.Targets))
	for i, target := range r.plan.Targets {
		out[i] = target.Addr.String()
	}
	return out
}

// noted reports whether a note of the plan contains the phrase.
func (r *scriptedRun) noted(phrase string) bool {
	return slices.ContainsFunc(r.plan.Notes, func(note string) bool { return strings.Contains(note, phrase) })
}

// en0Sweep is what a sweep of siteNetworks covers on en0 without IPv6.
var en0Sweep = []string{"192.168.1.1", "192.168.1.3", "192.168.1.4", "192.168.1.5", "192.168.1.6"}

// answering is a network on which two IPv6 devices answer the all-nodes
// request and the system already knows a third, and one with a public
// address.
func answering() discover.Script {
	return discover.Script{
		AllNodes: addrsOf("fe80::1%en0", "fd00:db8::8"),
		Table:    []discover.Entry{neighbour("fe80::7%en0", "en0"), neighbour("2001:db8::9", "en0")},
	}
}
