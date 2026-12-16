package main

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/cortextrace/raadmap/internal/cli"
	"github.com/cortextrace/raadmap/internal/discover"
	"github.com/cortextrace/raadmap/internal/output"
)

// This file checks how the command joins the lookup of a device's names to
// local network discovery: which lookup a plan gets, and which runs ask.

// TestTheLookupOfNamesFollowsThePlan checks the two things a plan decides
// about the lookup of names. A run that asked for no reverse lookup (-n)
// asks without reverse DNS, so the one option silences every reverse
// lookup. And a device with a public address is asked directly only when
// the operator named the targets: a discovery that named none is kept to
// the resolver for any such address, whichever address family it was kept
// to. A discovery kept to IPv4 (-4) looks for no IPv6 devices, which is a
// different fact of the plan and must not be read as "targets were named".
func TestTheLookupOfNamesFollowsThePlan(t *testing.T) {
	for _, c := range []struct {
		what       string
		args       []string
		without    []string
		anyAddress bool
	}{
		{"a discovery that named no target", []string{"--local-network"}, nil, false},
		{"a discovery that named no target, kept to IPv4", []string{"--local-network", "-4"}, nil, false},
		{"a discovery that named no target, kept to IPv6", []string{"--local-network", "-6"}, nil, false},
		{"a discovery of a range the operator named", []string{"--local-network", "203.0.113.1-4"}, nil, true},
		{"a discovery of a named range, kept to IPv4", []string{"--local-network", "-4", "203.0.113.1-4"}, nil, true},
		{"a discovery of a named address, kept to IPv6", []string{"--local-network", "-6", "2001:db8::5"}, nil, true},
		{"a host discovery of a named address", []string{"-sn", "192.168.1.5"}, nil, true},
		{"a discovery with no reverse lookup", []string{"-n", "--local-network"}, []string{output.NameReverseDNS}, false},
		{"a named discovery with no reverse lookup", []string{"-n", "-sn", "192.168.1.5"}, []string{output.NameReverseDNS}, true},
	} {
		resolver := resolverFor(sitePlan(t, c.args...))
		if !slices.Equal(resolver.Without, c.without) || resolver.AnyAddress != c.anyAddress {
			t.Errorf("%s (%v): sources left out %v, any address %v; want %v and %v",
				c.what, c.args, resolver.Without, resolver.AnyAddress, c.without, c.anyAddress)
		}
	}
}

// askedNames is a scripted lookup of names that records which devices it
// was asked about and gives each one name.
type askedNames struct {
	mu    sync.Mutex
	asked []netip.Addr
}

// lookup is the discover.NameLookup of an askedNames.
func (a *askedNames) lookup(_ context.Context, addr netip.Addr, n *output.Neighbour) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.asked = append(a.asked, addr)
	n.Names = []output.DeviceName{{Name: "device.local", Source: output.NameMDNS}}
	return nil
}

// TestOnlyARunThatScansNoPortAsksNames takes three command lines as far as
// the start of the scan and reads what each asks of local network
// discovery. A local network discovery and a host discovery (-sn) ask each
// device found for its names. A scan of ports does not: the asking sends a
// device more than finding it did, and a port scan did not ask for that.
// In each the command hands the finder the lookup it chose for the plan.
func TestOnlyARunThatScansNoPortAsksNames(t *testing.T) {
	defer func(old func(*cli.Plan) discover.NameLookup) { namesFor = old }(namesFor)
	chosen := &askedNames{}
	namesFor = func(*cli.Plan) discover.NameLookup { return chosen.lookup }
	for _, c := range []struct {
		args []string
		asks bool
	}{
		{[]string{"--local-network"}, true},
		{[]string{"-sn", "192.168.1.5"}, true},
		{[]string{"-p", "22", "192.168.1.5"}, false},
	} {
		run := prepare(t, siteNetworks(), answering(), c.args...)
		if run.err != nil {
			t.Errorf("%v: %v, want the run served", c.args, run.err)
			continue
		}
		if run.plan.Scan.Local.Names != c.asks {
			t.Errorf("%v: the scan asks names: %v, want %v", c.args, run.plan.Scan.Local.Names, c.asks)
		}
		if run.config.Names == nil {
			t.Errorf("%v: the command handed its finder no lookup of names", c.args)
		}
	}
	if len(chosen.asked) != 0 {
		t.Errorf("preparing a run asked %v for names; nothing is asked before the scan", chosen.asked)
	}
}

// TestADiscoveryOfThisMachineAsksItItsNames runs a host discovery of this
// machine's loopback address with the lookup of names a real run uses, and
// with no reverse lookup. The three questions go to the loopback address
// and nowhere else. Whether anything answers them depends on the machine,
// so the test holds only what every machine gives: the run is served, the
// address is reported with the table of devices, and no name is said to
// come from reverse DNS, which -n switched off.
func TestADiscoveryOfThisMachineAsksItItsNames(t *testing.T) {
	if !discover.TableSupported() {
		t.Skip("RaadMap cannot read the neighbour table of this system, so it refuses local network discovery here")
	}
	if testing.Short() {
		t.Skip("the lookup waits for answers that a machine may not give")
	}
	defer func(old func(*cli.Plan) discover.NameLookup) { namesFor = old }(namesFor)
	namesFor = systemNames
	got := raadmap("", "-n", "--discovery-passes", "1", "--local-network", "127.0.0.1")
	if got.code != exitOK {
		t.Fatalf("exit %d: %s", got.code, got.stderr)
	}
	wantAll(t, "the report", got.stdout, "Scan report for 127.0.0.1\nHost is up", "Devices on the local network", "1 device listed; 1 answered during the scan.")
	if strings.Contains(got.stdout, "("+output.NameReverseDNS+")") {
		t.Errorf("a run with -n names a device from reverse DNS:\n%s", got.stdout)
	}
}
