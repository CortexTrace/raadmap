package cli

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/discover"
	"github.com/cortextrace/raadmap/internal/scan"
	"github.com/cortextrace/raadmap/internal/targets"
)

// The machine these tests plan on is testNetworks: en0 holds 192.168.1.0/29
// with this machine at 192.168.1.2, and a link-local IPv6 network; en1
// holds a network of public addresses.

func TestLocalDiscoveryMethods(t *testing.T) {
	cases := []struct {
		args         []string
		want         scan.LocalDiscovery
		attachedOnly bool
		requireEcho  bool
		requireTable bool
	}{
		// No method named: connections, then the table and an echo request.
		{args: []string{"127.0.0.1"}, want: scan.LocalDiscovery{Passes: 1, Echo: true}},
		// Naming connections alone changes the ports and nothing else.
		{args: []string{"-PS22", "127.0.0.1"}, want: scan.LocalDiscovery{Passes: 1, Echo: true}},
		{args: []string{"--discovery-ports", "22", "127.0.0.1"}, want: scan.LocalDiscovery{Passes: 1, Echo: true}},
		// A neighbour method named alone takes the place of the connections.
		{args: []string{"-PR", "127.0.0.1"}, want: scan.LocalDiscovery{Passes: 2, Datagram: true, SkipConnections: true},
			attachedOnly: true, requireTable: true},
		// The echo request reaches a target elsewhere as a packet of
		// RaadMap's own making, so a run that names it is not kept to the
		// attached networks.
		{args: []string{"-PE", "127.0.0.1"}, want: scan.LocalDiscovery{Passes: 2, Echo: true, SkipConnections: true},
			requireEcho: true},
		{args: []string{"-PR", "-PE", "127.0.0.1"}, want: scan.LocalDiscovery{Passes: 2, Echo: true, Datagram: true, SkipConnections: true},
			requireEcho: true, requireTable: true},
		// Named beside connections, it is added to them.
		{args: []string{"-PS", "-PR", "127.0.0.1"}, want: scan.LocalDiscovery{Passes: 2, Datagram: true}, requireTable: true},
		{args: []string{"--discovery-ports", "80", "-PE", "127.0.0.1"}, want: scan.LocalDiscovery{Passes: 2, Echo: true}, requireEcho: true},
		// A local network discovery uses every method, on alternate passes.
		{args: []string{"--local-network", "127.0.0.1"},
			want:         scan.LocalDiscovery{Passes: 2, Echo: true, Datagram: true, ConnectionPasses: true, Names: true, SkipConnections: true},
			attachedOnly: true, requireTable: true},
		{args: []string{"--local-network", "-PE", "--discovery-passes", "5", "127.0.0.1"},
			want:         scan.LocalDiscovery{Passes: 5, Echo: true, Datagram: true, ConnectionPasses: true, Names: true, SkipConnections: true},
			attachedOnly: true, requireEcho: true, requireTable: true},
		{args: []string{"--discovery-passes", "3", "127.0.0.1"}, want: scan.LocalDiscovery{Passes: 3, Echo: true}},
		// A run that scans no port asks the devices it finds for their
		// names; a scan of ports does not.
		{args: []string{"-sn", "127.0.0.1"}, want: scan.LocalDiscovery{Passes: 1, Echo: true, Names: true}},
		{args: []string{"-sn", "-PR", "127.0.0.1"}, want: scan.LocalDiscovery{Passes: 2, Datagram: true, Names: true, SkipConnections: true},
			attachedOnly: true, requireTable: true},
	}
	for _, c := range cases {
		p := build(t, testEnv(nil, ""), c.args...)
		if p.Scan.Local != c.want {
			t.Errorf("%v: local discovery = %+v, want %+v", c.args, p.Scan.Local, c.want)
		}
		if p.Local.AttachedOnly != c.attachedOnly || p.Local.RequireEcho != c.requireEcho || p.Local.RequireTable != c.requireTable {
			t.Errorf("%v: plan = %+v", c.args, p.Local)
		}
		if len(p.Local.Networks) != 4 || !p.Scan.Discover {
			t.Errorf("%v: %d networks to use, discovery %v", c.args, len(p.Local.Networks), p.Scan.Discover)
		}
	}
}

func TestLocalNetworkScansNoPort(t *testing.T) {
	p := build(t, testEnv(nil, ""), "--local-network", "127.0.0.1")
	if !p.Scan.DiscoveryOnly || len(p.Ports) != 0 || p.Scan.Identify || !p.Local.Sweep || p.Local.Enumerate {
		t.Errorf("plan = %+v with %d ports", p.Scan, len(p.Ports))
	}
	noted := build(t, testEnv(nil, ""), "--local-network", "-sV", "127.0.0.1")
	if len(noted.Notes) != 1 || !strings.Contains(noted.Notes[0], "nothing to work on with --local-network") {
		t.Errorf("notes = %q", noted.Notes)
	}
}

// TestLocalNetworkWithNoTargetCoversThePrivateNetworks checks the targets a
// sweep takes for itself: the private network, less its network address,
// its broadcast address and this machine; never the public one.
func TestLocalNetworkWithNoTargetCoversThePrivateNetworks(t *testing.T) {
	p := build(t, testEnv(nil, ""), "--local-network")
	want := []string{"192.168.1.1", "192.168.1.3", "192.168.1.4", "192.168.1.5", "192.168.1.6"}
	if got := addresses(p); !slices.Equal(got, want) {
		t.Errorf("targets = %v, want %v", got, want)
	}
	if !p.Local.Enumerate || !p.Local.Sweep {
		t.Errorf("plan = %+v, want a sweep that adds the IPv6 devices it finds", p.Local)
	}
	if len(p.Notes) != 1 || !strings.Contains(p.Notes[0], "203.0.113.0/28 on en1 is not in a private range") ||
		!strings.Contains(p.Notes[0], "add 203.0.113.0/28 as a target") {
		t.Errorf("notes = %q, want one saying the public network was left out and how to include it", p.Notes)
	}
}

func TestLocalNetworkKeepsToTheLimitAndTheExclusions(t *testing.T) {
	err := buildError(t, testEnv(nil, ""), "--local-network", "--max-targets", "3")
	if !errors.Is(err, targets.ErrTooMany) {
		t.Errorf("a sweep past --max-targets: %v, want the limit's own refusal", err)
	}
	p := build(t, testEnv(nil, ""), "--local-network", "--exclude", "192.168.1.4-5")
	if want := []string{"192.168.1.1", "192.168.1.3", "192.168.1.6"}; !slices.Equal(addresses(p), want) || p.Excluded != 2 {
		t.Errorf("targets = %v with %d excluded, want %v with 2", addresses(p), p.Excluded, want)
	}
}

// TestASweepPastTheLimitNamesTheNetworksAndTheWaysOut covers a machine
// whose private networks together hold more addresses than a run may cover:
// an ordinary network beside the /16 of a container bridge. The operator
// typed no range, so the refusal must name the networks, not a range worked
// out from them, and say how to go on.
func TestASweepPastTheLimitNamesTheNetworksAndTheWaysOut(t *testing.T) {
	env := testEnv(nil, "")
	env.Networks = func() ([]discover.Network, error) {
		return []discover.Network{
			{Interface: "en0", Prefix: netip.MustParsePrefix("192.168.1.0/24"), Local: netip.MustParseAddr("192.168.1.42")},
			{Interface: "bridge0", Prefix: netip.MustParsePrefix("172.17.0.0/16"), Local: netip.MustParseAddr("172.17.0.1")},
		}, nil
	}
	err := buildError(t, env, "--local-network")
	if !errors.Is(err, targets.ErrTooMany) {
		t.Fatalf("err = %v, want the limit's own refusal", err)
	}
	for _, want := range []string{
		"192.168.1.0/24 on en0 (a block of 256 addresses)", "172.17.0.0/16 on bridge0 (a block of 65536 addresses)",
		"than the 65536 a run may cover", "-e NAME", "name the range to sweep as a target", "raise --max-targets",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal lacks %q: %v", want, err)
		}
	}
	if strings.Contains(err.Error(), "172.17.0.2-") || strings.Contains(err.Error(), "limit left") {
		t.Errorf("the refusal names a range the operator never typed: %v", err)
	}
	// With the interface named already, -e is not offered again, and one
	// interface within the limit is swept.
	named := buildError(t, env, "--local-network", "-e", "bridge0", "--max-targets", "1000")
	if !errors.Is(named, targets.ErrTooMany) || strings.Contains(named.Error(), "-e NAME") {
		t.Errorf("err = %v", named)
	}
	if p := build(t, env, "--local-network", "-e", "en0"); len(p.Targets) != 253 {
		t.Errorf("the sweep of en0 alone covers %d addresses, want 253", len(p.Targets))
	}
	// A range the operator did type keeps the parser's own message.
	typed := buildError(t, env, "--local-network", "172.17.0.0/16", "192.168.1.0/24")
	if !errors.Is(typed, targets.ErrTooMany) || !strings.Contains(typed.Error(), "192.168.1.0/24 holds 256 addresses") {
		t.Errorf("err = %v", typed)
	}
}

func TestLocalNetworkOnOneInterface(t *testing.T) {
	p := build(t, testEnv(nil, ""), "--local-network", "-e", "en0")
	if len(p.Local.Networks) != 2 || p.Local.Interface != "en0" || len(p.Notes) != 0 {
		t.Errorf("plan = %+v with notes %q, want the two networks of en0 and no word of en1", p.Local, p.Notes)
	}
	err := buildError(t, testEnv(nil, ""), "--local-network", "--interface", "en1")
	if !strings.Contains(err.Error(), "the interface en1 carries no network in a private or link-local range") ||
		!strings.Contains(err.Error(), "Name the range to sweep as a target") {
		t.Errorf("a sweep of an interface with only public addresses: %v", err)
	}
	named := build(t, testEnv(nil, ""), "--local-network", "-e", "en1", "203.0.113.0/30")
	if len(named.Targets) != 4 || named.Local.Enumerate {
		t.Errorf("a public range that is named is swept: %v", addresses(named))
	}
	err = buildError(t, testEnv(nil, ""), "-e", "eth9", "127.0.0.1")
	var usage *UsageError
	if !errors.As(err, &usage) || !strings.Contains(err.Error(), "lo0, en0, en1") {
		t.Errorf("an unknown interface: %v, want a usage error that lists the interfaces there are", err)
	}
}

func TestLocalNetworkAndTheAddressFamilies(t *testing.T) {
	// IPv6 only: no address to sweep one by one, the devices are found when
	// the run starts.
	six := build(t, testEnv(nil, ""), "--local-network", "-6")
	if len(six.Targets) != 0 || !six.Local.Enumerate {
		t.Errorf("an IPv6-only sweep planned %v", addresses(six))
	}
	// IPv4 only: the sweep of the private network and nothing else. The
	// request that finds IPv6 devices is IPv6 traffic, so the run must not
	// plan it.
	four := build(t, testEnv(nil, ""), "--local-network", "-4")
	if len(four.Targets) != 5 {
		t.Errorf("an IPv4-only sweep planned %v", addresses(four))
	}
	if four.Local.Enumerate {
		t.Error("an IPv4-only sweep planned to look for IPv6 devices, which sends an IPv6 request")
	}
	// Looking for no IPv6 device is not the same as naming targets: neither
	// sweep named one, and a sweep of a range the operator typed did.
	if four.Local.TargetsNamed || six.Local.TargetsNamed {
		t.Errorf("a sweep that named no target is planned as if it named one: -4 %v, -6 %v", four.Local.TargetsNamed, six.Local.TargetsNamed)
	}
	if named := build(t, testEnv(nil, ""), "--local-network", "-4", "192.168.1.0/30"); !named.Local.TargetsNamed || named.Local.Enumerate {
		t.Errorf("a sweep of a named range: targets named %v, looks for IPv6 devices %v; want true and false", named.Local.TargetsNamed, named.Local.Enumerate)
	}
	if both := build(t, testEnv(nil, ""), "--local-network"); !both.Local.Enumerate {
		t.Error("a sweep of both families did not plan to look for IPv6 devices")
	}
	// A machine whose only private network is IPv4 has nothing for -6.
	env := testEnv(nil, "")
	env.Networks = func() ([]discover.Network, error) {
		all, _ := testNetworks()
		return []discover.Network{all[0], all[1]}, nil
	}
	if err := buildError(t, env, "--local-network", "-6"); !strings.Contains(err.Error(), "IPv6 only was asked for") {
		t.Errorf("err = %v", err)
	}
}

func TestListingALocalNetworkSendsNothingAndNamesTheAddresses(t *testing.T) {
	p := build(t, testEnv(nil, ""), "-sL", "--local-network")
	if !p.ListOnly || len(p.Targets) != 5 {
		t.Errorf("plan = %+v", p)
	}
}

func TestLocalOptionsWithDiscoverySkipped(t *testing.T) {
	p := build(t, testEnv(nil, ""), "-Pn", "-PR", "-e", "en0", "--discovery-passes", "3", "127.0.0.1")
	if p.Scan.Local != (scan.LocalDiscovery{}) || len(p.Local.Networks) != 0 || p.Local.AttachedOnly {
		t.Errorf("with -Pn local discovery should be off: %+v %+v", p.Scan.Local, p.Local)
	}
	if len(p.Notes) != 1 || !strings.Contains(p.Notes[0], "Host discovery is skipped with -Pn, so -PR, --interface, --discovery-passes have no effect.") {
		t.Errorf("notes = %q", p.Notes)
	}
}

func TestLocalNetworkConflicts(t *testing.T) {
	for _, args := range [][]string{
		{"--local-network", "-Pn", "127.0.0.1"},
		{"--local-network", "-p", "80", "127.0.0.1"},
		{"--local-network", "-F"},
	} {
		var usage *UsageError
		if err := buildError(t, testEnv(nil, ""), args...); !errors.As(err, &usage) || !strings.Contains(err.Error(), "cannot be combined") {
			t.Errorf("%v: %v", args, err)
		}
	}
	// -sn says the same thing twice, which is no mistake.
	build(t, testEnv(nil, ""), "--local-network", "-sn", "127.0.0.1")
}

func TestNetworksThatCannotBeListed(t *testing.T) {
	env := testEnv(nil, "")
	env.Networks = func() ([]discover.Network, error) { return nil, errors.New("no interfaces in this test") }
	p := build(t, env, "127.0.0.1")
	if len(p.Local.Networks) != 0 || len(p.Notes) != 1 || !strings.Contains(p.Notes[0], "hosts are found by connection alone") {
		t.Errorf("an ordinary scan carries on by connection: %+v, notes %q", p.Local, p.Notes)
	}
	for _, args := range [][]string{{"--local-network"}, {"-PR", "127.0.0.1"}, {"-e", "en0", "127.0.0.1"}} {
		if err := buildError(t, env, args...); !strings.Contains(err.Error(), "no interfaces in this test") {
			t.Errorf("%v: %v, want the failure itself", args, err)
		}
	}
}

func TestParseLocalDiscoveryOptions(t *testing.T) {
	o := mustParse(t, "-PR", "-PE", "-e", "en0", "--discovery-passes=4", "--local-network", "127.0.0.1")
	if !o.NeighbourDiscovery || !o.EchoDiscovery || o.Interface != "en0" || o.DiscoveryPasses.or(0) != 4 || !o.LocalNetwork {
		t.Errorf("options = %+v", o)
	}
	for _, form := range [][]string{{"-een1"}, {"--interface", "en1"}, {"-interface=en1"}, {"-ne", "en1"}} {
		if got := mustParse(t, append(form, "127.0.0.1")...); got.Interface != "en1" {
			t.Errorf("%v: interface = %q", form, got.Interface)
		}
	}
	if o := mustParse(t, "-PS", "127.0.0.1"); !o.ConnectionDiscovery || o.DiscoveryPorts.Set {
		t.Errorf("-PS alone names connections and keeps the default ports: %+v", o)
	}
	for _, bad := range [][]string{{"--discovery-passes", "0"}, {"--discovery-passes", "11"}, {"-PR80"}, {"-e"}} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("%v was accepted", bad)
		}
	}
}

func TestWhatStaysRefusedAroundDiscovery(t *testing.T) {
	for option, want := range map[string]string{
		"--privileged":       "is not available",
		"-PO":                "is not available",
		"--send-eth":         "is not available",
		"--disable-arp-ping": "is not available",
		"--spoof-mac":        "is out of scope",
	} {
		_, err := Parse([]string{option, "127.0.0.1"})
		var refused *RefusedError
		if !errors.As(err, &refused) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want a refusal that says it %s", option, err, want)
		}
	}
	for _, letters := range []string{"PR", "PE", "PA", "PU", "PY", "PP", "PM", "e"} {
		if lookup.short[letters] == nil || lookup.refuseShort[letters] != nil {
			t.Errorf("-%s should be an option and no longer a refusal", letters)
		}
	}
	offered, _, _ := strings.Cut(Help("0.0.0"), "NOT OFFERED")
	for _, spelling := range []string{"-PR, --discovery-neighbours", "-PE, --discovery-echo", "-e NAME, --interface NAME", "--local-network"} {
		if !strings.Contains(offered, spelling) {
			t.Errorf("the help does not offer %q above the list of what is not offered", spelling)
		}
	}
}

func TestAddTargetsKeepsToTheRulesOfThePlan(t *testing.T) {
	found := []netip.Addr{
		netip.MustParseAddr("fe80::1%en0"), netip.MustParseAddr("fe80::2%en0"), netip.MustParseAddr("fe80::1%en0"),
		netip.MustParseAddr("fd00:db8::3"), netip.MustParseAddr("192.168.1.3"),
	}
	p := build(t, testEnv(nil, ""), "--local-network", "--exclude", "fe80::2", "--max-targets", "7")
	added, overLimit := p.AddTargets(found)
	if added != 2 || overLimit != 0 || p.Excluded != 1 {
		t.Errorf("added %d, %d over the limit, %d excluded; want 2, 0 and 1", added, overLimit, p.Excluded)
	}
	if got := addresses(p)[5:]; !slices.Equal(got, []string{"fe80::1%en0", "fd00:db8::3"}) {
		t.Errorf("added targets = %v", got)
	}
	if added, overLimit := p.AddTargets([]netip.Addr{netip.MustParseAddr("fd00:db8::4")}); added != 0 || overLimit != 1 {
		t.Errorf("a target past --max-targets: added %d, over the limit %d", added, overLimit)
	}
	four := build(t, testEnv(nil, ""), "--local-network", "-4")
	if added, _ := four.AddTargets(found); added != 0 {
		t.Errorf("an IPv4-only run took %d IPv6 device(s)", added)
	}
}
