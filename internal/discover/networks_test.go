package discover

import (
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/output"
)

// ethernet are the flags of an ordinary network interface that is up.
const ethernet = net.FlagUp | net.FlagBroadcast | net.FlagMulticast | net.FlagRunning

// prefixes parses interface addresses written as "address/length".
func prefixes(texts ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(texts))
	for i, text := range texts {
		out[i] = netip.MustParsePrefix(text)
	}
	return out
}

// testLinks is a machine with a wireless network, a wired network of
// public addresses, a tunnel, a disabled interface, an interface with no
// hardware address and the loopback interface.
func testLinks() []link {
	return []link{
		{name: "lo0", flags: net.FlagUp | net.FlagLoopback | net.FlagMulticast, addrs: prefixes("127.0.0.1/8", "::1/128")},
		{name: "en0", flags: ethernet, hardware: true, addrs: prefixes("192.168.1.42/24", "fe80::1c2:3ff:fe04:506/64", "fd00:db8::42/64")},
		{name: "en1", flags: ethernet, hardware: true, addrs: prefixes("203.0.113.9/28")},
		{name: "utun0", flags: net.FlagUp | net.FlagPointToPoint | net.FlagMulticast, addrs: prefixes("10.8.0.2/32")},
		{name: "en2", flags: net.FlagBroadcast | net.FlagMulticast, hardware: true, addrs: prefixes("10.0.0.5/8")},
		{name: "tap0", flags: ethernet, addrs: prefixes("172.16.0.1/16")},
		{name: "awdl0", flags: ethernet, hardware: true, addrs: prefixes("fe80::aa:bbff:fecc:dd/64")},
	}
}

func TestNetworksOfKeepsWhatHasNeighbours(t *testing.T) {
	networks := networksOf(testLinks())
	var got []string
	for _, n := range networks {
		got = append(got, n.String())
	}
	want := []string{
		"127.0.0.0/8 on lo0", "::1/128 on lo0",
		"192.168.1.0/24 on en0", "fe80::/64 on en0", "fd00:db8::/64 on en0",
		"203.0.113.0/28 on en1",
		"fe80::/64 on awdl0",
	}
	if !slices.Equal(got, want) {
		t.Errorf("networks:\n got %q\nwant %q", got, want)
	}
	if !networks[0].Loopback || networks[2].Loopback {
		t.Error("only the loopback interface's networks are marked as loopback")
	}
	if local := networks[3].Local; local.Zone() != "en0" {
		t.Errorf("a link-local address needs its interface as zone, got %s", local)
	}
	if local := networks[2].Local; local != netip.MustParseAddr("192.168.1.42") {
		t.Errorf("own address = %s", local)
	}
}

func TestSelect(t *testing.T) {
	networks := networksOf(testLinks())
	all, err := Select(networks, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != len(networks) {
		t.Errorf("%d networks chosen with no interface named, want all %d", len(all), len(networks))
	}
	one, err := Select(networks, "en1")
	if err != nil || len(one) != 1 || one[0].Interface != "en1" {
		t.Errorf("Select(en1) = %v, %v", one, err)
	}
	if lo, err := Select(networks, "lo0"); err != nil || len(lo) != 2 {
		t.Errorf("the loopback interface can be named: %v, %v", lo, err)
	}
	_, err = Select(networks, "eth9")
	if err == nil || !strings.Contains(err.Error(), "lo0, en0, en1, awdl0") {
		t.Errorf("an unknown interface should be refused with the ones there are: %v", err)
	}
	// The name is a word of the command line, repeated as every command
	// repeats one: written out, with a backslash of the user's own doubled.
	const typed = "En\x1b[2J\\0\u202e"
	_, err = Select(networks, typed)
	if err == nil || !strings.Contains(err.Error(), "named "+output.EchoQuoted(typed)+";") {
		t.Errorf("the refusal does not repeat the name as output.EchoQuoted writes it: %v", err)
	}
}

func TestSweepRangesCoverPrivateNetworksOnly(t *testing.T) {
	networks, _ := Select(networksOf(testLinks()), "")
	exprs, public := SweepRanges(networks)
	if want := []string{"192.168.1.1-192.168.1.41", "192.168.1.43-192.168.1.254"}; !slices.Equal(exprs, want) {
		t.Errorf("ranges = %q, want %q: the network, less its network address, its broadcast address and this machine", exprs, want)
	}
	if len(public) != 1 || public[0].String() != "203.0.113.0/28 on en1" {
		t.Errorf("networks of public addresses left out = %v", public)
	}
}

func TestHostRanges(t *testing.T) {
	cases := []struct {
		own  string
		want []string
	}{
		{"192.168.1.1/24", []string{"192.168.1.2-192.168.1.254"}},
		{"192.168.1.254/24", []string{"192.168.1.1-192.168.1.253"}},
		{"10.0.0.2/30", []string{"10.0.0.1"}},
		{"10.0.0.0/31", []string{"10.0.0.1"}},
		{"10.0.0.7/32", nil},
		{"169.254.10.20/16", []string{"169.254.0.1-169.254.10.19", "169.254.10.21-169.254.255.254"}},
	}
	for _, c := range cases {
		own := netip.MustParsePrefix(c.own)
		n := Network{Interface: "en0", Prefix: own.Masked(), Local: own.Addr()}
		if got := n.hostRanges(); !slices.Equal(got, c.want) {
			t.Errorf("%s: ranges = %q, want %q", c.own, got, c.want)
		}
	}
}

func TestSweepable(t *testing.T) {
	for prefix, want := range map[string]bool{
		"192.168.0.0/16": true, "10.0.0.0/8": true, "172.16.0.0/12": true, "169.254.0.0/16": true,
		"172.0.0.0/8": false, "192.0.0.0/8": false, "203.0.113.0/24": false, "100.64.0.0/10": false,
		"fd00:db8::/64": true, "fe80::/64": true, "2001:db8::/64": false,
	} {
		if got := (Network{Prefix: netip.MustParsePrefix(prefix)}).sweepable(); got != want {
			t.Errorf("%s: sweepable = %v, want %v", prefix, got, want)
		}
	}
}

func TestReservedAddresses(t *testing.T) {
	n := Network{Prefix: netip.MustParsePrefix("192.168.1.0/24")}
	for address, want := range map[string]bool{"192.168.1.0": true, "192.168.1.255": true, "192.168.1.1": false, "192.168.1.254": false} {
		if got := n.reserved(netip.MustParseAddr(address)); got != want {
			t.Errorf("%s: reserved = %v, want %v", address, got, want)
		}
	}
	pair := Network{Prefix: netip.MustParsePrefix("10.0.0.0/31")}
	if pair.reserved(netip.MustParseAddr("10.0.0.0")) || pair.reserved(netip.MustParseAddr("10.0.0.1")) {
		t.Error("a block of two addresses has neither a network nor a broadcast address")
	}
	v6 := Network{Prefix: netip.MustParsePrefix("fd00:db8::/64")}
	if v6.reserved(netip.MustParseAddr("fd00:db8::")) {
		t.Error("IPv6 has no broadcast address")
	}
}

func TestPrefixOf(t *testing.T) {
	_, block, _ := net.ParseCIDR("192.168.1.42/24")
	block.IP = net.ParseIP("192.168.1.42")
	if got, ok := prefixOf(block); !ok || got.String() != "192.168.1.42/24" {
		t.Errorf("prefixOf = %v, %v", got, ok)
	}
	mapped := &net.IPNet{IP: net.ParseIP("192.168.1.42"), Mask: net.CIDRMask(120, 128)}
	if got, ok := prefixOf(mapped); !ok || got.String() != "192.168.1.42/24" {
		t.Errorf("a mask in its 16-byte form: %v, %v", got, ok)
	}
	if _, ok := prefixOf(&net.IPNet{IP: net.IP{1, 2, 3}, Mask: net.CIDRMask(8, 32)}); ok {
		t.Error("an address of three bytes was accepted")
	}
}

func TestEngineAttached(t *testing.T) {
	networks := networksOf(testLinks())
	e := New(Config{Networks: networks})
	defer e.Close()
	for address, want := range map[string]bool{
		"192.168.1.7": true, "192.168.2.7": false, "203.0.113.3": true, "8.8.8.8": false,
		"fd00:db8::7": true, "fe80::7%en0": true, "fe80::7": false, "fe80::7%en9": false,
		"127.0.0.1": false, "::1": false,
	} {
		if got := e.Attached(netip.MustParseAddr(address)); got != want {
			t.Errorf("Attached(%s) = %v, want %v", address, got, want)
		}
	}
	withLoopback := New(Config{Networks: networks, Loopback: true})
	defer withLoopback.Close()
	if !withLoopback.Attached(netip.MustParseAddr("127.0.0.1")) || !withLoopback.Attached(netip.MustParseAddr("::1")) {
		t.Error("with loopback allowed, this machine's own loopback addresses count as attached")
	}
	if !e.Own(netip.MustParseAddr("192.168.1.42")) || e.Own(netip.MustParseAddr("192.168.1.43")) || !e.Own(netip.MustParseAddr("fe80::1c2:3ff:fe04:506%en0")) {
		t.Error("own addresses are not told from other devices'")
	}
	if withLoopback.Own(netip.MustParseAddr("127.0.0.1")) {
		t.Error("a loopback address is asked like any device, not passed over as this machine's own")
	}
}

// TestSystemNetworksCanBeRead lists this machine's own networks, which
// sends nothing.
func TestSystemNetworksCanBeRead(t *testing.T) {
	networks, err := SystemNetworks()
	if err != nil {
		t.Fatal(err)
	}
	loopback := false
	for _, n := range networks {
		if !n.Prefix.IsValid() || n.Interface == "" || !n.Local.IsValid() {
			t.Errorf("an incomplete network: %+v", n)
		}
		loopback = loopback || n.Loopback
	}
	if !loopback {
		t.Error("this machine's loopback network was not found")
	}
}
