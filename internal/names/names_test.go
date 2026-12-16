package names

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/internal/output"
)

// The signature local network discovery calls, for the package's function
// and for a resolver's method. The discovery code is written against it
// in another package; a change here must be made there too.
var (
	_ func(context.Context, netip.Addr) ([]output.DeviceName, Details, error) = Lookup
	_ func(context.Context, netip.Addr) ([]output.DeviceName, Details, error) = new(Resolver).Lookup
)

// wholeDevice starts stand-ins for every protocol on loopback and returns
// a resolver that asks them all.
func wholeDevice(t *testing.T) (*Resolver, *upnpDevice) {
	t.Helper()
	mdns := respond(t, func(request []byte) [][]byte { return [][]byte{withID(mdnsAnswer, request)} })
	netbios := respond(t, func(request []byte) [][]byte { return [][]byte{withID(nodeStatusAnswer, request)} })
	upnp := newUPnPDevice(t, serveText(routerDescription), onItself)
	dns := &fakeDNS{names: map[string][]string{"127.0.0.1": {"frontdesk.office.example."}}}
	return &Resolver{
		Wait: testWait, DNS: dns,
		ports: ports{mdns: mdns.port, netbios: netbios.port, ssdp: upnp.search.port},
	}, upnp
}

func TestLookupAsksEverySourceAndKeepsTheirOrder(t *testing.T) {
	resolver, _ := wholeDevice(t)
	names, details, err := resolver.Lookup(context.Background(), loopback)
	if err != nil {
		t.Fatal(err)
	}
	want := []output.DeviceName{
		{Name: "frontdesk.office.example", Source: output.NameReverseDNS},
		{Name: "printer-3f.local", Source: output.NameMDNS},
		{Name: "FRONTDESK", Source: output.NameNetBIOS},
		{Name: "Hallway Router", Source: output.NameUPnP},
	}
	if !slices.Equal(names, want) {
		t.Errorf("names %+v\nwant  %+v", names, want)
	}
	wantDetails := Details{Maker: "Example Networks", Model: "Gateway GW-200", Services: []string{"_http._tcp", "_ipp._tcp"}, Workgroup: "OFFICE"}
	if details.Maker != wantDetails.Maker || details.Model != wantDetails.Model || details.Workgroup != wantDetails.Workgroup || !slices.Equal(details.Services, wantDetails.Services) {
		t.Errorf("details %+v\nwant    %+v", details, wantDetails)
	}
}

func TestLookupAcceptsAnAddressWrittenAsIPv4InIPv6(t *testing.T) {
	resolver, _ := wholeDevice(t)
	names, _, err := resolver.Lookup(context.Background(), netip.MustParseAddr("::ffff:127.0.0.1"))
	if err != nil || len(names) != 4 {
		t.Errorf("names %+v, error %v; want the same four names", names, err)
	}
}

func TestFillWritesTheDevicesRecord(t *testing.T) {
	resolver, _ := wholeDevice(t)
	n := output.Neighbour{HardwareAddress: "3c:22:fb:01:02:03", Vendor: "kept", Methods: []string{output.MethodNeighbourTable}}
	if err := resolver.Fill(context.Background(), loopback, &n); err != nil {
		t.Fatal(err)
	}
	if len(n.Names) != 4 || n.Maker != "Example Networks" || n.Model != "Gateway GW-200" || n.Workgroup != "OFFICE" || len(n.Services) != 2 {
		t.Errorf("Fill gave %+v", n)
	}
	if n.HardwareAddress != "3c:22:fb:01:02:03" || n.Vendor != "kept" || len(n.Methods) != 1 {
		t.Errorf("Fill changed fields that are not its own: %+v", n)
	}
}

func TestLookupLeavesOutTheSourcesItIsToldTo(t *testing.T) {
	resolver, upnp := wholeDevice(t)
	resolver.Without = []string{output.NameUPnP, output.NameReverseDNS}
	names, details, err := resolver.Lookup(context.Background(), loopback)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if name.Source == output.NameUPnP || name.Source == output.NameReverseDNS {
			t.Errorf("a source that was left out answered: %+v", name)
		}
	}
	if len(names) != 2 || details.Maker != "" || len(upnp.search.received()) != 0 || len(resolver.DNS.(*fakeDNS).asked) != 0 {
		t.Errorf("names %+v, maker %q; the sources left out must not be asked at all", names, details.Maker)
	}
}

func TestLookupOfASilentDeviceReturnsNothingInBoundedTime(t *testing.T) {
	quiet := silent(t)
	resolver := &Resolver{Wait: 100 * time.Millisecond, DNS: &fakeDNS{}, ports: ports{mdns: quiet.port, netbios: quiet.port, ssdp: quiet.port}}
	started := time.Now()
	names, details, err := resolver.Lookup(context.Background(), loopback)
	if err != nil || len(names) != 0 || details.Maker != "" || details.Workgroup != "" || len(details.Services) != 0 {
		t.Errorf("names %+v, details %+v, error %v; want nothing and no error", names, details, err)
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Errorf("a silent device held the lookup for %s", elapsed)
	}
	if got := len(quiet.received()); got != 3 {
		t.Errorf("the device was sent %d datagrams; want three, one for each protocol", got)
	}
}

func TestLookupAsksOnlyTheResolverAboutAnAddressOutsideALocalNetwork(t *testing.T) {
	outside := []string{"203.0.113.9", "8.8.8.8", "100.64.0.1", "2001:db8::1"}
	for _, address := range outside {
		network := &recorder{}
		dns := &fakeDNS{}
		resolver := &Resolver{Wait: testWait, DNS: dns, send: network.send}
		if _, _, err := resolver.Lookup(context.Background(), netip.MustParseAddr(address)); err != nil {
			t.Fatal(err)
		}
		if network.count() != 0 {
			t.Errorf("%s: %d datagrams were sent to an address outside a local network", address, network.count())
		}
		if len(dns.asked) != 1 || dns.asked[0] != address {
			t.Errorf("%s: the resolver was asked %v", address, dns.asked)
		}
	}
	local := []string{"192.168.1.20", "10.1.2.3", "172.16.5.5", "169.254.10.10", "127.0.0.1", "fe80::1%en0", "fd12:3456::1"}
	for _, address := range local {
		network := &recorder{}
		resolver := &Resolver{Wait: testWait, DNS: &fakeDNS{}, send: network.send}
		if _, _, err := resolver.Lookup(context.Background(), netip.MustParseAddr(address)); err != nil {
			t.Fatal(err)
		}
		want := 3
		if netip.MustParseAddr(address).Is6() {
			want = 2 // NetBIOS is not asked over IPv6
		}
		if network.count() != want {
			t.Errorf("%s: %d questions were put to a local address; want %d", address, network.count(), want)
		}
		for _, q := range network.questions {
			if q.peer.Addr() != netip.MustParseAddr(address) {
				t.Errorf("%s: a question was sent to %s", address, q.peer)
			}
		}
	}
	network := &recorder{}
	named := &Resolver{Wait: testWait, DNS: &fakeDNS{}, send: network.send, AnyAddress: true}
	if _, _, err := named.Lookup(context.Background(), netip.MustParseAddr("203.0.113.9")); err != nil || network.count() != 3 {
		t.Errorf("with AnyAddress set %d questions were put (error %v); want three", network.count(), err)
	}
}

func TestLookupSendsEachQuestionToItsWellKnownPort(t *testing.T) {
	network := &recorder{}
	resolver := &Resolver{DNS: &fakeDNS{}, send: network.send}
	if _, _, err := resolver.Lookup(context.Background(), netip.MustParseAddr("192.168.1.20")); err != nil {
		t.Fatal(err)
	}
	var portsAsked []int
	for _, q := range network.questions {
		portsAsked = append(portsAsked, int(q.peer.Port()))
		if q.wait != DefaultWait {
			t.Errorf("the question to port %d waits %s; want %s", q.peer.Port(), q.wait, DefaultWait)
		}
	}
	slices.Sort(portsAsked)
	if !slices.Equal(portsAsked, []int{137, 1900, 5353}) {
		t.Errorf("ports asked: %v; want 137, 1900 and 5353", portsAsked)
	}
}

func TestLookupRefusesWhatIsNotOneDevicesAddress(t *testing.T) {
	network := &recorder{}
	resolver := &Resolver{DNS: &fakeDNS{}, send: network.send, AnyAddress: true}
	for _, address := range []netip.Addr{{}, netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("::"), netip.MustParseAddr("224.0.0.251"), netip.MustParseAddr("239.255.255.250"), netip.MustParseAddr("ff02::fb")} {
		if _, _, err := resolver.Lookup(context.Background(), address); !errors.Is(err, ErrNoAddress) {
			t.Errorf("Lookup(%v) gave %v; want ErrNoAddress", address, err)
		}
	}
	if network.count() != 0 {
		t.Errorf("%d datagrams were sent to addresses that are not one device's", network.count())
	}
}

func TestLookupStopsWhenTheContextEnds(t *testing.T) {
	quiet := silent(t)
	resolver := &Resolver{Wait: 30 * time.Second, DNS: &fakeDNS{}, ports: ports{mdns: quiet.port, netbios: quiet.port, ssdp: quiet.port}}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	started := time.Now()
	_, _, err := resolver.Lookup(ctx, loopback)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error %v; want context.Canceled", err)
	}
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		t.Errorf("the lookup went on for %s after its context ended", elapsed)
	}
}

func TestReverseKeepsOnlyWellFormedHostNames(t *testing.T) {
	dns := &fakeDNS{names: map[string][]string{"192.168.1.20": {
		"nas.home.example.",
		"NAS.home.example",      // the same name again
		"evil\x1b[31m.example.", // an escape sequence
		"two words.example.",    // a space
		"semi;colon.example.",   // shell punctuation
		strings.Repeat("a", 300) + ".example.",
		"",
		"second.home.example.",
		"third.home.example.",
		"fourth.home.example.",
		"fifth.home.example.", // past the bound on names from one source
	}}}
	resolver := &Resolver{DNS: dns, Without: []string{output.NameMDNS, output.NameNetBIOS, output.NameUPnP}}
	names, _, err := resolver.Lookup(context.Background(), netip.MustParseAddr("192.168.1.20"))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, name := range names {
		got = append(got, name.Name)
		if name.Source != output.NameReverseDNS {
			t.Errorf("source %q", name.Source)
		}
	}
	want := []string{"nas.home.example", "second.home.example", "third.home.example", "fourth.home.example"}
	if !slices.Equal(got, want) {
		t.Errorf("names %q; want %q", got, want)
	}
}

func TestReverseLookupIsBoundedInTime(t *testing.T) {
	resolver := &Resolver{DNS: stuckDNS{}, ReverseTimeout: 100 * time.Millisecond, Without: []string{output.NameMDNS, output.NameNetBIOS, output.NameUPnP}}
	started := time.Now()
	names, _, err := resolver.Lookup(context.Background(), netip.MustParseAddr("192.168.1.20"))
	if err != nil || len(names) != 0 {
		t.Errorf("names %+v, error %v", names, err)
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Errorf("a resolver that never answers held the lookup for %s", elapsed)
	}
}

// stuckDNS is a resolver that never answers.
type stuckDNS struct{}

// LookupAddr waits for the context to end.
func (stuckDNS) LookupAddr(ctx context.Context, _ string) ([]string, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestAnAnswerCountsOnlyFromTheDeviceAsked(t *testing.T) {
	asked := netip.MustParseAddrPort("192.168.1.20:5353")
	strict := question{peer: asked, samePort: true}
	lenient := question{peer: asked}
	tests := []struct {
		sender      string
		wantStrict  bool
		wantLenient bool
	}{
		{"192.168.1.20:5353", true, true},
		{"[::ffff:192.168.1.20]:5353", true, true},
		{"192.168.1.20:40000", false, true},
		{"192.168.1.21:5353", false, false},
		{"192.168.1.1:5353", false, false},
		{"[fe80::1]:5353", false, false},
	}
	for _, test := range tests {
		sender := netip.MustParseAddrPort(test.sender)
		if got := strict.from(sender); got != test.wantStrict {
			t.Errorf("an answer from %s to a question that needs the same port: %v; want %v", test.sender, got, test.wantStrict)
		}
		if got := lenient.from(sender); got != test.wantLenient {
			t.Errorf("an answer from %s to a question that does not: %v; want %v", test.sender, got, test.wantLenient)
		}
	}
	zoned := question{peer: netip.AddrPortFrom(netip.MustParseAddr("fe80::1%en0"), 5353), samePort: true}
	if !zoned.from(netip.MustParseAddrPort("[fe80::1%en0]:5353")) || !zoned.from(netip.MustParseAddrPort("[fe80::1]:5353")) {
		t.Error("an answer from a link-local device was not recognised")
	}
}

func TestThePackageLookupUsesTheDefaults(t *testing.T) {
	// The package's own Lookup has no settings to replace, so this asks it
	// only what needs no network: an address that is not one device's.
	if _, _, err := Lookup(context.Background(), netip.MustParseAddr("224.0.0.251")); !errors.Is(err, ErrNoAddress) {
		t.Errorf("error %v; want ErrNoAddress", err)
	}
	var n output.Neighbour
	if err := Fill(context.Background(), netip.Addr{}, &n); !errors.Is(err, ErrNoAddress) {
		t.Errorf("error %v; want ErrNoAddress", err)
	}
}
