package discover

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/cortextrace/raadmap/internal/output"
)

// This file tests what a sweep reports of a device beyond its answers: the
// kind of its hardware address, and what the two optional lookups add.

// fakeVendors names the maker of every hardware address it is asked about,
// and says of every one that a maker assigned it: a lookup that is wrong
// about an address set locally.
type fakeVendors struct {
	asked []string
}

func (v *fakeVendors) lookup(hardwareAddress string) (vendor, kind string) {
	v.asked = append(v.asked, hardwareAddress)
	if hardwareAddress == "00:00:5e:00:53:09" {
		// An address this lookup cannot read: the Engine keeps its own
		// reading of the kind.
		return "", ""
	}
	if hardwareAddress[1] == '2' {
		return "Example Networks", output.AddressLocal
	}
	return "Example Networks", output.AddressUniversal
}

// fakeNames gives every device it is asked about a name, and then reports
// an error, as a lookup cut short does.
type fakeNames struct {
	mu    sync.Mutex
	asked []string
}

func (n *fakeNames) lookup(_ context.Context, addr netip.Addr, neighbour *output.Neighbour) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.asked = append(n.asked, addr.String()+" on "+neighbour.Interface)
	neighbour.Names = append(neighbour.Names, output.DeviceName{Name: "device-" + addr.String(), Source: output.NameMDNS})
	return context.DeadlineExceeded
}

// TestTheLookupsAreAskedOnlyWhatTheyCanAnswer checks the two optional
// lookups: the maker is asked for every hardware address and never named
// for one set locally, and a device is asked its names only when it
// answered, each after its turn in the caller's rate limit.
func TestTheLookupsAreAskedOnlyWhatTheyCanAnswer(t *testing.T) {
	vendors, names := &fakeVendors{}, &fakeNames{}
	table := []Entry{
		dated("192.168.1.1", "00:00:5e:00:53:01", time.Second),
		dated("192.168.1.2", "02:00:5e:00:53:02", time.Second),
		dated("192.168.1.3", "00:00:5e:00:53:03", -time.Hour),
		dated("192.168.1.5", "00:00:5e:00:53:09", time.Second),
	}
	e := newFakeEngine(t, Config{Vendors: vendors.lookup, Names: names.lookup}, table)
	paced := 0
	request := Request{
		Targets:  targets("192.168.1.1", "192.168.1.2", "192.168.1.3", "192.168.1.4", "192.168.1.5"),
		Datagram: true,
		Names:    true,
		Pace: func(context.Context) error {
			paced++
			return nil
		},
	}
	findings := e.Sweep(context.Background(), request)
	if findings[0].Neighbour.Vendor != "Example Networks" || findings[1].Neighbour.Vendor != "" {
		t.Errorf("makers = %q and %q; an address set locally names none", findings[0].Neighbour.Vendor, findings[1].Neighbour.Vendor)
	}
	if got := findings[4].Neighbour; got.AddressKind != output.AddressUniversal || got.Vendor != "" {
		t.Errorf("an address the lookup could not read: kind %q, maker %q; want the Engine's own reading and no maker", got.AddressKind, got.Vendor)
	}
	if want := []string{"00:00:5e:00:53:01", "02:00:5e:00:53:02", "00:00:5e:00:53:03", "00:00:5e:00:53:09"}; !slices.Equal(vendors.asked, want) {
		t.Errorf("the maker was asked for %v, want %v", vendors.asked, want)
	}
	slices.Sort(names.asked)
	if want := []string{"192.168.1.1 on en0", "192.168.1.2 on en0", "192.168.1.5 on en0"}; !slices.Equal(names.asked, want) {
		t.Errorf("names were asked of %v, want %v: only a device that answered", names.asked, want)
	}
	if got := findings[0].Neighbour.Names; len(got) != 1 || got[0].Name != "device-192.168.1.1" {
		t.Errorf("names = %+v; what a lookup wrote is kept whatever error it returns", got)
	}
	// One turn for each datagram, and one for each device asked its names.
	if sent := e.datagrams.total(); paced != sent+len(names.asked) {
		t.Errorf("the rate limit was waited on %d times for %d datagrams and %d name lookups", paced, sent, len(names.asked))
	}
}

// TestNamesAreAskedOnlyWhenTheSweepAsksForThem covers the sweep inside an
// ordinary scan: a device is found and its maker named, which costs the
// network nothing, but it is not sent the questions of a name lookup.
func TestNamesAreAskedOnlyWhenTheSweepAsksForThem(t *testing.T) {
	vendors, names := &fakeVendors{}, &fakeNames{}
	e := newFakeEngine(t, Config{Vendors: vendors.lookup, Names: names.lookup}, []Entry{dated("192.168.1.1", "00:00:5e:00:53:01", time.Second)})
	findings := e.Sweep(context.Background(), Request{Targets: targets("192.168.1.1"), Datagram: true})
	if !findings[0].Up || findings[0].Neighbour.Vendor != "Example Networks" {
		t.Fatalf("finding = %+v with %+v", findings[0], findings[0].Neighbour)
	}
	if len(names.asked) != 0 || len(findings[0].Neighbour.Names) != 0 {
		t.Errorf("names were asked of %v in a sweep that did not ask for them", names.asked)
	}
}

// TestNameLookupsStopWithTheScan covers an interrupted scan: no device is
// asked for its names once the context has ended.
func TestNameLookupsStopWithTheScan(t *testing.T) {
	names := &fakeNames{}
	e := newFakeEngine(t, Config{Names: names.lookup}, []Entry{dated("192.168.1.1", "00:00:5e:00:53:01", time.Second)})
	ctx, cancel := context.WithCancel(context.Background())
	findings := []Finding{{Addr: netip.MustParseAddr("192.168.1.1"), Up: true, Neighbour: &output.Neighbour{}}}
	cancel()
	e.describe(ctx, nil, findings)
	if len(names.asked) != 0 {
		t.Errorf("names were asked of %v after the scan was stopped", names.asked)
	}
}

func TestAddressKind(t *testing.T) {
	for hardware, want := range map[string]string{
		"00:00:5e:00:53:01": output.AddressUniversal,
		"3c:22:fb:01:02:03": output.AddressUniversal,
		"02:00:5e:00:53:01": output.AddressLocal,
		"da:a1:19:00:00:01": output.AddressLocal,
	} {
		if got := addressKind(mac(hardware)); got != want {
			t.Errorf("%s: kind = %q, want %q", hardware, got, want)
		}
	}
	if addressKind(nil) != "" {
		t.Error("no hardware address has no kind")
	}
}

// TestWhatALookupWritesIsBounded checks the limit on what a device may put
// into a report through the name lookup, and a registry through the vendor
// lookup: the formats other programs read write every value in full, so a
// device that calls itself ten thousand letters, or announces a thousand
// services, must be cut down before any writer sees it.
func TestWhatALookupWritesIsBounded(t *testing.T) {
	long := strings.Repeat("é", 5000)
	names := func(_ context.Context, _ netip.Addr, n *output.Neighbour) error {
		n.Maker, n.Model, n.Workgroup = long, long, long
		for range 1000 {
			n.Names = append(n.Names, output.DeviceName{Name: long, Source: long})
			n.Services = append(n.Services, long)
		}
		return nil
	}
	vendors := func(string) (string, string) { return long, "a kind this package does not know" }
	e := newFakeEngine(t, Config{Vendors: vendors, Names: names}, []Entry{dated("192.168.1.1", "00:00:5e:00:53:01", time.Second)})
	n := e.Sweep(context.Background(), Request{Targets: targets("192.168.1.1"), Datagram: true, Names: true})[0].Neighbour
	if n == nil {
		t.Fatal("the device was not reported")
	}
	if len(n.Names) != neighbourListLimit || len(n.Services) != neighbourListLimit {
		t.Errorf("%d names and %d services kept, want %d of each", len(n.Names), len(n.Services), neighbourListLimit)
	}
	values := []string{n.Vendor, n.Maker, n.Model, n.Workgroup, n.Names[0].Name, n.Names[0].Source, n.Services[0]}
	for i, value := range values {
		if len(value) == 0 || len(value) > neighbourFieldLimit || !utf8.ValidString(value) {
			t.Errorf("value %d is %d bytes (valid UTF-8: %v), want at most %d and cut between two characters",
				i, len(value), utf8.ValidString(value), neighbourFieldLimit)
		}
	}
	if n.AddressKind != output.AddressUniversal {
		t.Errorf("address kind = %q: a kind the lookup made up must not replace the reading of the address itself", n.AddressKind)
	}
}

// TestTheMakersNameIsBoundedWhereNoNameIsAsked covers the sweep inside an
// ordinary scan of ports, which asks no device its names. The bound on what
// a name lookup wrote is not applied there, so the maker's name must be cut
// where it is taken from the vendor lookup: a registry file somebody
// downloaded may hold a name of any length.
func TestTheMakersNameIsBoundedWhereNoNameIsAsked(t *testing.T) {
	long := strings.Repeat("é", 5000)
	vendors := func(string) (string, string) { return long, output.AddressUniversal }
	for _, c := range []struct {
		what string
		cfg  Config
		req  Request
	}{
		{"a sweep that asks for no names", Config{Vendors: vendors, Names: (&fakeNames{}).lookup}, Request{Datagram: true}},
		{"an Engine with no name lookup", Config{Vendors: vendors}, Request{Datagram: true, Names: true}},
	} {
		e := newFakeEngine(t, c.cfg, []Entry{dated("192.168.1.1", "00:00:5e:00:53:01", time.Second)})
		c.req.Targets = targets("192.168.1.1")
		n := e.Sweep(context.Background(), c.req)[0].Neighbour
		if n == nil {
			t.Fatalf("%s: the device was not reported", c.what)
		}
		if len(n.Names) != 0 {
			t.Fatalf("%s: names were asked, so this checked the bound of the name lookup and not the maker's own", c.what)
		}
		if got := n.Vendor; len(got) == 0 || len(got) > neighbourFieldLimit || !utf8.ValidString(got) {
			t.Errorf("%s: the maker's name is %d bytes (valid UTF-8: %v), want at most %d and cut between two characters",
				c.what, len(got), utf8.ValidString(got), neighbourFieldLimit)
		}
	}
}

func TestClampTextLeavesShortTextAlone(t *testing.T) {
	for _, text := range []string{"", "lab-printer.local", strings.Repeat("a", neighbourFieldLimit)} {
		if got := clampText(text); got != text {
			t.Errorf("clampText(%q) = %q", text, got)
		}
	}
}
