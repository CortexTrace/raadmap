package names

import (
	"context"
	"net/netip"
	"net/url"
	"strconv"
	"testing"

	portset "github.com/cortextrace/raadmap/internal/ports"
	"github.com/cortextrace/raadmap/internal/probe"
)

// excludedSet returns the ports an --exclude-ports expression names.
func excludedSet(t *testing.T, expr string) portset.Excluded {
	t.Helper()
	sel, err := portset.ParseSelection(expr)
	if err != nil {
		t.Fatal(err)
	}
	return sel.Excluded()
}

// TestUPnPDoesNotFetchADescriptionOnAnExcludedPort holds the description
// fetch to the run's port exclusions: a search answer that points at a TCP
// port the operator excluded is not fetched, while the same device on a
// port left in is.
func TestUPnPDoesNotFetchADescriptionOnAnExcludedPort(t *testing.T) {
	device := newUPnPDevice(t, serveText(routerDescription), onItself)
	r := device.resolver()
	r.Excluded = excludedSet(t, "T:"+portOf(device.web.URL))
	names, _, _ := r.Lookup(context.Background(), netip.MustParseAddr("127.0.0.1"))
	if got := device.fetches.Load(); got != 0 || len(names) != 0 {
		t.Fatalf("an excluded port was fetched %d time(s), names %v", got, names)
	}
	// Excluding the port for UDP alone leaves the TCP fetch in place.
	r.Excluded = excludedSet(t, "U:"+portOf(device.web.URL))
	if names, _, _ := r.Lookup(context.Background(), netip.MustParseAddr("127.0.0.1")); len(names) != 1 {
		t.Fatalf("a port excluded for UDP alone stopped the TCP fetch: names %v", names)
	}
}

// TestADescriptionOnAFragilePortIsNotFetched holds the description fetch
// away from the fragile ports, where a printer prints what it is sent and
// a controller may stop: a device's answer cannot choose one.
func TestADescriptionOnAFragilePortIsNotFetched(t *testing.T) {
	for port := range probe.FragilePorts() {
		target, err := descriptionURL("http://127.0.0.1:"+strconv.Itoa(port)+"/", netip.MustParseAddr("127.0.0.1"))
		if err != nil {
			t.Fatal(err)
		}
		if new(Resolver).mayFetch(target) {
			t.Errorf("a description on fragile port %d would be fetched", port)
		}
	}
	plain, _ := url.Parse("http://127.0.0.1:49152/rootDesc.xml")
	if !new(Resolver).mayFetch(plain) {
		t.Error("a description on an ordinary port would not be fetched")
	}
}

// TestANameLookupSkipsAMethodWhosePortIsExcluded holds each datagram of
// the name lookup to the run's UDP exclusions: a method whose own port is
// excluded sends nothing, and the others still ask.
func TestANameLookupSkipsAMethodWhosePortIsExcluded(t *testing.T) {
	var rec recorder
	r := &Resolver{Wait: testWait, Without: []string{"reverse-dns"}, send: rec.send, Excluded: excludedSet(t, "U:137,1900")}
	_, _, _ = r.Lookup(context.Background(), netip.MustParseAddr("192.168.1.3"))
	if rec.count() != 1 || rec.questions[0].peer.Port() != mdnsPort {
		t.Fatalf("asked %d question(s): %+v; want the multicast DNS one alone", rec.count(), rec.questions)
	}
	// A port excluded for TCP alone leaves the datagrams in place.
	rec = recorder{}
	r.Excluded = excludedSet(t, "T:137,1900,5353")
	_, _, _ = r.Lookup(context.Background(), netip.MustParseAddr("192.168.1.3"))
	if rec.count() != 3 {
		t.Fatalf("asked %d question(s) with the ports excluded for TCP alone, want 3", rec.count())
	}
}
