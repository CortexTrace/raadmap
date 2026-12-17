package ifaces

import (
	"bytes"
	"errors"
	"net/netip"
	"runtime"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/colour"
)

func TestInterfacesListsTheLoopbackInterface(t *testing.T) {
	interfaces, err := Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, iface := range interfaces {
		if !iface.Loopback {
			continue
		}
		if iface.Name == "" || iface.Index == 0 {
			t.Errorf("the loopback interface has no name or number: %+v", iface)
		}
		for _, prefix := range iface.Addresses {
			if prefix.Addr().IsLoopback() {
				return
			}
		}
		t.Errorf("the loopback interface %s holds no loopback address: %v", iface.Name, iface.Addresses)
		return
	}
	t.Error("no loopback interface was listed")
}

// routedSystems are the systems whose routing table this package reads.
var routedSystems = []string{"darwin", "dragonfly", "freebsd", "linux", "netbsd", "openbsd", "windows"}

func TestRoutesReadsTheSystemsTable(t *testing.T) {
	routes, err := Routes()
	supported := false
	for _, system := range routedSystems {
		supported = supported || runtime.GOOS == system
	}
	if !supported {
		if !errors.Is(err, ErrRoutesUnavailable) {
			t.Fatalf("got %v, want ErrRoutesUnavailable on %s", err, runtime.GOOS)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	for i, route := range routes {
		if !route.Destination.IsValid() {
			t.Errorf("route %d has no destination: %+v", i, route)
		}
		if route.Destination != route.Destination.Masked() {
			t.Errorf("route %d names an address inside its block, not the block: %s", i, route.Destination)
		}
		if i > 0 && compareRoutes(routes[i-1], route) > 0 {
			t.Errorf("route %d (%s) is out of order after %s", i, route.Destination, routes[i-1].Destination)
		}
	}
}

func TestWriteShowsEveryColumn(t *testing.T) {
	interfaces := []Interface{
		{Name: "lo0", Index: 1, Up: true, Loopback: true, MTU: 16384, Addresses: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8"), netip.MustParsePrefix("::1/128")}},
		{Name: "en0", Index: 2, Up: false, MTU: 1500, HardwareAddress: "02:00:00:00:00:01"},
	}
	routes := []Route{
		{Destination: netip.MustParsePrefix("0.0.0.0/0"), Gateway: netip.MustParseAddr("192.0.2.1"), Interface: "en0", Metric: 100, HasMetric: true},
		{Destination: netip.MustParsePrefix("192.0.2.0/24"), Interface: "en0"},
	}
	var out bytes.Buffer
	Write(&out, colour.Off(), interfaces, routes, nil)
	want := `Interfaces of this machine (2):
NAME  STATE         MTU    HARDWARE ADDRESS   ADDRESSES
lo0   up, loopback  16384  -                  127.0.0.1/8, ::1/128
en0   down          1500   02:00:00:00:00:01  -

Routes of this machine (2):
DESTINATION   GATEWAY    INTERFACE  METRIC
0.0.0.0/0     192.0.2.1  en0        100
192.0.2.0/24  on link    en0        -
`
	if out.String() != want {
		t.Errorf("got:\n%s\nwant:\n%s", out.String(), want)
	}
}

func TestWriteSaysWhyRoutesAreMissingAndCleansNames(t *testing.T) {
	var out bytes.Buffer
	Write(&out, colour.Off(), []Interface{{Name: "bad\x1b[31mname", MTU: 1500}}, nil, ErrRoutesUnavailable)
	text := out.String()
	if strings.ContainsRune(text, '\x1b') {
		t.Errorf("an escape character of an interface's name reached the listing: %q", text)
	}
	if !strings.Contains(text, "Routes: not listed ("+ErrRoutesUnavailable.Error()+").") {
		t.Errorf("the listing does not say why the routes are missing:\n%s", text)
	}
}

// TestMTUTextWritesNoNegativeSize checks the all-ones MTU Windows gives its
// loopback interface, read as -1, is written like a missing value.
func TestMTUTextWritesNoNegativeSize(t *testing.T) {
	if got := mtuText(-1); got != orNone("") {
		t.Errorf("mtuText(-1) = %q, want %q", got, orNone(""))
	}
	if got := mtuText(1500); got != "1500" {
		t.Errorf("mtuText(1500) = %q", got)
	}
}
