package doclab

import (
	"context"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/internal/discover"
	"github.com/cortextrace/raadmap/internal/maker"
	"github.com/cortextrace/raadmap/internal/output"
)

// TestBuildRegistryNamesTheInventedMakers builds the laboratory's registry
// and looks up one address in each kind of block, and one in no block.
func TestBuildRegistryNamesTheInventedMakers(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "registry")
	if err := BuildRegistry(t.Context(), dir); err != nil {
		t.Fatal(err)
	}
	table, err := maker.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !table.Fetched().Equal(Built) {
		t.Errorf("the registry is stamped %s, want %s", table.Fetched(), Built)
	}
	for address, want := range map[string]string{
		gatewayHardware:     "Example Networks",
		"3c:22:fb:01:02:03": "Example Maker Ltd",
		"70:b3:d5:a0:10:01": "Small Block Studio",
		"fc:ff:ff:00:00:01": "",
		telephoneHardware:   "",
	} {
		if got, _ := table.Lookup(address); got != want {
			t.Errorf("the maker of %s = %q, want %q", address, got, want)
		}
	}
}

// TestTheScriptedNetworkShowsEveryKindOfDevice sweeps the scripted network
// with the Engine a run uses and checks that it holds what the examples are
// there to show: a device that answers an echo request, one that answers
// address resolution alone, one that names itself, one held from before the
// run, and an address nothing is at.
func TestTheScriptedNetworkShowsEveryKindOfDevice(t *testing.T) {
	engine, _ := discover.NewScripted(discover.Config{Networks: Networks(), Names: DeviceNames}, NetworkScript(time.Now()))
	defer engine.Close()
	var targets []discover.Target
	for _, address := range []string{gatewayAddr, telephoneAddr, printerAddr, rememberedAddr, "192.0.2.5"} {
		targets = append(targets, discover.Target{Addr: netip.MustParseAddr(address)})
	}
	findings := engine.Sweep(context.Background(), discover.Request{Targets: targets, Echo: true, Datagram: true, Names: true, Wait: time.Millisecond})
	if len(findings) != len(targets) {
		t.Fatalf("%d findings for %d targets", len(findings), len(targets))
	}
	for i, want := range []struct {
		what    string
		up      bool
		methods []string
	}{
		{"the gateway", true, []string{output.MethodEcho, output.MethodNeighbourTable}},
		{"the telephone", true, []string{output.MethodNeighbourTable}},
		{"the printer", true, []string{output.MethodEcho, output.MethodNeighbourTable}},
		{"the remembered device", false, []string{output.MethodNeighbourCache}},
	} {
		got := findings[i]
		if got.Up != want.up || got.Neighbour == nil || !slices.Equal(got.Neighbour.Methods, want.methods) {
			t.Errorf("%s: up %v with %+v, want up %v and found by %v", want.what, got.Up, got.Neighbour, want.up, want.methods)
		}
	}
	if nothing := findings[len(findings)-1]; nothing.Up || nothing.Neighbour != nil {
		t.Errorf("the address nothing is at: %+v, want it down with nothing learned", nothing)
	}
	if printer := findings[2].Neighbour; printer != nil && (len(printer.Names) != 2 || printer.Model != printerModel) {
		t.Errorf("the printer says %+v of itself, want its two names and its model", printer)
	}
	if reading := engine.TableReading(); reading.UnreadRows != unreadRows {
		t.Errorf("the table passed over %d row(s), want %d: the examples would carry no caveat", reading.UnreadRows, unreadRows)
	}
}
