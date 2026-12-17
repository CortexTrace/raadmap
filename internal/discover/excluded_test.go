package discover

import (
	"context"
	"testing"

	"github.com/cortextrace/raadmap/internal/ports"
)

// TestTheEmptyDatagramLeavesAnExcludedPortAlone holds the empty datagram
// of local network discovery to the run's port exclusions: with the
// discard port excluded for UDP no datagram is sent, and a port excluded
// for TCP alone changes nothing.
func TestTheEmptyDatagramLeavesAnExcludedPortAlone(t *testing.T) {
	for expr, want := range map[string]int{"U:9": 0, "T:9": 1} {
		sel, err := ports.ParseSelection(expr)
		if err != nil {
			t.Fatal(err)
		}
		e := newFakeEngine(t, Config{Excluded: sel.Excluded()})
		e.Sweep(context.Background(), Request{Targets: targets("192.168.1.7"), Datagram: true})
		if got := e.datagrams.sentTo("192.168.1.7"); got != want {
			t.Errorf("--exclude-ports %s: %d datagram(s) sent, want %d", expr, got, want)
		}
	}
}
