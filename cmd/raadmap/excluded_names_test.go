package main

import (
	"testing"

	"github.com/cortextrace/raadmap/internal/ports"
)

// TestExcludedPortsReachNameLookup holds a run that scans no port to
// --exclude-ports: the resolver of names it builds carries the exclusions,
// so a name lookup leaves those ports alone.
func TestExcludedPortsReachNameLookup(t *testing.T) {
	for _, args := range [][]string{{"-sn", "192.168.1.3"}, {"--local-network"}} {
		p := plan(t, append(args, "--exclude-ports", "U:137,T:9100")...)
		r := resolverFor(p)
		if !r.Excluded.Has(ports.TCP, 9100) || !r.Excluded.Has(ports.UDP, 137) || r.Excluded.Has(ports.UDP, 9100) {
			t.Errorf("%v: the resolver does not carry the excluded ports as named", args)
		}
	}
}
