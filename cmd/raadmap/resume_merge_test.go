package main

import (
	"net/netip"
	"testing"

	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/targets"
)

// TestAContinuedScanAddsUpItsUDPPortsApart checks that the totals of a
// continued scan count the UDP ports of the addresses taken over and of
// those scanned now, apart from their TCP ports, as a scan run in one go
// counts them.
func TestAContinuedScanAddsUpItsUDPPortsApart(t *testing.T) {
	taken := output.Host{IP: "127.0.0.1", Up: true, Open: 1, Closed: 2,
		UDP: &output.PortCounts{Open: 1, Closed: 3, OpenFiltered: 1}}
	scannedNow := output.Host{IP: "127.0.0.2", Up: true, Closed: 3,
		UDP: &output.PortCounts{Closed: 2, Filtered: 1, OpenFiltered: 2}}
	earlier := &earlierScan{finished: map[string]output.Host{taken.IP: taken}}
	now := output.Stats{Hosts: 1, Ports: 3, UDPPorts: 5, Closed: 3,
		UDP: *scannedNow.UDP, HostDetails: []output.Host{scannedNow}}
	all := []targets.Target{{Addr: netip.MustParseAddr(taken.IP)}, {Addr: netip.MustParseAddr(scannedNow.IP)}}

	merged := earlier.merge(all, now)
	want := output.PortCounts{Open: 1, Closed: 5, Filtered: 1, OpenFiltered: 3}
	if merged.UDP != want || merged.UDPPorts != 5 {
		t.Errorf("UDP totals %+v of %d port(s) each, want %+v of 5", merged.UDP, merged.UDPPorts, want)
	}
	if merged.Open != 1 || merged.Closed != 5 || merged.Filtered != 0 || merged.Ports != 3 {
		t.Errorf("TCP totals open %d, closed %d, filtered %d of %d port(s), want 1, 5, 0 of 3",
			merged.Open, merged.Closed, merged.Filtered, merged.Ports)
	}
	if len(merged.HostDetails) != 2 || merged.HostDetails[0].UDP == nil || *merged.HostDetails[0].UDP != *taken.UDP {
		t.Errorf("the address taken over lost its UDP counts: %+v", merged.HostDetails)
	}
}
