package scan

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/packet"
	"github.com/cortextrace/raadmap/internal/targets"
)

// The tests in this file run the scans of packets RaadMap builds through
// the system's own sockets against this machine's IPv4 loopback address.
// They run where the tests may open raw sockets (as root, or with
// CAP_NET_RAW on Linux) and are skipped elsewhere; the scans are tested
// without a network in packetscans_test.go.

// packetScanOfThisMachine runs one scan of this machine with the system's
// transport and returns each record by transport and port, skipping the
// test where the transport may not be opened.
func packetScanOfThisMachine(t *testing.T, cfg Config, lists PortLists) (map[string]map[int]output.Record, output.Stats) {
	t.Helper()
	cfg.Rate, cfg.Concurrency, cfg.ConnectTimeout, cfg.ProbeTimeout = testRate, 16, time.Second, testProbeTimeout
	cfg.MaxRetries, cfg.ReportClosed, cfg.ReportFiltered = 1, true, true
	s, err := New(cfg)
	var refused *PrivilegeError
	if errors.As(err, &refused) {
		t.Skipf("this run may not open raw sockets: %s", refused.Help)
	}
	var unsupported *UnsupportedError
	if errors.As(err, &unsupported) {
		t.Skip(unsupported.Error())
	}
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var mu sync.Mutex
	got := map[string]map[int]output.Record{}
	stats := s.RunPorts(context.Background(), []targets.Target{{Addr: netip.MustParseAddr("127.0.0.1")}}, lists, func(r output.Record) {
		mu.Lock()
		defer mu.Unlock()
		if got[r.Protocol] == nil {
			got[r.Protocol] = map[int]output.Record{}
		}
		got[r.Protocol][r.Port] = r
	})
	return got, stats
}

// listening opens a TCP listener on the loopback address for the length of
// the test and returns its port, and the port of one it closed again.
func listening(t *testing.T) (open, closed int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	gone, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gone.Close()
	return ln.Addr().(*net.TCPAddr).Port, gone.Addr().(*net.TCPAddr).Port
}

// TestTheACKScanOfThisMachineReachesEveryPort checks that a listening and
// a closed port of this machine both answer an ACK with a reset, as RFC
// 9293 has them do, so both are unfiltered.
func TestTheACKScanOfThisMachineReachesEveryPort(t *testing.T) {
	open, closed := listening(t)
	got, _ := packetScanOfThisMachine(t, Config{Technique: TechniqueACK}, PortLists{TCP: []int{open, closed}})
	for _, port := range []int{open, closed} {
		if r := got[output.ProtocolTCP][port]; r.State != output.StateUnfiltered || r.Reason != output.ReasonReset {
			t.Errorf("port %d: %s (%s), want unfiltered (reset)", port, r.State, r.Reason)
		}
	}
}

// TestTheIPProtocolScanOfThisMachineReadsItsAnswers checks the protocols
// this machine's own system speaks (ICMP, TCP, UDP) are open, and that one
// it does not speak, from the range set aside for experiments (RFC 3692),
// is reported closed: the probe leaves by a socket of RaadMap's own
// protocol, so the system does not take it for a protocol in use here.
func TestTheIPProtocolScanOfThisMachineReadsItsAnswers(t *testing.T) {
	const experimental = 253
	got, _ := packetScanOfThisMachine(t, Config{ProtocolScan: true},
		PortLists{Protocols: []int{packet.ProtoICMP, packet.ProtoTCP, packet.ProtoUDP, experimental}})
	for _, n := range []int{packet.ProtoICMP, packet.ProtoTCP, packet.ProtoUDP} {
		if r := got[output.ProtocolIP][n]; r.State != output.StateOpen {
			t.Errorf("protocol %d: %s (%s), want open", n, r.State, r.Reason)
		}
	}
	if r := got[output.ProtocolIP][experimental]; r.State != output.StateClosed || r.Reason != output.ReasonProtocolUnreachable {
		t.Errorf("protocol %d: %s (%s), want closed (protocol-unreachable)", experimental, r.State, r.Reason)
	}
}

// TestTheSCTPScanOfThisMachineReadsAnAbort checks that a port of this
// machine with nothing behind it answers an INIT with an ABORT, where the
// system speaks SCTP; a system that does not is reported the protocol
// unreachable, and the test says so and stops.
func TestTheSCTPScanOfThisMachineReadsAnAbort(t *testing.T) {
	const nothingThere = 9
	got, stats := packetScanOfThisMachine(t, Config{SCTPScan: true}, PortLists{SCTP: []int{nothingThere}})
	r := got[output.ProtocolSCTP][nothingThere]
	if stats.SCTP.Filtered == 1 {
		t.Skipf("this system does not speak SCTP: port %d was %s (%s)", nothingThere, r.State, r.Reason)
	}
	if r.State != output.StateClosed || r.Reason != output.ReasonAbort {
		t.Errorf("port %d/sctp: %s (%s), want closed (abort)", nothingThere, r.State, r.Reason)
	}
}
