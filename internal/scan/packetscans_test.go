package scan

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/packet"
	"github.com/cortextrace/raadmap/internal/targets"
)

// Hosts of the in-memory network of lab_test.go, on a network reserved for
// documentation (RFC 5737).
const (
	labA = "192.0.2.31"
	labB = "192.0.2.32"
)

// Ports of the lab hosts: one that listens, one closed, one filtered.
const (
	labOpen     = 80
	labClosed   = 82
	labFiltered = 81
)

// labConfig is a configuration that scans the network l, listing every
// port in every state.
func labConfig(l *lab) Config {
	return Config{OpenTransport: l.open, ReportClosed: true, ReportFiltered: true}
}

// silentUDP is a UDP network on which nothing answers.
func silentUDP() *fakeUDP {
	return &fakeUDP{answer: func(fakeDatagram) ([]byte, syscall.Errno) { return nil, 0 }}
}

// wantStates checks the state and reason of each listed port of a host.
func wantStates(t *testing.T, got fakeScan, host, protocol string, want map[int][2]string) {
	t.Helper()
	for port, w := range want {
		var rec output.Record
		found := false
		for _, r := range got.records {
			if r.IP == host && r.Port == port && r.Protocol == protocol {
				rec, found = r, true
			}
		}
		if !found {
			t.Errorf("%s %d/%s: no record", host, port, protocol)
			continue
		}
		if rec.State != w[0] || rec.Reason != w[1] {
			t.Errorf("%s %d/%s: %s (%s), want %s (%s)", host, port, protocol, rec.State, rec.Reason, w[0], w[1])
		}
	}
}

// TestTheACKScanSaysWhichPortsAFilterLetsThrough scans a listening, a
// closed and a filtered port with ACKs. The first two answer alike, with a
// reset that returns the ACK's acknowledgement number as its sequence
// number, so both are unfiltered; the third is silent and filtered.
func TestTheACKScanSaysWhichPortsAFilterLetsThrough(t *testing.T) {
	l := newLab(map[string]labHost{labA: {openTCP: []int{labOpen}, filteredTCP: []int{labFiltered}}})
	cfg := labConfig(l)
	cfg.Technique = TechniqueACK
	got := scanFakeUDP(t, context.Background(), noDial(), silentUDP(), cfg, []string{labA}, PortLists{TCP: []int{labOpen, labFiltered, labClosed}})
	wantStates(t, got, labA, output.ProtocolTCP, map[int][2]string{
		labOpen:     {output.StateUnfiltered, output.ReasonReset},
		labClosed:   {output.StateUnfiltered, output.ReasonReset},
		labFiltered: {output.StateFiltered, output.ReasonNoAnswer},
	})
	h := got.host(t, labA)
	if h.Unfiltered != 2 || h.Filtered != 1 || h.Open != 0 || h.Closed != 0 || !h.Up {
		t.Errorf("host counts %+v, want 2 unfiltered and 1 filtered, up", h)
	}
	if got.stats.Unfiltered != 2 {
		t.Errorf("scan counts %d unfiltered, want 2", got.stats.Unfiltered)
	}
	for _, s := range l.sentOf(labA, packet.ProtoTCP) {
		h, _, _ := packet.ParseTCP(s.payload)
		if h.Flags != packet.FlagACK {
			t.Errorf("the ACK scan sent a segment with %s", h.Flags)
		}
	}
}

// TestAScanThatMapsAFilterListsThePortsThatStandOut runs the ACK scan with
// nothing asked to be shown. On a host with ports in both states, the ones
// in the less common state are listed and the rest only counted; on a host
// whose every port is in one state, none is listed; and --open lists none.
func TestAScanThatMapsAFilterListsThePortsThatStandOut(t *testing.T) {
	l := newLab(map[string]labHost{
		labA: {filteredTCP: []int{labFiltered}},
		labB: {},
	})
	cfg := Config{OpenTransport: l.open, Technique: TechniqueACK, MaxRetries: 1}
	list := PortLists{TCP: []int{labOpen, labFiltered, labClosed}}
	got := scanFakeUDP(t, context.Background(), noDial(), silentUDP(), cfg, []string{labA, labB}, list)
	var listed []string
	for _, r := range got.records {
		listed = append(listed, fmt.Sprintf("%s %d %s", r.IP, r.Port, r.State))
	}
	want := []string{fmt.Sprintf("%s %d %s", labA, labFiltered, output.StateFiltered)}
	if !slices.Equal(listed, want) {
		t.Errorf("listed %q, want %q", listed, want)
	}
	cfg.OpenOnly = true
	if quiet := scanFakeUDP(t, context.Background(), noDial(), silentUDP(), cfg, []string{labA}, list); len(quiet.records) != 0 {
		t.Errorf("--open listed %d port(s), want none", len(quiet.records))
	}
}

// TestTheHeldPortsLeaveOutTheMostCommonState checks the rule of takeHeld
// alone: the most common state of a transport is left out unless another
// ties it, a state with more than heldListed ports is left out, and each
// transport is judged on its own.
func TestTheHeldPortsLeaveOutTheMostCommonState(t *testing.T) {
	h := &hostState{}
	index := 0
	add := func(kind portKind, state portState, n int) {
		for range n {
			h.hold(kind, heldPort{index: index, state: state})
			index++
		}
	}
	add(kindTCP, stateUnfiltered, 40)
	add(kindTCP, stateFiltered, 3)
	add(kindProtocol, stateClosed, 2)
	add(kindProtocol, stateOpenFiltered, 2)
	add(kindProtocol, stateFiltered, heldListed+1)
	var got []portState
	for _, p := range h.takeHeld() {
		got = append(got, p.state)
	}
	want := []portState{stateFiltered, stateFiltered, stateFiltered, stateClosed, stateClosed, stateOpenFiltered, stateOpenFiltered}
	if !slices.Equal(got, want) {
		t.Errorf("listed %v, want %v", got, want)
	}
	if h.takeHeld() != nil {
		t.Error("the held ports were not forgotten once taken")
	}
}

// TestTheWindowScanReadsTheWindowOfTheReset scans the same ports of a host
// that offers a window in the reset of a listening port, and of one that,
// like most systems, offers none: only the first shows an open port.
func TestTheWindowScanReadsTheWindowOfTheReset(t *testing.T) {
	l := newLab(map[string]labHost{
		labA: {openTCP: []int{labOpen}, windowOpen: true},
		labB: {openTCP: []int{labOpen}},
	})
	cfg := labConfig(l)
	cfg.Technique = TechniqueWindow
	got := scanFakeUDP(t, context.Background(), noDial(), silentUDP(), cfg, []string{labA, labB}, PortLists{TCP: []int{labOpen, labClosed}})
	wantStates(t, got, labA, output.ProtocolTCP, map[int][2]string{
		labOpen:   {output.StateOpen, output.ReasonResetWindow},
		labClosed: {output.StateClosed, output.ReasonReset},
	})
	wantStates(t, got, labB, output.ProtocolTCP, map[int][2]string{
		labOpen:   {output.StateClosed, output.ReasonReset},
		labClosed: {output.StateClosed, output.ReasonReset},
	})
}

// TestTheFINACKScanLeavesASilentPortBetweenOpenAndFiltered scans a host
// that drops a FIN with ACK at a listening port, and one that answers it
// with a reset at every port as RFC 9293 asks.
func TestTheFINACKScanLeavesASilentPortBetweenOpenAndFiltered(t *testing.T) {
	l := newLab(map[string]labHost{
		labA: {openTCP: []int{labOpen}, dropFinAck: true},
		labB: {openTCP: []int{labOpen}},
	})
	cfg := labConfig(l)
	cfg.Technique = TechniqueMaimon
	cfg.MaxRetries = 1
	got := scanFakeUDP(t, context.Background(), noDial(), silentUDP(), cfg, []string{labA, labB}, PortLists{TCP: []int{labOpen, labClosed}})
	wantStates(t, got, labA, output.ProtocolTCP, map[int][2]string{
		labOpen:   {output.StateOpenFiltered, output.ReasonNoAnswer},
		labClosed: {output.StateClosed, output.ReasonReset},
	})
	wantStates(t, got, labB, output.ProtocolTCP, map[int][2]string{labOpen: {output.StateClosed, output.ReasonReset}})
	if h := got.host(t, labA); h.OpenFiltered != 1 || h.Closed != 1 {
		t.Errorf("host counts %+v, want 1 open|filtered and 1 closed", h)
	}
	if n := len(l.sentOf(labA, packet.ProtoTCP)); n != 3 {
		t.Errorf("%d segments were sent to %s, want the closed port's one and the silent port's two", n, labA)
	}
}

// TestTheSCTPScanReadsTheChunkThatAnswers scans an SCTP port that listens,
// one that does not and one behind a filter.
func TestTheSCTPScanReadsTheChunkThatAnswers(t *testing.T) {
	const diameter, m3ua, nothing = 3868, 2905, 9
	l := newLab(map[string]labHost{labA: {openSCTP: []int{diameter}, filteredSCTP: []int{m3ua}}})
	cfg := labConfig(l)
	cfg.SCTPScan = true
	got := scanFakeUDP(t, context.Background(), noDial(), silentUDP(), cfg, []string{labA}, PortLists{SCTP: []int{nothing, m3ua, diameter}})
	wantStates(t, got, labA, output.ProtocolSCTP, map[int][2]string{
		diameter: {output.StateOpen, output.ReasonInitAck},
		nothing:  {output.StateClosed, output.ReasonAbort},
		m3ua:     {output.StateFiltered, output.ReasonNoAnswer},
	})
	h := got.host(t, labA)
	if h.SCTP == nil || *h.SCTP != (output.PortCounts{Open: 1, Closed: 1, Filtered: 1}) {
		t.Errorf("SCTP counts %+v", h.SCTP)
	}
	if got.stats.SCTPPorts != 3 || got.stats.SCTP.Open != 1 {
		t.Errorf("scan totals %+v", got.stats)
	}
	if rec, _ := got.record(labA, diameter); rec.ServiceGuess != "diameter" {
		t.Errorf("port %d/sctp is guessed %q, want diameter", diameter, rec.ServiceGuess)
	}
}

// TestTheIPProtocolScanSaysWhichProtocolsAHostSpeaks asks a host that
// speaks ICMP, TCP and UDP, filters ESP and speaks nothing else.
func TestTheIPProtocolScanSaysWhichProtocolsAHostSpeaks(t *testing.T) {
	const gre, esp = 47, 50
	l := newLab(map[string]labHost{labA: {protocols: []int{packet.ProtoICMP, packet.ProtoTCP, packet.ProtoUDP}, filteredProtocols: []int{esp}, echo: true}})
	cfg := labConfig(l)
	cfg.ProtocolScan = true
	got := scanFakeUDP(t, context.Background(), noDial(), silentUDP(), cfg, []string{labA},
		PortLists{Protocols: []int{packet.ProtoICMP, packet.ProtoTCP, packet.ProtoUDP, gre, esp}})
	wantStates(t, got, labA, output.ProtocolIP, map[int][2]string{
		packet.ProtoICMP: {output.StateOpen, output.ReasonProtocolResponse},
		packet.ProtoTCP:  {output.StateOpen, output.ReasonProtocolResponse},
		packet.ProtoUDP:  {output.StateOpen, output.ReasonPortUnreachable},
		gre:              {output.StateClosed, output.ReasonProtocolUnreachable},
		esp:              {output.StateOpenFiltered, output.ReasonNoAnswer},
	})
	names := map[int]string{}
	for _, r := range got.records {
		names[r.Port] = r.Service
	}
	for n, want := range map[int]string{1: "icmp", 6: "tcp", 17: "udp", gre: "gre", esp: "esp"} {
		if names[n] != want {
			t.Errorf("protocol %d is named %q, want %q", n, names[n], want)
		}
	}
	h := got.host(t, labA)
	if h.Protocols == nil || *h.Protocols != (output.PortCounts{Open: 3, Closed: 1, OpenFiltered: 1}) {
		t.Errorf("protocol counts %+v", h.Protocols)
	}
}

// TestTheIPProtocolScanWaitsForAHostThatLimitsItsErrors scans a host that
// reports at most one protocol it does not speak every 20 milliseconds, at
// a rate far above that, as Linux does at one a second. The scan must read
// the limit from the late reports, space its probes out and keep asking,
// until every protocol the host refuses is reported closed and only the
// one a filter drops is left open|filtered.
func TestTheIPProtocolScanWaitsForAHostThatLimitsItsErrors(t *testing.T) {
	const dropped = 50
	l := newLab(map[string]labHost{labA: {
		protocols: []int{packet.ProtoICMP}, filteredProtocols: []int{dropped}, echo: true,
		errors: &errorLimit{interval: 20 * time.Millisecond},
	}})
	cfg := Config{OpenTransport: l.open, ProtocolScan: true, MaxRetries: 1}
	list := []int{packet.ProtoICMP, dropped}
	for p := 60; p < 90; p++ {
		list = append(list, p)
	}
	got := scanFakeUDP(t, context.Background(), noDial(), silentUDP(), cfg, []string{labA}, PortLists{Protocols: list})
	h := got.host(t, labA)
	if h.Protocols == nil || *h.Protocols != (output.PortCounts{Open: 1, Closed: 30, OpenFiltered: 1}) {
		t.Fatalf("protocol counts %+v, want 1 open, 30 closed and 1 open|filtered", h.Protocols)
	}
	slowed := false
	for _, format := range got.logs {
		slowed = slowed || strings.Contains(format, "limits the errors it sends")
	}
	if !slowed {
		t.Error("the scan never said it had slowed down for the host")
	}
	// Listed unasked: the one silent protocol among the many refused.
	wantStates(t, got, labA, output.ProtocolIP, map[int][2]string{dropped: {output.StateOpenFiltered, output.ReasonNoAnswer}})
}

// TestHostDiscoveryByPacketFindsWhatAnswers runs each method of host
// discovery by packet alone, against one host that answers it and one that
// does not, and checks that only the first is scanned.
func TestHostDiscoveryByPacketFindsWhatAnswers(t *testing.T) {
	cases := []struct {
		probe    Probe
		answers  labHost
		silent   labHost
		said     string
		udpReply syscall.Errno
	}{
		{Probe{Kind: ProbeACK}, labHost{}, labHost{dropACK: true}, "an ACK to port(s) 80", 0},
		{Probe{Kind: ProbeSCTP, Ports: []int{38412}}, labHost{}, labHost{filteredSCTP: []int{38412}}, "an SCTP INIT to port(s) 38412", 0},
		{Probe{Kind: ProbeEcho}, labHost{echo: true}, labHost{}, "an echo request", 0},
		{Probe{Kind: ProbeTimestamp}, labHost{timestamp: true}, labHost{echo: true}, "a timestamp request", 0},
		{Probe{Kind: ProbeMask}, labHost{mask: true}, labHost{echo: true}, "an address mask request", 0},
		{Probe{Kind: ProbeUDP}, labHost{}, labHost{}, "a UDP datagram to port(s) 33434", refusedErrnos[0]},
	}
	for _, c := range cases {
		t.Run(c.probe.Kind.option(), func(t *testing.T) {
			l := newLab(map[string]labHost{labA: c.answers, labB: c.silent})
			cfg := labConfig(l)
			cfg.Technique = TechniqueSYN
			cfg.Discover, cfg.SkipPortDiscovery, cfg.Probes = true, true, []Probe{c.probe}
			udp := &fakeUDP{answer: func(d fakeDatagram) ([]byte, syscall.Errno) {
				if d.host == labA {
					return nil, c.udpReply
				}
				return nil, 0
			}}
			got := scanFakeUDP(t, context.Background(), noDial(), udp, cfg, []string{labA, labB}, PortLists{TCP: []int{labOpen, labClosed, 83, 84, 85}})
			if !got.host(t, labA).Up || got.host(t, labB).Up {
				t.Errorf("up: %s %v, %s %v; want only %s", labA, got.host(t, labA).Up, labB, got.host(t, labB).Up, labA)
			}
			if said := cfg.DiscoveryMethods(); !strings.Contains(said, c.said) || strings.Contains(said, "port(s) 22") {
				t.Errorf("the methods are said as %q, want %q and no -PS", said, c.said)
			}
			for _, s := range l.sentOf(labB, packet.ProtoTCP) {
				if h, _, _ := packet.ParseTCP(s.payload); h.Flags.Has(packet.FlagSYN) {
					t.Errorf("a port of the host that did not answer was scanned: %s", h)
				}
			}
		})
	}
}

// TestThePacketDefaultFindsAHostThatAnswersOneMethod gives host discovery
// the default of a run that may send its own packets, and scans hosts that
// each answer one of its methods alone: an echo request, a SYN to port 443,
// a SYN to port 22, an ACK to port 80 at a host that drops a SYN there, a
// timestamp request. Each is found and scanned; a host that answers none
// is not. The scan tries more ports than discovery sends probes to, so
// discovery runs.
func TestThePacketDefaultFindsAHostThatAnswersOneMethod(t *testing.T) {
	const (
		echo, syn, ssh, ack, stamp, none = "192.0.2.41", "192.0.2.42", "192.0.2.46", "192.0.2.43", "192.0.2.44", "192.0.2.45"
	)
	scanned := []int{8080, 8081, 8082, 8083, 8084, 8085, 8086, 8087}
	without := func(ports ...int) []int {
		return slices.DeleteFunc(append(slices.Clone(scanned), DefaultDiscoveryPorts()...),
			func(p int) bool { return slices.Contains(ports, p) })
	}
	quiet := without()
	l := newLab(map[string]labHost{
		echo:  {filteredTCP: quiet, echo: true},
		syn:   {filteredTCP: without(discoveryHTTPS), openTCP: []int{discoveryHTTPS}},
		ssh:   {filteredTCP: without(discoverySSH), openTCP: []int{discoverySSH}},
		ack:   {filteredTCP: without(discoveryHTTP), dropSYN: []int{discoveryHTTP}},
		stamp: {filteredTCP: quiet, timestamp: true},
		none:  {filteredTCP: quiet},
	})
	cfg := labConfig(l)
	cfg.Technique, cfg.Discover, cfg.MaxRetries = TechniqueSYN, true, 0
	cfg.UsePacketDefault()
	if !cfg.Discovers(len(scanned)) {
		t.Fatalf("discovery is left out of a scan of %d ports", len(scanned))
	}
	got := scanFakeUDP(t, context.Background(), noDial(), silentUDP(), cfg, []string{echo, syn, ssh, ack, stamp, none}, PortLists{TCP: scanned})
	for host, by := range map[string]string{echo: output.FoundEcho, syn: output.FoundSYN, ssh: output.FoundSYN, ack: output.FoundACK, stamp: output.FoundTimestamp} {
		if h := got.host(t, host); !h.Up || h.FoundBy != by {
			t.Errorf("%s: up %v, found by %q; want up, found by %q", host, h.Up, h.FoundBy, by)
		}
	}
	if got.host(t, none).Up {
		t.Errorf("%s answered nothing and is up", none)
	}
	said := cfg.DiscoveryMethods()
	for _, want := range []string{"a SYN to port(s) 22, 80, 443, 445", "an echo request", "an ACK to port(s) 80", "a timestamp request"} {
		if !strings.Contains(said, want) {
			t.Errorf("the methods are said as %q, which lacks %q", said, want)
		}
	}
}

// TestThePacketDefaultNeverLosesASmallScan scans one port of a host that
// listens there and answers no discovery method. The packet default is
// RaadMap's choice, not the operator's, so a scan of fewer ports than it
// sends probes to goes straight to its ports, as a connection run does,
// and the host is found by its port. A method the operator named that asks
// what no port asks (-PE) still runs discovery on the same small scan.
func TestThePacketDefaultNeverLosesASmallScan(t *testing.T) {
	const scanned = 8080
	l := newLab(map[string]labHost{
		labA: {filteredTCP: DefaultDiscoveryPorts(), openTCP: []int{scanned}},
	})
	cfg := labConfig(l)
	cfg.Technique, cfg.Discover, cfg.MaxRetries = TechniqueSYN, true, 0
	cfg.UsePacketDefault()
	if cfg.Discovers(1) {
		t.Fatal("the packet default runs discovery before a scan of one port")
	}
	got := scanFakeUDP(t, context.Background(), noDial(), silentUDP(), cfg, []string{labA}, PortLists{TCP: []int{scanned}})
	if h := got.host(t, labA); !h.Up {
		t.Fatalf("%s listens on the scanned port and is reported down", labA)
	}
	named := labConfig(l)
	named.Technique, named.Discover = TechniqueSYN, true
	named.Probes = []Probe{{Kind: ProbeEcho}}
	if !named.Discovers(1) {
		t.Error("an echo request the operator named is left out of a scan of one port")
	}
}

// TestARejectedPortNamesTheReject scans, by SYN and by ACK, ports a filter
// rejects with each code of ICMP "destination unreachable" that a filter
// commonly sends. Each port is filtered for the reason its code names,
// and the host counts each reason once.
func TestARejectedPortNamesTheReject(t *testing.T) {
	codes := map[int]uint8{
		30: 0, 31: 1, 32: 2, 33: 3, 34: 9, 35: 10, 36: 13, 37: 99,
	}
	want := map[int]string{
		30: output.ReasonNetUnreachable, 31: output.ReasonHostUnreachable, 32: output.ReasonProtocolUnreachable,
		33: output.ReasonPortUnreachable, 34: output.ReasonNetProhibited, 35: output.ReasonHostProhibited,
		36: output.ReasonAdminProhibited, 37: output.ReasonUnreachable,
	}
	for _, technique := range []Technique{TechniqueSYN, TechniqueACK} {
		t.Run(technique.option(), func(t *testing.T) {
			l := newLab(map[string]labHost{labA: {rejectTCP: codes, openTCP: []int{labOpen}}})
			cfg := labConfig(l)
			cfg.Technique, cfg.MaxRetries = technique, 0
			list := []int{labOpen}
			for port := range codes {
				list = append(list, port)
			}
			slices.Sort(list)
			got := scanFakeUDP(t, context.Background(), noDial(), silentUDP(), cfg, []string{labA}, PortLists{TCP: list})
			states := map[int][2]string{}
			for port, reason := range want {
				states[port] = [2]string{output.StateFiltered, reason}
			}
			wantStates(t, got, labA, output.ProtocolTCP, states)
			rejected := got.host(t, labA).Rejected[output.ProtocolTCP]
			for _, reason := range want {
				if rejected[reason] != 1 {
					t.Errorf("the host counts %d port(s) rejected for %q, want 1: %v", rejected[reason], reason, rejected)
				}
			}
		})
	}
}

// TestARouteIsTracedHopByHop traces the route to a host two routers away
// by a SYN to the port the scan found open, and to one whose second router
// answers no expired probe by a datagram to the UDP port it reported
// closed, since none of its TCP ports answered.
func TestARouteIsTracedHopByHop(t *testing.T) {
	l := newLab(map[string]labHost{
		labA: {openTCP: []int{labOpen}, hops: 2},
		labB: {filteredTCP: []int{labOpen, labClosed}, closedUDP: []int{udpProbePort}, hops: 3, silentHop: 2},
	})
	cfg := labConfig(l)
	cfg.Technique, cfg.Traceroute, cfg.MaxRetries = TechniqueSYN, true, 0
	udp := &fakeUDP{answer: func(d fakeDatagram) ([]byte, syscall.Errno) {
		if d.host == labB {
			return nil, refusedErrnos[0]
		}
		return nil, 0
	}}
	got := scanFakeUDP(t, context.Background(), noDial(), udp, cfg, []string{labA, labB}, PortLists{TCP: []int{labOpen, labClosed}, UDP: []int{udpProbePort}})
	a := got.host(t, labA).Route
	if a == nil || a.Protocol != output.ProtocolTCP || a.Port != labOpen || !a.Reached || len(a.Hops) != 3 {
		t.Fatalf("route to %s: %+v", labA, a)
	}
	for i, want := range []string{"198.51.100.1", "198.51.100.2", labA} {
		if a.Hops[i].IP != want || a.Hops[i].TTL != i+1 {
			t.Errorf("hop %d: %+v, want %s", i+1, a.Hops[i], want)
		}
	}
	// The SYN-ACK of the hop that reached the host is answered with a reset.
	resets := 0
	for _, s := range l.sentOf(labA, packet.ProtoTCP) {
		if h, _, _ := packet.ParseTCP(s.payload); h.Flags.Has(packet.FlagRST) {
			resets++
		}
	}
	if resets == 0 {
		t.Errorf("the port that answered a trace's SYN was not reset")
	}
	b := got.host(t, labB).Route
	if b == nil || b.Protocol != output.ProtocolUDP || b.Port != udpProbePort || !b.Reached || len(b.Hops) != 4 || b.Hops[1].IP != "" {
		t.Fatalf("route to %s: %+v", labB, b)
	}
	lengths := map[uint8]uint16{}
	for _, s := range l.sentOf(labB, packet.ProtoUDP) {
		d, _, _ := packet.ParseUDP(s.payload)
		lengths[s.hops] = d.Length
	}
	if lengths[1] == lengths[2] || lengths[2] != routeLength(2) {
		t.Errorf("the datagrams of a trace are told apart by their length: %v", lengths)
	}
}

// TestARouteIsTracedByEchoWhenNoPortAnswered checks the choice of probe for
// a host up only by its answer to an echo request.
func TestARouteIsTracedByEchoWhenNoPortAnswered(t *testing.T) {
	l := newLab(map[string]labHost{labB: {filteredTCP: []int{labOpen, 83, 84, 85, 86, 87}, echo: true, hops: 3, silentHop: 2}})
	cfg := labConfig(l)
	cfg.Technique, cfg.Traceroute, cfg.MaxRetries = TechniqueSYN, true, 0
	cfg.Discover, cfg.SkipPortDiscovery, cfg.Probes = true, true, []Probe{{Kind: ProbeEcho}}
	got := scanFakeUDP(t, context.Background(), noDial(), silentUDP(), cfg, []string{labB}, PortLists{TCP: []int{labOpen, 83, 84, 85, 86, 87}})
	b := got.host(t, labB).Route
	if b == nil || b.Protocol != output.RouteICMP || !b.Reached || len(b.Hops) != 4 {
		t.Fatalf("route to %s: %+v", labB, b)
	}
	if b.Hops[1].IP != "" || b.Hops[0].IP != "198.51.100.1" || b.Hops[3].IP != labB {
		t.Errorf("hops %+v, want the second silent", b.Hops)
	}
	secondTries := 0
	for _, s := range l.sentOf(labB, packet.ProtoICMP) {
		if s.hops == 2 {
			secondTries++
		}
	}
	if secondTries != 2 {
		t.Errorf("the silent hop was asked %d times, want twice", secondTries)
	}
}

// TestARouteIsTracedByTheDiscoveryPortThatAnswered scans a host whose
// every scanned port is filtered and which answers no echo request, found
// by a UDP datagram of host discovery that it reported closed: the route is
// traced to that UDP port, which is known to answer, and reaches the host.
func TestARouteIsTracedByTheDiscoveryPortThatAnswered(t *testing.T) {
	const closedUDP = 161
	l := newLab(map[string]labHost{labA: {filteredTCP: []int{labOpen, 83, 84, 85, 86}, closedUDP: []int{closedUDP}, hops: 2}})
	cfg := labConfig(l)
	cfg.Technique, cfg.Traceroute, cfg.MaxRetries = TechniqueSYN, true, 0
	cfg.Discover, cfg.SkipPortDiscovery, cfg.Probes = true, true, []Probe{{Kind: ProbeUDP, Ports: []int{closedUDP}}}
	udp := &fakeUDP{answer: func(d fakeDatagram) ([]byte, syscall.Errno) {
		if d.port == closedUDP {
			return nil, refusedErrnos[0]
		}
		return nil, 0
	}}
	got := scanFakeUDP(t, context.Background(), noDial(), udp, cfg, []string{labA}, PortLists{TCP: []int{labOpen, 83, 84, 85, 86}})
	h := got.host(t, labA)
	if h.FoundBy != output.FoundUDP || h.FoundReason != output.ReasonPortUnreachable {
		t.Errorf("found by %q with %q, want a UDP datagram reported closed", h.FoundBy, h.FoundReason)
	}
	if r := h.Route; r == nil || r.Protocol != output.ProtocolUDP || r.Port != closedUDP || !r.Reached || len(r.Hops) != 3 {
		t.Fatalf("route to %s: %+v, want three hops by UDP to port %d", labA, r, closedUDP)
	}
}

// TestARunThatScansNoPortStillTracesTheRoute runs host discovery alone
// (-sn) with --traceroute: the host answers a SYN to a discovery port with
// a reset, and the route is traced by a SYN to that port.
func TestARunThatScansNoPortStillTracesTheRoute(t *testing.T) {
	l := newLab(map[string]labHost{labA: {hops: 2}})
	cfg := labConfig(l)
	cfg.Traceroute, cfg.Discover, cfg.DiscoveryOnly, cfg.DiscoveryPorts = true, true, true, []int{labClosed}
	got := scanFakeUDP(t, context.Background(), noDial(), silentUDP(), cfg, []string{labA}, PortLists{})
	h := got.host(t, labA)
	if h.FoundBy != output.FoundSYN || h.FoundReason != output.ReasonReset {
		t.Errorf("found by %q with %q, want a SYN answered with a reset", h.FoundBy, h.FoundReason)
	}
	if r := h.Route; r == nil || r.Protocol != output.ProtocolTCP || r.Port != labClosed || !r.Reached || len(r.Hops) != 3 {
		t.Fatalf("route to %s: %+v, want three hops by a SYN to port %d", labA, r, labClosed)
	}
}

// TestARouteIsTracedByTheSegmentThatReachedThePort scans a host two
// routers away whose filter drops a SYN to port 22 and lets every other
// segment through, by each technique that asks a port with a segment
// without SYN. The scan learnt that this segment, not a SYN, draws an
// answer, so the trace sends it again and reaches the host; no probe of
// the trace is a SYN.
func TestARouteIsTracedByTheSegmentThatReachedThePort(t *testing.T) {
	const port = 22
	for _, c := range []struct {
		technique Technique
		probe     string
		flags     packet.TCPFlags
	}{
		{TechniqueACK, output.RouteACK, packet.FlagACK},
		{TechniqueWindow, output.RouteACK, packet.FlagACK},
		{TechniqueMaimon, output.RouteFINACK, packet.FlagFIN | packet.FlagACK},
	} {
		t.Run(c.technique.option(), func(t *testing.T) {
			l := newLab(map[string]labHost{labA: {dropSYN: []int{port}, hops: 2}})
			cfg := labConfig(l)
			cfg.Technique, cfg.Traceroute, cfg.MaxRetries = c.technique, true, 0
			got := scanFakeUDP(t, context.Background(), noDial(), silentUDP(), cfg, []string{labA}, PortLists{TCP: []int{port}})
			r := got.host(t, labA).Route
			if r == nil || r.Protocol != output.ProtocolTCP || r.Probe != c.probe || r.Port != port || !r.Reached || len(r.Hops) != 3 {
				t.Fatalf("route: %+v, want three hops by %s to port %d", r, c.probe, port)
			}
			wantHops(t, r, labA)
			for _, sent := range l.sentOf(labA, packet.ProtoTCP) {
				if sent.hops == 0 {
					continue
				}
				if h, _, _ := packet.ParseTCP(sent.payload); h.Flags != c.flags {
					t.Errorf("a probe of the trace at hop %d carried %s, want %s", sent.hops, h.Flags, c.flags)
				}
			}
		})
	}
}

// wantHops checks that every hop of a route answered, the routers of the
// laboratory in turn and the host last: each router's error about the
// trace's probe was matched to the hop it was sent for.
func wantHops(t *testing.T, r *output.Route, host string) {
	t.Helper()
	for i, hop := range r.Hops {
		want := labRouter(i + 1).String()
		if i == len(r.Hops)-1 {
			want = host
		}
		if hop.IP != want || hop.TTL != i+1 {
			t.Errorf("hop %d: %+v, want %s", i+1, hop, want)
		}
	}
}

// TestAHostIsTracedByTheProbeOfDiscoveryThatFoundIt runs host discovery
// alone (-sn) against hosts two routers away that each answer one method
// only: an ACK to port 80 at a host that drops a SYN there, an INIT to an
// SCTP port, a timestamp request. Each route is traced by the probe that
// found the host, and reaches it.
func TestAHostIsTracedByTheProbeOfDiscoveryThatFoundIt(t *testing.T) {
	const web, sip = 80, 5060
	for _, c := range []struct {
		name  string
		host  labHost
		probe Probe
		want  output.Route
	}{
		{"ACK", labHost{dropSYN: []int{web}}, Probe{Kind: ProbeACK, Ports: []int{web}},
			output.Route{Protocol: output.ProtocolTCP, Probe: output.RouteACK, Port: web}},
		{"SCTP INIT", labHost{filteredTCP: []int{web}, openSCTP: []int{sip}}, Probe{Kind: ProbeSCTP, Ports: []int{sip}},
			output.Route{Protocol: output.ProtocolSCTP, Probe: output.RouteINIT, Port: sip}},
		{"timestamp", labHost{filteredTCP: []int{web}, timestamp: true}, Probe{Kind: ProbeTimestamp},
			output.Route{Protocol: output.RouteICMP, Probe: output.RouteTimestamp}},
	} {
		t.Run(c.name, func(t *testing.T) {
			c.host.hops = 2
			l := newLab(map[string]labHost{labA: c.host})
			cfg := labConfig(l)
			cfg.Traceroute, cfg.Discover, cfg.DiscoveryOnly, cfg.SkipPortDiscovery = true, true, true, true
			cfg.Probes = []Probe{c.probe}
			got := scanFakeUDP(t, context.Background(), noDial(), silentUDP(), cfg, []string{labA}, PortLists{})
			r := got.host(t, labA).Route
			if r == nil || r.Protocol != c.want.Protocol || r.Probe != c.want.Probe || r.Port != c.want.Port || !r.Reached || len(r.Hops) != 3 {
				t.Fatalf("route: %+v, want three hops by %s", r, c.want.TracedBy())
			}
			wantHops(t, r, labA)
		})
	}
}

// TestTheRouteProbeFollowsTheEvidenceInItsOrder holds routeProbeFor to the
// order its comment documents: each step is given with every later one,
// and must win over them.
func TestTheRouteProbeFollowsTheEvidenceInItsOrder(t *testing.T) {
	type lead func(h *hostState)
	tcp := func(port int, state portState, flags packet.TCPFlags) lead {
		return func(h *hostState) { h.noteLead(kindTCP, port, state, "", flags) }
	}
	steps := []struct {
		lead lead
		want routeProbe
	}{
		{tcp(10, stateOpen, packet.FlagSYN), routeProbe{proto: packet.ProtoTCP, port: 10, flags: packet.FlagSYN}},
		{tcp(11, stateClosed, packet.FlagSYN), routeProbe{proto: packet.ProtoTCP, port: 11, flags: packet.FlagSYN}},
		{tcp(12, stateUnfiltered, packet.FlagACK), routeProbe{proto: packet.ProtoTCP, port: 12, flags: packet.FlagACK}},
		{func(h *hostState) { h.noteLead(kindSCTP, 13, stateClosed, output.ReasonAbort, 0) }, routeProbe{proto: packet.ProtoSCTP, port: 13}},
		{func(h *hostState) { h.noteLead(kindUDP, 14, stateClosed, output.ReasonPortUnreachable, 0) }, routeProbe{proto: packet.ProtoUDP, port: 14}},
		{func(h *hostState) {
			h.noteLead(kindProtocol, packet.ProtoICMP, stateOpen, output.ReasonProtocolResponse, 0)
		},
			routeProbe{proto: packet.ProtoICMP, kind: packet.ICMPv4Echo}},
		{func(h *hostState) { h.noteFound(output.FoundACK, output.ReasonReset, 15) }, routeProbe{proto: packet.ProtoTCP, port: 15, flags: packet.FlagACK}},
		{func(*hostState) {}, routeProbe{proto: packet.ProtoUDP, port: udpProbePort}},
	}
	for i := range steps {
		h := newHostState(targets.Target{Addr: netip.MustParseAddr(labA)}, 0)
		for _, later := range steps[i:] {
			later.lead(h)
		}
		if got := h.routeProbeFor(); got != steps[i].want {
			t.Errorf("step %d: %+v, want %+v", i+1, got, steps[i].want)
		}
	}
	// A port that answered no segment, and a filtered one, are no lead.
	h := newHostState(targets.Target{Addr: netip.MustParseAddr(labA)}, 0)
	tcp(20, stateOpenFiltered, packet.FlagFIN|packet.FlagACK)(h)
	tcp(21, stateFiltered, packet.FlagSYN)(h)
	if got := h.routeProbeFor(); got.proto != packet.ProtoUDP {
		t.Errorf("a silent port was taken as a lead: %+v", got)
	}
}

// TestAPacketScanWithoutTheRightNamesWhatNeedsIt checks the refusal of a
// run that asks for several things that build packets.
func TestAPacketScanWithoutTheRightNamesWhatNeedsIt(t *testing.T) {
	cfg := Config{
		Rate: fakeRate, Concurrency: 1, ConnectTimeout: fakeTimeout, ProbeTimeout: fakeTimeout,
		Technique: TechniqueACK, SCTPScan: true, Probes: []Probe{{Kind: ProbeUDP}, {Kind: ProbeTimestamp}}, Traceroute: true,
		OpenTransport: func(func(packet.Reply)) (packet.Transport, error) { return nil, packet.ErrPermission },
	}
	_, err := New(cfg)
	var refused *PrivilegeError
	if !errors.As(err, &refused) {
		t.Fatalf("New = %v, want a PrivilegeError", err)
	}
	want := "an ACK scan (-sA), an SCTP INIT scan (-sY), host discovery by timestamp request (-PP) and a route trace (--traceroute) send packets"
	if !strings.Contains(err.Error(), want) {
		t.Errorf("the refusal says %q\nwant it to begin %q", err, want)
	}
	cfg.Technique, cfg.SCTPScan, cfg.Probes, cfg.Traceroute = TechniqueConnect, false, []Probe{{Kind: ProbeUDP}}, false
	if needs := cfg.PacketNeeds(); len(needs) != 0 {
		t.Errorf("host discovery by UDP needs %v; it sends through an ordinary socket", needs)
	}
}

// TestAHostThatAnswersNothingIsUpWhenToldTo scans, with host discovery
// skipped (-Pn), a host that drops every probe, by each technique whose
// silence is a state of its own. The host is up because it was told to
// be, and says so; with discovery on, the same host is down.
func TestAHostThatAnswersNothingIsUpWhenToldTo(t *testing.T) {
	for _, technique := range []Technique{TechniqueSYN, TechniqueMaimon} {
		t.Run(technique.option(), func(t *testing.T) {
			l := newLab(map[string]labHost{labA: {filteredTCP: []int{labOpen, labClosed}}})
			cfg := labConfig(l)
			cfg.Technique, cfg.MaxRetries = technique, 0
			got := scanFakeUDP(t, context.Background(), noDial(), silentUDP(), cfg, []string{labA}, PortLists{TCP: []int{labOpen, labClosed}})
			if h := got.host(t, labA); !h.Up || h.FoundBy != output.FoundAssumed || h.FoundReason != output.ReasonSkipDiscovery {
				t.Errorf("with discovery skipped: %+v, want up because -Pn said so", h)
			}
			cfg.Discover, cfg.SkipPortDiscovery, cfg.Probes = true, true, []Probe{{Kind: ProbeEcho}}
			got = scanFakeUDP(t, context.Background(), noDial(), silentUDP(), cfg, []string{labA}, PortLists{TCP: []int{labOpen, labClosed}})
			if h := got.host(t, labA); h.Up || h.FoundBy != "" {
				t.Errorf("with discovery on: %+v, want down", h)
			}
		})
	}
}
