package scan

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/cortextrace/raadmap/db"
	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/probe"
	"github.com/cortextrace/raadmap/internal/targets"
)

// fakeDatagram is one datagram the in-memory network was sent.
type fakeDatagram struct {
	host    string
	port    int
	payload []byte
	// nth counts the datagrams to this host and port, from 1.
	nth int
	// at is when it was sent, and wait how long the scan waited for its
	// answer at most.
	at   time.Time
	wait time.Duration
}

// fakeUDP is a network of UDP ports that exists only in memory. answer
// decides what a datagram draws: bytes for an answer, an error number for
// an ICMP report, or neither for silence.
type fakeUDP struct {
	answer func(d fakeDatagram) (data []byte, report syscall.Errno)
	// delay, when set, says how long an answer takes to come back. An
	// answer that takes longer than the scan waits is never seen.
	delay func(d fakeDatagram) time.Duration

	mu   sync.Mutex
	sent []fakeDatagram
}

// exchange is the exchangeFunc of the network.
func (f *fakeUDP) exchange(ctx context.Context, x exchange) ([]byte, error) {
	f.mu.Lock()
	d := fakeDatagram{host: x.to.Addr().String(), port: int(x.to.Port()), payload: x.payload, at: time.Now(), wait: x.timeout, nth: 1}
	for _, earlier := range f.sent {
		if earlier.host == d.host && earlier.port == d.port {
			d.nth++
		}
	}
	f.sent = append(f.sent, d)
	data, report := f.answer(d)
	var delay time.Duration
	if f.delay != nil {
		delay = f.delay(d)
	}
	f.mu.Unlock()
	if (report == 0 && data == nil) || delay >= x.timeout {
		// Silence, or an answer that comes after the scan stopped waiting.
		select {
		case <-time.After(x.timeout):
			return nil, &net.OpError{Op: "read", Net: "udp", Err: os.ErrDeadlineExceeded}
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if report != 0 {
		return nil, udpError(report)
	}
	return data, nil
}

// udpError wraps an error number the way the net package does for a read
// on a datagram socket.
func udpError(number syscall.Errno) error {
	return &net.OpError{Op: "read", Net: "udp", Err: os.NewSyscallError("read", number)}
}

// datagramsTo returns the datagrams sent to a host and port, in order.
func (f *fakeUDP) datagramsTo(host string, port int) []fakeDatagram {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []fakeDatagram
	for _, d := range f.sent {
		if d.host == host && d.port == port {
			out = append(out, d)
		}
	}
	return out
}

// udpRecord returns the UDP record for a host and port, if one was emitted.
func (fs fakeScan) udpRecord(ip string, port int) (output.Record, bool) {
	for _, r := range fs.records {
		if r.IP == ip && r.Port == port && r.Protocol == output.ProtocolUDP {
			return r, true
		}
	}
	return output.Record{}, false
}

// scanFakeUDP scans TCP and UDP ports of hosts on the in-memory networks.
// Fields of cfg left at zero get values that suit a fast test.
func scanFakeUDP(t *testing.T, ctx context.Context, tcp *fakeNet, udp *fakeUDP, cfg Config, hosts []string, lists PortLists) fakeScan {
	t.Helper()
	return scanFakeUDPWithRest(t, ctx, tcp, udp, cfg, hosts, lists, fakeRest)
}

// scanFakeUDPWithRest is scanFakeUDP with the rest a host is given before a
// try that must find its error allowance refilled set to rest, for a host
// whose limit is slower than fakeRest allows for.
func scanFakeUDPWithRest(t *testing.T, ctx context.Context, tcp *fakeNet, udp *fakeUDP, cfg Config, hosts []string, lists PortLists, rest time.Duration) fakeScan {
	t.Helper()
	if cfg.Rate == 0 {
		cfg.Rate = fakeRate
	}
	if cfg.Concurrency == 0 {
		cfg.Concurrency = 256
	}
	if cfg.ConnectTimeout == 0 {
		cfg.ConnectTimeout = fakeTimeout
	}
	cfg.ProbeTimeout = fakeTimeout
	var out fakeScan
	var mu sync.Mutex
	cfg.LogLevel = LogDebug
	cfg.Logf = func(_ int, format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		out.logs = append(out.logs, format)
		out.messages = append(out.messages, fmt.Sprintf(format, args...))
	}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if tcp != nil {
		s.dialTCP = tcp.dial
	}
	s.exchangeUDP = udp.exchange
	s.udpRest = rest
	tgts := make([]targets.Target, len(hosts))
	for i, h := range hosts {
		tgts[i] = targets.Target{Addr: netip.MustParseAddr(h)}
	}
	out.scanner = s
	out.stats = s.RunPorts(ctx, tgts, lists, func(r output.Record) {
		mu.Lock()
		defer mu.Unlock()
		out.records = append(out.records, r)
	})
	return out
}

// fakeRest is the rest the in-memory UDP hosts are given before a try that
// must find their error allowance refilled (Scanner.udpRest). It is longer
// than the interval of the limits most of them have, and shorter than the
// least spacing of a host seen limiting its errors (udpGapFloor), as the
// real rest is never shorter than the widest spacing. It is far shorter
// than the real rest, so that the tests stay quick.
const fakeRest = 50 * time.Millisecond

// Ports of the in-memory UDP hosts. None has a request of its own, so each
// is sent the datagram with nothing in it.
const (
	udpAnswering   = 40001
	udpRefusing    = 40002
	udpUnreachable = 40003
	udpSilent      = 40004
)

// fourStates answers one port in each of the four ways a UDP port can.
func fourStates(d fakeDatagram) ([]byte, syscall.Errno) {
	switch d.port {
	case udpAnswering:
		return []byte("pong"), 0
	case udpRefusing:
		return nil, refusedErrnos[0]
	case udpUnreachable:
		return nil, unreachableErrnos[0]
	default:
		return nil, 0
	}
}

// TestAUDPPortFallsIntoOneOfFourStates scans one port that answers, one the
// host reports closed, one the network reports unreachable and one that is
// silent, and checks each is counted and reported in its own state with
// the reason for it.
func TestAUDPPortFallsIntoOneOfFourStates(t *testing.T) {
	udp := &fakeUDP{answer: fourStates}
	lists := PortLists{UDP: []int{udpAnswering, udpRefusing, udpUnreachable, udpSilent}}
	cfg := Config{MaxRetries: 2, ReportClosed: true, ReportFiltered: true}
	got := scanFakeUDP(t, context.Background(), nil, udp, cfg, []string{hostA}, lists)

	h := got.host(t, hostA)
	if h.UDP == nil || *h.UDP != (output.PortCounts{Open: 1, Closed: 1, Filtered: 1, OpenFiltered: 1}) {
		t.Fatalf("UDP counts = %+v, want one port in each state", h.UDP)
	}
	if !h.Up || h.Open+h.Closed+h.Filtered != 0 {
		t.Errorf("host = %+v, want up with no TCP port counted", h)
	}
	want := map[int][2]string{
		udpAnswering:   {output.StateOpen, output.ReasonUDPResponse},
		udpRefusing:    {output.StateClosed, output.ReasonPortUnreachable},
		udpUnreachable: {output.StateFiltered, output.ReasonUnreachable},
		udpSilent:      {output.StateOpenFiltered, output.ReasonNoAnswer},
	}
	for port, w := range want {
		rec, ok := got.udpRecord(hostA, port)
		if !ok || rec.State != w[0] || rec.Reason != w[1] {
			t.Errorf("port %d: record %+v (found %v), want state %q for reason %q", port, rec, ok, w[0], w[1])
		}
	}
	if st := got.stats; st.Ports != 0 || st.UDPPorts != 4 || st.UDP.OpenFiltered != 1 || st.Open != 0 {
		t.Errorf("stats = %+v, want four UDP ports and no TCP port", st)
	}
	// Silence is retried as often as asked; an answer of any kind is not.
	if n := len(udp.datagramsTo(hostA, udpSilent)); n != 1+cfg.MaxRetries {
		t.Errorf("the silent port was sent %d datagrams, want %d", n, 1+cfg.MaxRetries)
	}
	for _, port := range []int{udpAnswering, udpRefusing, udpUnreachable} {
		if n := len(udp.datagramsTo(hostA, port)); n != 1 {
			t.Errorf("port %d was sent %d datagrams, want 1: it answered", port, n)
		}
	}
}

// TestSilentUDPPortsAreListedOnlyWhereTheySaySomething checks which silent
// ports get a line of their own without being asked for: the few silent
// ports of a host that reports its closed ones, and none of a host that is
// silent throughout, whose ports are counted instead.
func TestSilentUDPPortsAreListedOnlyWhereTheySaySomething(t *testing.T) {
	udp := &fakeUDP{answer: func(d fakeDatagram) ([]byte, syscall.Errno) {
		if d.host == hostA && d.port != udpSilent {
			return nil, refusedErrnos[0]
		}
		return nil, 0
	}}
	lists := PortLists{UDP: portRange(udpAnswering, udpAnswering+29)}
	got := scanFakeUDP(t, context.Background(), nil, udp, Config{}, []string{hostA, hostB}, lists)

	if rec, ok := got.udpRecord(hostA, udpSilent); !ok || rec.State != output.StateOpenFiltered {
		t.Errorf("the one silent port of a host that reports closed ports was not listed: %+v", rec)
	}
	a, b := got.host(t, hostA), got.host(t, hostB)
	if a.UDP.Closed != 29 || a.UDP.OpenFiltered != 1 || !a.Up {
		t.Errorf("host A = %+v with UDP %+v, want up, 29 closed and 1 open|filtered", a, a.UDP)
	}
	if b.UDP.OpenFiltered != 30 || b.FoundBy != output.FoundAssumed {
		t.Errorf("host B = %+v with UDP %+v, want up only as host discovery was skipped, and 30 open|filtered", b, b.UDP)
	}
	for _, rec := range got.records {
		if rec.IP == hostB {
			t.Errorf("a host silent on every port had a port listed: %+v", rec)
		}
	}
	if len(got.records) != 1 {
		t.Errorf("%d records, want the one silent port of host A", len(got.records))
	}

	// Asked for open ports only, the scan lists no silent port; asked for
	// filtered ports, it lists every one, of the silent host too.
	openOnly := scanFakeUDP(t, context.Background(), nil, udp, Config{OpenOnly: true}, []string{hostA, hostB}, lists)
	if len(openOnly.records) != 0 || openOnly.host(t, hostA).UDP.OpenFiltered != 1 {
		t.Errorf("open ports only: %d record(s), UDP %+v; want none listed and the silent port still counted",
			len(openOnly.records), openOnly.host(t, hostA).UDP)
	}
	all := scanFakeUDP(t, context.Background(), nil, udp, Config{ReportFiltered: true}, []string{hostA, hostB}, lists)
	if len(all.records) != 31 {
		t.Errorf("filtered ports asked for: %d record(s), want the 31 silent ports of both hosts", len(all.records))
	}
}

// throttledHost is a host that reports closed UDP ports, but no more often
// than once every interval, as a host that limits its ICMP errors does. A
// datagram that arrives sooner draws nothing.
type throttledHost struct {
	interval time.Duration
	// last is when the host last sent a report.
	last time.Time
	// silent are the ports it never reports: open or filtered ones.
	silent []int
	// report is the error number it reports a port with; zero means the
	// one for a closed port.
	report syscall.Errno
}

// answer is the answer function of a fakeUDP made of one such host.
func (h *throttledHost) answer(d fakeDatagram) ([]byte, syscall.Errno) {
	if slices.Contains(h.silent, d.port) || d.at.Sub(h.last) < h.interval {
		return nil, 0
	}
	h.last = d.at
	if h.report != 0 {
		return nil, h.report
	}
	return nil, refusedErrnos[0]
}

// TestThePaceAdaptsToAHostThatLimitsItsErrors scans a host that reports at
// most one closed port every 20 milliseconds, at a rate far above that. On
// the first try and the one retry asked for, almost every closed port is
// silent. The scan must notice that a retried port came back closed, space
// its datagrams out and keep trying, until every closed port has been
// reported closed and only the two ports that are silent for good are left
// open|filtered.
func TestThePaceAdaptsToAHostThatLimitsItsErrors(t *testing.T) {
	host := &throttledHost{interval: 20 * time.Millisecond, silent: []int{udpAnswering + 3, udpAnswering + 17}}
	udp := &fakeUDP{answer: host.answer}
	lists := PortLists{UDP: portRange(udpAnswering, udpAnswering+29)}
	got := scanFakeUDP(t, context.Background(), nil, udp, Config{MaxRetries: 1}, []string{hostA}, lists)

	h := got.host(t, hostA)
	if h.UDP.Closed != 28 || h.UDP.OpenFiltered != 2 {
		t.Fatalf("UDP counts = %+v, want 28 closed and 2 open|filtered: a closed port must not be mistaken for a silent one", h.UDP)
	}
	slowed := false
	for _, format := range got.logs {
		slowed = slowed || strings.Contains(format, "limits the errors it sends about closed UDP ports")
	}
	if !slowed {
		t.Error("the scan never said it had slowed down for the host")
	}
	// The ports that are silent for good were tried beyond the one retry
	// asked for, because the host was still turning silent ports closed.
	if n := len(udp.datagramsTo(hostA, host.silent[0])); n <= 2 {
		t.Errorf("a silent port was sent %d datagrams, want more than the first try and one retry", n)
	}
}

// TestThePaceAdaptsToAFilterThatLimitsItsRejections is the same scan of a
// host whose filter rejects every port with an ICMP error, under the same
// limit. Every port must end filtered, none open|filtered.
func TestThePaceAdaptsToAFilterThatLimitsItsRejections(t *testing.T) {
	host := &throttledHost{interval: 20 * time.Millisecond, report: unreachableErrnos[0]}
	udp := &fakeUDP{answer: host.answer}
	lists := PortLists{UDP: portRange(udpAnswering, udpAnswering+19)}
	got := scanFakeUDP(t, context.Background(), nil, udp, Config{MaxRetries: 1}, []string{hostA}, lists)
	if h := got.host(t, hostA); h.UDP.Filtered != 20 || h.UDP.OpenFiltered != 0 {
		t.Errorf("UDP counts = %+v, want all 20 ports filtered", h.UDP)
	}
}

// TestWithoutLateAnswersNoExtraRoundIsMade checks the other side: a host
// whose silent ports stay silent gets the retries asked for and no more.
func TestWithoutLateAnswersNoExtraRoundIsMade(t *testing.T) {
	udp := &fakeUDP{answer: fourStates}
	lists := PortLists{UDP: []int{udpRefusing, udpSilent}}
	got := scanFakeUDP(t, context.Background(), nil, udp, Config{MaxRetries: 1}, []string{hostA}, lists)
	if n := len(udp.datagramsTo(hostA, udpSilent)); n != 2 {
		t.Errorf("the silent port was sent %d datagrams, want the first try and one retry", n)
	}
	for _, format := range got.logs {
		if strings.Contains(format, "extra round") {
			t.Errorf("an extra round was made with no late answer: %q", format)
		}
	}
}

// TestEndUDPRoundWidensTheGapFromTheReplies checks the arithmetic of the
// pace: no late answer leaves it alone; late answers set the gap to the
// time the round took for each of them, never less than the floor or than
// twice the gap before, and never more than the limit.
func TestEndUDPRoundWidensTheGapFromTheReplies(t *testing.T) {
	start := time.Unix(1_700_000_000, 0)
	round := func(h *hostState, span time.Duration, late int) {
		h.pace.first, h.pace.last, h.pace.sent, h.pace.late = start, start.Add(span), 10, late
	}
	h := &hostState{}
	round(h, time.Second, 0)
	if slowed, gap := h.endUDPRound(udpGapCeiling); slowed || gap != 0 {
		t.Errorf("a round with no late answer: slowed %v, gap %s", slowed, gap)
	}
	round(h, time.Second, 4)
	if slowed, gap := h.endUDPRound(udpGapCeiling); !slowed || gap != 250*time.Millisecond {
		t.Errorf("four late answers in a second: slowed %v, gap %s, want 250ms", slowed, gap)
	}
	round(h, time.Second, 10)
	if _, gap := h.endUDPRound(udpGapCeiling); gap != 500*time.Millisecond {
		t.Errorf("a later round must at least double the gap: got %s, want 500ms", gap)
	}
	round(h, time.Hour, 1)
	if _, gap := h.endUDPRound(udpGapCeiling); gap != udpGapCeiling {
		t.Errorf("the gap passed its ceiling: %s", gap)
	}
	fresh := &hostState{}
	round(fresh, time.Millisecond, 5)
	if _, gap := fresh.endUDPRound(udpGapCeiling); gap != udpGapFloor {
		t.Errorf("the first gap is %s, want the floor %s", gap, udpGapFloor)
	}
}

// TestTheNewSpacingHoldsFromTheRoundsLastDatagram closes a round whose
// datagrams were booked with no spacing and which showed the host holding
// its errors back. The next datagram must keep the new spacing from the
// round's last one, not follow it at once under the spacing it was booked
// with.
func TestTheNewSpacingHoldsFromTheRoundsLastDatagram(t *testing.T) {
	start := time.Unix(1_700_000_000, 0)
	h := newHostState(targets.Target{Addr: netip.MustParseAddr(hostA)}, 4)
	h.reserveUDP(start)
	last := h.reserveUDP(start.Add(10 * time.Millisecond))
	h.noteSilence(1, 0, true)
	h.noteLateReport(1, time.Millisecond)
	slowed, gap := h.endUDPRound(udpGapCeiling)
	if !slowed || gap != udpGapFloor {
		t.Fatalf("the round slowed the host %v, to %s; want the floor, %s", slowed, gap, udpGapFloor)
	}
	if next := h.reserveUDP(last); next.Sub(last) < gap {
		t.Errorf("the next datagram follows the round's last by %s, want at least the new spacing, %s", next.Sub(last), gap)
	}
}

// TestARestHoldsTheNextDatagramBack checks restUDP: the host's next
// datagram is booked no sooner than the rest after its latest report, and
// a rest that is already over moves nothing.
func TestARestHoldsTheNextDatagramBack(t *testing.T) {
	report := time.Unix(1_700_000_000, 0)
	h := newHostState(targets.Target{Addr: netip.MustParseAddr(hostA)}, 4)
	h.noteReport(report)
	h.restUDP(time.Second)
	if slot := h.reserveUDP(report.Add(time.Millisecond)); slot.Sub(report) < time.Second {
		t.Errorf("the datagram after a rest of 1s was booked %s after the latest report", slot.Sub(report))
	}
	later := report.Add(time.Minute)
	h.restUDP(time.Second)
	if slot := h.reserveUDP(later); !slot.Equal(later) {
		t.Errorf("a rest already over held the datagram back to %s, want it sent at once", slot.Sub(later))
	}
}

// TestAMinimumRateBoundsTheGap checks that a caller's minimum rate keeps
// the scan from spacing a host's datagrams further apart than that rate.
func TestAMinimumRateBoundsTheGap(t *testing.T) {
	if got := (Config{}).udpGapLimit(); got != udpGapCeiling {
		t.Errorf("no minimum rate: limit %s, want %s", got, udpGapCeiling)
	}
	if got := (Config{MinRate: 50}).udpGapLimit(); got != 20*time.Millisecond {
		t.Errorf("a minimum of 50 a second: limit %s, want 20ms", got)
	}
}

// TestTCPAndUDPPortsAreScannedInOneRun scans a TCP port and a UDP port of
// the same number on one host and checks each transport is counted apart
// and reported under its own name.
func TestTCPAndUDPPortsAreScannedInOneRun(t *testing.T) {
	tcp := newFakeNet(func(_ string, port, _ int) fakeAnswer {
		if port == udpAnswering {
			return fakeOpen
		}
		return fakeRefused
	})
	udp := &fakeUDP{answer: fourStates}
	lists := PortLists{TCP: []int{udpAnswering, udpRefusing}, UDP: []int{udpAnswering, udpRefusing}}
	got := scanFakeUDP(t, context.Background(), tcp, udp, Config{}, []string{hostA}, lists)

	h := got.host(t, hostA)
	if h.Open != 1 || h.Closed != 1 || h.UDP == nil || h.UDP.Open != 1 || h.UDP.Closed != 1 {
		t.Fatalf("host = %+v with UDP %+v, want one open and one closed port of each transport", h, h.UDP)
	}
	if st := got.stats; st.Ports != 2 || st.UDPPorts != 2 || st.Open != 1 || st.UDP.Open != 1 {
		t.Errorf("stats = %+v", st)
	}
	var protocols []string
	for _, rec := range got.records {
		if rec.Port == udpAnswering && rec.State == output.StateOpen {
			protocols = append(protocols, rec.Protocol)
		}
	}
	slices.Sort(protocols)
	if !slices.Equal(protocols, []string{output.ProtocolTCP, output.ProtocolUDP}) {
		t.Errorf("open records of port %d are for %v, want one tcp and one udp", udpAnswering, protocols)
	}
	if done, total := got.scanner.Progress(); done != total || total != 4 {
		t.Errorf("progress %d of %d, want 4 of 4", done, total)
	}
}

// TestATCPScanCarriesNoUDPCounts checks that a scan of TCP ports alone says
// nothing of UDP: no counts on a host, none in the totals.
func TestATCPScanCarriesNoUDPCounts(t *testing.T) {
	tcp := newFakeNet(func(string, int, int) fakeAnswer { return fakeRefused })
	got := scanFake(t, context.Background(), tcp, Config{}, []string{hostA}, []int{80})
	if h := got.host(t, hostA); h.UDP != nil || got.stats.UDPPorts != 0 {
		t.Errorf("a TCP scan carries UDP counts: host %+v, stats %+v", h.UDP, got.stats)
	}
}

// Answers recorded from real services (db/observations), for the tests of
// identification.
const (
	corednsAnswer  = "TM\x80\x00\x00\x01\x00\x01\x00\x00\x00\x00\x07version\x04bind\x00\x00\x10\x00\x03\x07version\x04bind\x00\x00\x10\x00\x03\x00\x00\x00\x00\x00\x0f\x0eCoreDNS-1.12.0"
	netSNMPv3Reply = "0m\x02\x01\x030\x0f\x02\x02TM\x02\x03\x00\xff\xe3\x04\x01\x00\x02\x01\x03\x04!0\x1f\x04\x11\x80\x00\x1f\x88\x80I\xa1\xc2\x1a\xe1\xab\"k\x00\x00\x00\x00\x02\x01\x01\x02\x01\x05\x04\x00\x04\x00\x04\x0004"
	portDNS        = 53
	portSNMP       = 161
)

// identifyingConfig is a configuration with identification on and the
// built-in database.
func identifyingConfig(t *testing.T) Config {
	t.Helper()
	fdb, err := db.Load()
	if err != nil {
		t.Fatal(err)
	}
	return Config{Identify: true, DB: fdb, MaxRetries: 2}
}

// TestAnOpenUDPPortIsIdentifiedFromItsAnswer checks that the answer which
// shows a UDP port open is also what names its product and version, with
// no further datagram sent once the answer has done so.
func TestAnOpenUDPPortIsIdentifiedFromItsAnswer(t *testing.T) {
	udp := &fakeUDP{answer: func(d fakeDatagram) ([]byte, syscall.Errno) {
		return []byte(corednsAnswer), 0
	}}
	got := scanFakeUDP(t, context.Background(), nil, udp, identifyingConfig(t), []string{hostA}, PortLists{UDP: []int{portDNS}})
	rec, ok := got.udpRecord(hostA, portDNS)
	if !ok || rec.Service != "dns" || rec.Product != "CoreDNS" || rec.Version != "1.12.0" || rec.FingerprintID != "coredns-version-bind-udp" {
		t.Fatalf("record = %+v, want CoreDNS 1.12.0 identified over UDP", rec)
	}
	if rec.Evidence == nil || rec.Evidence.Probe != probe.IDUDPDNSVersion {
		t.Errorf("evidence = %+v, want the answer to the DNS request", rec.Evidence)
	}
	sent := udp.datagramsTo(hostA, portDNS)
	if len(sent) != 1 || !strings.Contains(string(sent[0].payload), "\x07version\x04bind") {
		t.Errorf("port 53 was sent %d datagram(s), want the one DNS question", len(sent))
	}
}

// TestAPortDeafToOneRequestIsAskedWithTheNext scans an SNMP port that
// ignores community requests and answers the SNMPv3 discovery message. The
// first try sends the community request and draws nothing; the retry sends
// the next request written for the port, which finds it open and names the
// agent.
func TestAPortDeafToOneRequestIsAskedWithTheNext(t *testing.T) {
	udp := &fakeUDP{answer: func(d fakeDatagram) ([]byte, syscall.Errno) {
		if strings.Contains(string(d.payload), "public") {
			return nil, 0
		}
		return []byte(netSNMPv3Reply), 0
	}}
	got := scanFakeUDP(t, context.Background(), nil, udp, identifyingConfig(t), []string{hostA}, PortLists{UDP: []int{portSNMP}})
	rec, ok := got.udpRecord(hostA, portSNMP)
	if !ok || rec.State != output.StateOpen || rec.Product != "Net-SNMP" || rec.Service != "snmp" {
		t.Fatalf("record = %+v, want the port open and Net-SNMP named from its engine ID", rec)
	}
	sent := udp.datagramsTo(hostA, portSNMP)
	if len(sent) < 2 || !strings.Contains(string(sent[0].payload), "public") || strings.Contains(string(sent[1].payload), "public") {
		t.Errorf("the port was not asked with a different request on its retry: %d datagram(s)", len(sent))
	}
}

// TestAUDPMatchCarriesItsDetail checks that what a fingerprint adds beyond
// product and version, here the version of the protocol and the state of
// the clock an NTP server states, reaches the record of a UDP port.
func TestAUDPMatchCarriesItsDetail(t *testing.T) {
	answer := append([]byte{0xe4}, make([]byte, 47)...)
	udp := &fakeUDP{answer: func(fakeDatagram) ([]byte, syscall.Errno) { return answer, 0 }}
	got := scanFakeUDP(t, context.Background(), nil, udp, identifyingConfig(t), []string{hostA}, PortLists{UDP: []int{123}})
	rec, _ := got.udpRecord(hostA, 123)
	if rec.Service != "ntp" || !strings.Contains(rec.Info, "NTP version 4") || !strings.Contains(rec.Info, "clock not synchronised") {
		t.Errorf("record = %+v, want an NTP server with its version and the state of its clock", rec)
	}
}

// TestAnUnknownUDPServiceKeepsItsAnswer checks that an open UDP port no
// fingerprint matches is reported as unknown, with the service its number
// is registered for as a guess and its answer kept for the reader.
func TestAnUnknownUDPServiceKeepsItsAnswer(t *testing.T) {
	udp := &fakeUDP{answer: func(fakeDatagram) ([]byte, syscall.Errno) { return []byte("not a dns message"), 0 }}
	got := scanFakeUDP(t, context.Background(), nil, udp, identifyingConfig(t), []string{hostA}, PortLists{UDP: []int{portDNS}})
	rec, _ := got.udpRecord(hostA, portDNS)
	if rec.Service != output.ServiceUnknown || rec.ServiceGuess != "domain" || len(rec.Answers) != 1 {
		t.Errorf("record = %+v, want an unknown service guessed as domain with its answer kept", rec)
	}
}

// TestAStoppedScanLeavesSilentUDPPortsUntested checks that a scan stopped
// before its retries were over does not call a silent port open|filtered:
// it did not finish asking, so the port has no outcome.
func TestAStoppedScanLeavesSilentUDPPortsUntested(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	udp := &fakeUDP{answer: func(d fakeDatagram) ([]byte, syscall.Errno) {
		if d.port == udpRefusing {
			cancel()
			return nil, refusedErrnos[0]
		}
		return nil, 0
	}}
	cfg := Config{MaxRetries: 3, ConnectTimeout: 200 * time.Millisecond}
	got := scanFakeUDP(t, ctx, nil, udp, cfg, []string{hostA}, PortLists{UDP: []int{udpRefusing, udpSilent}})
	if h := got.host(t, hostA); h.UDP.OpenFiltered != 0 {
		t.Errorf("a stopped scan reported %d port(s) open|filtered", h.UDP.OpenFiltered)
	}
}

// TestClassifyUDP checks how each way an exchange can end is read.
func TestClassifyUDP(t *testing.T) {
	timeout := &net.OpError{Op: "read", Err: os.ErrDeadlineExceeded}
	cases := []struct {
		name    string
		err     error
		stopped bool
		state   portState
		reason  string
		local   bool
		aborted bool
	}{
		{name: "an answer", state: stateOpen, reason: output.ReasonUDPResponse},
		{name: "port unreachable", err: udpError(refusedErrnos[0]), state: stateClosed, reason: output.ReasonPortUnreachable},
		{name: "host unreachable", err: udpError(unreachableErrnos[0]), state: stateFiltered, reason: output.ReasonUnreachable},
		{name: "silence", err: timeout, state: stateOpenFiltered, reason: output.ReasonNoAnswer},
		{name: "out of sockets", err: udpError(localErrnos[0]), local: true},
		{name: "stopped", err: context.Canceled, stopped: true, aborted: true},
	}
	for _, c := range cases {
		got := classifyUDP(c.err, c.stopped)
		if got.local != c.local || got.aborted != c.aborted {
			t.Errorf("%s: local %v aborted %v, want %v %v", c.name, got.local, got.aborted, c.local, c.aborted)
			continue
		}
		if !c.local && !c.aborted && (got.state != c.state || got.reason != c.reason) {
			t.Errorf("%s: state %s for reason %q, want %s for %q", c.name, stateName(got.state), got.reason, stateName(c.state), c.reason)
		}
	}
	for _, number := range udpUnreachableErrnos {
		if got := classifyUDP(udpError(number), false); got.state != stateFiltered {
			t.Errorf("error number %d: state %s, want filtered", number, stateName(got.state))
		}
	}
}

// TestADatagramIsStoppedByTheGuard checks that the system's exchange asks
// the guard that keeps the tests off the real network before it sends, for
// a port asked through a connected socket and for one asked through an
// unconnected one.
func TestADatagramIsStoppedByTheGuard(t *testing.T) {
	for _, peer := range notLoopbackPeers {
		to := netip.MustParseAddrPort(peer)
		for _, anyPort := range []bool{false, true} {
			message := stoppedBy(func() {
				_, _ = systemExchange(context.Background(), exchange{to: to, anyPort: anyPort, timeout: time.Millisecond})
			})
			if !strings.Contains(message, "scan: a datagram") {
				t.Errorf("a datagram to %s (any port %v) was not stopped by the guard (it said %q)", peer, anyPort, message)
			}
		}
	}
}

// TestPacketTraceOfAUDPScan checks that a UDP scan, which sends its
// datagrams through ordinary sockets, traces one line for each exchange
// with what was sent and how it ended.
func TestPacketTraceOfAUDPScan(t *testing.T) {
	udp := &fakeUDP{answer: fourStates}
	var mu sync.Mutex
	var lines []string
	cfg := Config{PacketTrace: func(line string) {
		mu.Lock()
		defer mu.Unlock()
		lines = append(lines, line)
	}}
	lists := PortLists{UDP: []int{udpAnswering, udpRefusing, udpUnreachable, udpSilent}}
	scanFakeUDP(t, context.Background(), nil, udp, cfg, []string{hostA}, lists)
	mu.Lock()
	defer mu.Unlock()
	for _, prefix := range []string{
		fmt.Sprintf("DGRM UDP %s:%d: 0 bytes sent, 4 answered: open (udp-response) after ", hostA, udpAnswering),
		fmt.Sprintf("DGRM UDP %s:%d: 0 bytes sent: closed (port-unreachable) after ", hostA, udpRefusing),
		fmt.Sprintf("DGRM UDP %s:%d: 0 bytes sent: filtered (unreachable) after ", hostA, udpUnreachable),
		fmt.Sprintf("DGRM UDP %s:%d: 0 bytes sent: open|filtered (no-answer) after ", hostA, udpSilent),
	} {
		if !slices.ContainsFunc(lines, func(line string) bool { return strings.HasPrefix(line, prefix) }) {
			t.Errorf("the trace lacks a line that begins %q:\n%s", prefix, strings.Join(lines, "\n"))
		}
	}
}

// TestAHalfOpenScanAndAUDPScanShareARun scans TCP ports half-open and UDP
// ports by datagram in one run, and checks each transport is read its own
// way: the TCP ports by the SYN's answer, with no connection made, and the
// UDP ports by the datagram's.
func TestAHalfOpenScanAndAUDPScanShareARun(t *testing.T) {
	w := newWire(portAnswers)
	dialler := noDial()
	udp := &fakeUDP{answer: fourStates}
	lists := PortLists{TCP: []int{wireOpen, wireClosed}, UDP: []int{udpAnswering, udpRefusing}}
	got := scanFakeUDP(t, context.Background(), dialler, udp, halfOpenConfig(w), []string{hostA}, lists)

	h := got.host(t, hostA)
	if h.Open != 1 || h.Closed != 1 {
		t.Errorf("TCP counts = open %d, closed %d, want 1 and 1", h.Open, h.Closed)
	}
	if h.UDP == nil || h.UDP.Open != 1 || h.UDP.Closed != 1 {
		t.Errorf("UDP counts = %+v, want one open and one closed", h.UDP)
	}
	for _, r := range got.records {
		want := map[string]string{output.ProtocolTCP: output.ReasonSynAck, output.ProtocolUDP: output.ReasonUDPResponse}[r.Protocol]
		if r.State == output.StateOpen && r.Reason != want {
			t.Errorf("open %s port %d has reason %q, want %q", r.Protocol, r.Port, r.Reason, want)
		}
	}
	if n := dialler.attemptsOnHost(hostA); n != 0 {
		t.Errorf("the half-open scan made %d connection(s), want none", n)
	}
}

// Ports of the off-port tests: one no request is written for, where an
// SNMP agent answers, and BACnet/IP's, which is fragile.
const (
	portSNMPElsewhere = 16100
	portBACnet        = 47808
)

// isRequest reports whether a datagram is the UDP request with the given
// ID, which for the off-port requests and the community reads is the same
// for every server but for its random parts.
func isRequest(t *testing.T, d fakeDatagram, id string) bool {
	t.Helper()
	req, ok := probe.DatagramByID(id)
	if !ok {
		t.Fatalf("no request %s", id)
	}
	built := req.Build(netip.AddrPortFrom(netip.MustParseAddr(d.host), uint16(d.port)))
	if id == probe.IDUDPSTUNBinding {
		return len(d.payload) == len(built) && bytes.Equal(d.payload[:8], built[:8])
	}
	return bytes.Equal(d.payload, built)
}

// requestIDs names the requests sent to a host and port, in order, by the
// ID of the request each datagram is.
func requestIDs(t *testing.T, udp *fakeUDP, host string, port int) []string {
	t.Helper()
	var out []string
	for _, d := range udp.datagramsTo(host, port) {
		id := "?"
		for _, req := range probe.Datagrams() {
			if isRequest(t, d, req.ID) {
				id = req.ID
				break
			}
		}
		out = append(out, id)
	}
	return out
}

// snmpAgentElsewhere answers the SNMPv3 discovery message, as an agent on
// a port of its own choosing does, and nothing else.
func snmpAgentElsewhere(t *testing.T) func(fakeDatagram) ([]byte, syscall.Errno) {
	return func(d fakeDatagram) ([]byte, syscall.Errno) {
		if isRequest(t, d, probe.IDUDPSNMPv3Engine) {
			return []byte(netSNMPv3Reply), 0
		}
		return nil, 0
	}
}

// TestASilentPortIsAskedInOtherProtocols scans an SNMP agent on a port no
// request is written for. The empty datagram draws nothing on every try;
// once the retries are over the off-port requests are sent, SNMPv3
// discovery first, which finds the port open and names the agent. The
// agent's protocol is then known, so the community reads follow and DNS
// and STUN are never sent.
func TestASilentPortIsAskedInOtherProtocols(t *testing.T) {
	udp := &fakeUDP{answer: snmpAgentElsewhere(t)}
	got := scanFakeUDP(t, context.Background(), nil, udp, identifyingConfig(t), []string{hostA}, PortLists{UDP: []int{portSNMPElsewhere}})
	rec, ok := got.udpRecord(hostA, portSNMPElsewhere)
	if !ok || rec.State != output.StateOpen || rec.Service != "snmp" || rec.Product != "Net-SNMP" {
		t.Fatalf("record = %+v, want the port open and Net-SNMP named", rec)
	}
	want := []string{probe.IDUDPEmpty, probe.IDUDPEmpty, probe.IDUDPEmpty,
		probe.IDUDPSNMPv3Engine, probe.IDUDPSNMPv2cGet, probe.IDUDPSNMPv1Get}
	if sent := requestIDs(t, udp, hostA, portSNMPElsewhere); !slices.Equal(sent, want) {
		t.Errorf("the port was sent %v, want %v", sent, want)
	}
}

// TestOffPortRequestsNeedIdentification checks that a scan that does not
// identify services sends a silent port nothing but its empty datagrams.
func TestOffPortRequestsNeedIdentification(t *testing.T) {
	udp := &fakeUDP{answer: snmpAgentElsewhere(t)}
	got := scanFakeUDP(t, context.Background(), nil, udp, Config{MaxRetries: 2}, []string{hostA}, PortLists{UDP: []int{portSNMPElsewhere}})
	if sent := requestIDs(t, udp, hostA, portSNMPElsewhere); !slices.Equal(sent, []string{probe.IDUDPEmpty, probe.IDUDPEmpty, probe.IDUDPEmpty}) {
		t.Errorf("the port was sent %v, want its three empty datagrams alone", sent)
	}
	if rec, ok := got.udpRecord(hostA, portSNMPElsewhere); ok && rec.State == output.StateOpen {
		t.Errorf("record = %+v, want the port left silent", rec)
	}
}

// TestAFragileUDPPortIsAskedOnlyItsOwnProtocol checks that a silent
// BACnet/IP port is sent no off-port request, and that
// --probe-fragile-ports lifts the rule.
func TestAFragileUDPPortIsAskedOnlyItsOwnProtocol(t *testing.T) {
	udp := &fakeUDP{answer: snmpAgentElsewhere(t)}
	scanFakeUDP(t, context.Background(), nil, udp, identifyingConfig(t), []string{hostA}, PortLists{UDP: []int{portBACnet}})
	for _, id := range requestIDs(t, udp, hostA, portBACnet) {
		if id != probe.IDUDPEmpty {
			t.Fatalf("the fragile port was sent %s", id)
		}
	}
	lifted := &fakeUDP{answer: snmpAgentElsewhere(t)}
	cfg := identifyingConfig(t)
	cfg.ProbeFragilePorts = true
	got := scanFakeUDP(t, context.Background(), nil, lifted, cfg, []string{hostA}, PortLists{UDP: []int{portBACnet}})
	if rec, _ := got.udpRecord(hostA, portBACnet); rec.Service != "snmp" {
		t.Errorf("with the rule lifted, record = %+v, want the agent found", rec)
	}
}

// TestAFilteredHostIsNotAskedInOtherProtocols scans a host silent on more
// ports than udpSilentListed: its silence is a filter's, and no off-port
// request is sent to any of them.
func TestAFilteredHostIsNotAskedInOtherProtocols(t *testing.T) {
	udp := &fakeUDP{answer: func(fakeDatagram) ([]byte, syscall.Errno) { return nil, 0 }}
	var ports []int
	for p := 40100; p <= 40100+udpSilentListed; p++ {
		ports = append(ports, p)
	}
	got := scanFakeUDP(t, context.Background(), nil, udp, identifyingConfig(t), []string{hostA}, PortLists{UDP: ports})
	for _, p := range ports {
		for _, id := range requestIDs(t, udp, hostA, p) {
			if id != probe.IDUDPEmpty {
				t.Fatalf("port %d of a filtered host was sent %s", p, id)
			}
		}
	}
	if !slices.ContainsFunc(got.messages, func(m string) bool { return strings.Contains(m, "not asked in other protocols") }) {
		t.Error("the scan does not say why the host's silent ports were not asked further")
	}
}

// TestAServiceThatAnswersAnythingIsAskedEachProtocolOnce scans a port that
// gives the same reply to every datagram. The reply to the empty datagram
// opens it; the off-port requests are then each sent once and, since no
// reply is in the protocol asked, no protocol's further requests follow.
func TestAServiceThatAnswersAnythingIsAskedEachProtocolOnce(t *testing.T) {
	udp := &fakeUDP{answer: func(fakeDatagram) ([]byte, syscall.Errno) { return []byte("hello"), 0 }}
	got := scanFakeUDP(t, context.Background(), nil, udp, identifyingConfig(t), []string{hostA}, PortLists{UDP: []int{portSNMPElsewhere}})
	want := []string{probe.IDUDPEmpty, probe.IDUDPSNMPv3Engine, probe.IDUDPDNSVersion, probe.IDUDPSTUNBinding}
	if sent := requestIDs(t, udp, hostA, portSNMPElsewhere); !slices.Equal(sent, want) {
		t.Errorf("the port was sent %v, want %v", sent, want)
	}
	if rec, _ := got.udpRecord(hostA, portSNMPElsewhere); rec.Service != output.ServiceUnknown {
		t.Errorf("record = %+v, want the service left unknown", rec)
	}
}

// TestAnEchoIsNotAnSNMPAgent scans a port that sends every datagram back
// as it came, as the echo service does. Its echo of the SNMPv3 discovery
// message is a request, not a report, and names no SNMP agent.
func TestAnEchoIsNotAnSNMPAgent(t *testing.T) {
	var (
		mu   sync.Mutex
		sent [][]byte
	)
	udp := &fakeUDP{answer: func(d fakeDatagram) ([]byte, syscall.Errno) {
		mu.Lock()
		sent = append(sent, append([]byte{}, d.payload...))
		mu.Unlock()
		return append([]byte{}, d.payload...), 0
	}}
	got := scanFakeUDP(t, context.Background(), nil, udp, identifyingConfig(t), []string{hostA}, PortLists{UDP: []int{7}})
	if rec, _ := got.udpRecord(hostA, 7); rec.Service != output.ServiceUnknown {
		t.Errorf("record = %+v, want an echo left unknown", rec)
	}
	// The echo must have been asked as an SNMP agent, or the test proves
	// nothing about the SNMP fingerprints.
	to := netip.AddrPortFrom(netip.MustParseAddr(hostA), 7)
	var discovery []byte
	for _, d := range probe.OffPortDatagrams() {
		if d.ID == probe.IDUDPSNMPv3Engine {
			discovery = d.Build(to)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if discovery == nil || !slices.ContainsFunc(sent, func(b []byte) bool { return bytes.Equal(b, discovery) }) {
		t.Fatalf("the SNMPv3 discovery request was not among the %d datagrams sent", len(sent))
	}
}

// TestUDPKeepsTheDetailsOfASecondAnswer replays the domain controller's two
// answers on UDP 389 (db/observations/samba-ad-dc-debian-13-389-udp.yaml):
// the root DSE names the product, and the LDAP ping, a generic match of
// the same service, states the site. The record keeps both.
func TestUDPKeepsTheDetailsOfASecondAnswer(t *testing.T) {
	raw, err := os.ReadFile("../../db/observations/samba-ad-dc-debian-13-389-udp.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var obs struct {
		Answers []struct{ Probe, Data string } `yaml:"answers"`
	}
	if err := yaml.Unmarshal(raw, &obs); err != nil {
		t.Fatal(err)
	}
	fdb, err := db.Load()
	if err != nil {
		t.Fatal(err)
	}
	ident := &Identifier{DB: fdb}
	res := Identification{Port: 389}
	for _, a := range obs.Answers {
		data, err := output.Unquote(a.Data)
		if err != nil {
			t.Fatal(err)
		}
		ident.record(&res, probe.Response{Probe: a.Probe, Data: data})
	}
	if res.Match == nil || res.Match.Generic {
		t.Fatalf("match = %+v, want the specific root DSE entry", res.Match)
	}
	info := withSameServiceDetails(ident, &res)
	if !strings.Contains(info, "site ") {
		t.Errorf("details = %q, want the LDAP ping's site kept beside %q", info, res.Match.Info)
	}
	if strings.Count(info, "domain lab.raadmap.test") > 1 {
		t.Errorf("details = %q repeat a detail both answers state", info)
	}
}
