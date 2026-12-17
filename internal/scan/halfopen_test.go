package scan

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/db"
	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/packet"
	"github.com/cortextrace/raadmap/internal/targets"
)

// Ports of the in-memory wire's one host, each answering its own way.
const (
	wireOpen        = 80
	wireClosed      = 81
	wireMute        = 82
	wireBlocked     = 83
	wireStrayAnswer = 84
)

// portAnswers answers each of the ports above in its own way.
func portAnswers(_ string, port, _ int) wireAnswer {
	switch port {
	case wireOpen:
		return wireSynAck
	case wireClosed:
		return wireReset
	case wireBlocked:
		return wireUnreachable
	case wireStrayAnswer:
		return wireStray
	default:
		return wireSilent
	}
}

// halfOpenConfig is a configuration for a half-open scan of the wire.
func halfOpenConfig(w *wire) Config {
	return Config{Technique: TechniqueSYN, OpenTransport: w.open, ReportClosed: true, ReportFiltered: true}
}

// noDial is an in-memory network a half-open scan must not use: any
// connection through it is counted.
func noDial() *fakeNet {
	return newFakeNet(func(string, int, int) fakeAnswer { return fakeRefused })
}

// TestHalfOpenScanReadsTheStateFromTheReply sends a SYN to a port of each
// kind and checks the state and the reason each reply gives: a SYN-ACK
// opens, a reset closes, and an unreachable report or silence filters.
func TestHalfOpenScanReadsTheStateFromTheReply(t *testing.T) {
	w := newWire(portAnswers)
	dialler := noDial()
	cfg := halfOpenConfig(w)
	cfg.MaxRetries = 2
	got := scanFake(t, context.Background(), dialler, cfg, []string{hostA}, portRange(wireOpen, wireStrayAnswer))

	want := map[int][2]string{
		wireOpen:        {output.StateOpen, output.ReasonSynAck},
		wireClosed:      {output.StateClosed, output.ReasonReset},
		wireMute:        {output.StateFiltered, output.ReasonNoAnswer},
		wireBlocked:     {output.StateFiltered, output.ReasonAdminProhibited},
		wireStrayAnswer: {output.StateFiltered, output.ReasonNoAnswer},
	}
	for port, stateAndReason := range want {
		rec, ok := got.record(hostA, port)
		if !ok || rec.State != stateAndReason[0] || rec.Reason != stateAndReason[1] {
			t.Errorf("port %d: state %q for the reason %q (reported: %v), want %q for %q",
				port, rec.State, rec.Reason, ok, stateAndReason[0], stateAndReason[1])
		}
	}
	h := got.host(t, hostA)
	if !h.Up || h.Open != 1 || h.Closed != 1 || h.Filtered != 3 {
		t.Errorf("host = %+v, want up with 1 open, 1 closed and 3 filtered", h)
	}
	if got := h.Rejected[output.ProtocolTCP]; len(got) != 1 || got[output.ReasonAdminProhibited] != 1 {
		t.Errorf("rejected ports %v, want the one a filter rejected", h.Rejected)
	}
	if n := dialler.attemptsOnHost(hostA); n != 0 {
		t.Errorf("the half-open scan opened %d connection(s); it must open none", n)
	}
	if !w.closed {
		// The scanner is closed by its owner, not by a run.
		got.scanner.Close()
	}
	if !w.closed {
		t.Error("closing the scanner did not close its transport")
	}
}

// TestHalfOpenScanRetriesSilenceOnly checks that a port that answered,
// with a reset or an unreachable report, is never sent a second SYN, and
// that a silent one is sent one for every retry.
func TestHalfOpenScanRetriesSilenceOnly(t *testing.T) {
	w := newWire(portAnswers)
	cfg := halfOpenConfig(w)
	cfg.MaxRetries = 2
	scanFake(t, context.Background(), noDial(), cfg, []string{hostA}, portRange(wireOpen, wireStrayAnswer))
	for port, want := range map[int]int{wireOpen: 1, wireClosed: 1, wireBlocked: 1, wireMute: 3, wireStrayAnswer: 3} {
		if n := w.synsTo(hostA, port); n != want {
			t.Errorf("port %d was sent %d SYN(s), want %d", port, n, want)
		}
	}
}

// TestHalfOpenScanFindsAPortThatAnswersLate checks that the retry of a
// silent port can still find it open, as it does for a connection.
func TestHalfOpenScanFindsAPortThatAnswersLate(t *testing.T) {
	w := newWire(func(_ string, _, nth int) wireAnswer {
		if nth == 1 {
			return wireSilent
		}
		return wireSynAck
	})
	cfg := halfOpenConfig(w)
	cfg.MaxRetries = 1
	got := scanFake(t, context.Background(), noDial(), cfg, []string{hostA}, []int{wireOpen})
	if rec, ok := got.record(hostA, wireOpen); !ok || rec.State != output.StateOpen {
		t.Errorf("the port that answered the second SYN is %q, want open", rec.State)
	}
}

// TestHalfOpenScanResetsWhatItOpened checks what the scan sends: an
// ordinary SYN, and to the one port that answered SYN-ACK a reset whose
// sequence number is the one that port expects next, so the target frees
// the connection it had half set up. No other port is sent a reset.
func TestHalfOpenScanResetsWhatItOpened(t *testing.T) {
	w := newWire(portAnswers)
	scanFake(t, context.Background(), noDial(), halfOpenConfig(w), []string{hostA}, portRange(wireOpen, wireStrayAnswer))

	syn, ok := w.synTo(hostA, wireOpen)
	if !ok {
		t.Fatal("no SYN was sent to the open port")
	}
	if syn.SrcPort != wireLocalAddr.Port() || syn.Window != synWindow || syn.MSS != synMSSIPv4 || syn.Ack != 0 {
		t.Errorf("the SYN = %+v, want one from the transport's port with a window and a segment size", syn)
	}
	resets := w.resetsTo(hostA, wireOpen)
	if len(resets) != 1 {
		t.Fatalf("the open port was sent %d reset(s), want 1", len(resets))
	}
	if resets[0].Seq != syn.Seq+1 || resets[0].Flags != packet.FlagRST || resets[0].SrcPort != syn.SrcPort {
		t.Errorf("the reset = %+v, want a bare RST numbered %d from the same port", resets[0], syn.Seq+1)
	}
	for _, port := range []int{wireClosed, wireMute, wireBlocked, wireStrayAnswer} {
		if n := len(w.resetsTo(hostA, port)); n != 0 {
			t.Errorf("port %d, which set nothing up, was sent %d reset(s)", port, n)
		}
	}
}

// TestHalfOpenSequenceNumbersBelongToTheProbe checks the two properties
// the checking of replies rests on: the same port gets the same sequence
// number on a retry, and two ports get different ones.
func TestHalfOpenSequenceNumbersBelongToTheProbe(t *testing.T) {
	w := newWire(portAnswers)
	h, err := newProber(halfOpenConfig(w), "a half-open scan (-sS)")
	if err != nil {
		t.Fatal(err)
	}
	addr := netip.MustParseAddr(hostA)
	first := h.sequence(addr, 80)
	if again := h.sequence(addr, 80); again != first {
		t.Error("one port was given two sequence numbers")
	}
	seen := map[uint32]bool{}
	for port := range uint16(1000) {
		seen[h.sequence(addr, port)] = true
	}
	if len(seen) < 999 {
		t.Errorf("1,000 ports share %d sequence numbers", len(seen))
	}
	other, err := newProber(halfOpenConfig(w), "a half-open scan (-sS)")
	if err != nil {
		t.Fatal(err)
	}
	if other.sequence(addr, 80) == h.sequence(addr, 80) && other.sequence(addr, 81) == h.sequence(addr, 81) {
		t.Error("two runs number their probes alike, so one could take the other's replies")
	}
}

// TestTheRuleForAnAnswer holds the rule of answers to RFC 9293: only a
// segment that acknowledges the SYN, and is a SYN-ACK or a reset, answers
// it; and an unreachable report must quote the SYN's own number.
func TestTheRuleForAnAnswer(t *testing.T) {
	const seq = 5000
	accept := answers(seq)
	tcp := func(flags packet.TCPFlags, ack uint32) packet.Reply {
		return packet.Reply{Kind: packet.KindTCP, TCP: packet.TCPHeader{Flags: flags, Ack: ack}}
	}
	quoting := func(quoted uint32) packet.Reply {
		return packet.Reply{Kind: packet.KindUnreachable, TCP: packet.TCPHeader{Seq: quoted}}
	}
	for name, c := range map[string]struct {
		reply packet.Reply
		want  bool
	}{
		"a SYN-ACK for the SYN":           {tcp(packet.FlagSYN|packet.FlagACK, seq+1), true},
		"a reset for the SYN":             {tcp(packet.FlagRST|packet.FlagACK, seq+1), true},
		"a SYN-ACK for another number":    {tcp(packet.FlagSYN|packet.FlagACK, seq), false},
		"a reset that acknowledges none":  {tcp(packet.FlagRST, seq+1), false},
		"a bare acknowledgement":          {tcp(packet.FlagACK, seq+1), false},
		"a SYN alone, such as our own":    {tcp(packet.FlagSYN, 0), false},
		"an error that quotes the SYN":    {quoting(seq), true},
		"an error that quotes another":    {quoting(seq + 1), false},
		"data on an established session":  {tcp(packet.FlagPSH|packet.FlagACK, seq+1), false},
		"a reset for a number far behind": {tcp(packet.FlagRST|packet.FlagACK, seq-4000), false},
	} {
		if got := accept(c.reply); got != c.want {
			t.Errorf("%s: accepted = %v, want %v", name, got, c.want)
		}
	}
}

// TestHalfOpenScanIdentifiesByOrdinaryConnection checks that an open port
// is identified afterwards as it is after any scan: by a connection, and
// that no other port is connected to.
func TestHalfOpenScanIdentifiesByOrdinaryConnection(t *testing.T) {
	fdb, err := db.Load()
	if err != nil {
		t.Fatal(err)
	}
	w := newWire(portAnswers)
	dialler := newFakeNet(func(string, int, int) fakeAnswer { return fakeOpen })
	cfg := halfOpenConfig(w)
	cfg.Identify, cfg.DB = true, fdb
	cfg.GreetingWait, cfg.PortBudget = 20*time.Millisecond, 200*time.Millisecond
	got := scanFake(t, context.Background(), dialler, cfg, []string{hostA}, portRange(wireOpen, wireBlocked))

	rec, ok := got.record(hostA, wireOpen)
	if !ok || rec.State != output.StateOpen || rec.Reason != output.ReasonSynAck {
		t.Errorf("the open port = %+v, want open for the reason %q after identification", rec, output.ReasonSynAck)
	}
	if n := dialler.attemptsOn(hostA, wireOpen); n == 0 {
		t.Error("the open port was not connected to for identification")
	}
	for _, port := range []int{wireClosed, wireMute, wireBlocked} {
		if n := dialler.attemptsOn(hostA, port); n != 0 {
			t.Errorf("port %d, which is not open, was connected to %d time(s)", port, n)
		}
	}
}

// TestHalfOpenDiscoverySendsSynsAndConnectsToNothing checks host discovery
// under a half-open scan: a host that resets a discovery port is up and is
// scanned, one that answers nothing is down and is not, and no connection
// is opened to either.
func TestHalfOpenDiscoverySendsSynsAndConnectsToNothing(t *testing.T) {
	w := newWire(func(host string, port, _ int) wireAnswer {
		switch {
		case host == hostA && port == 8000:
			return wireSynAck
		case host == hostA:
			return wireReset
		default:
			return wireSilent
		}
	})
	dialler := noDial()
	cfg := halfOpenConfig(w)
	cfg.Discover = true
	portList := portRange(8000, 8009)
	got := scanFake(t, context.Background(), dialler, cfg, []string{hostA, hostB}, portList)

	a, b := got.host(t, hostA), got.host(t, hostB)
	if !a.Up || a.Open != 1 || a.Closed != 9 {
		t.Errorf("host A = %+v, want up with 1 open and 9 closed", a)
	}
	if b.Up || b.Open+b.Closed+b.Filtered != 0 {
		t.Errorf("host B = %+v, want down and unscanned", b)
	}
	for _, port := range DefaultDiscoveryPorts() {
		if w.synsTo(hostB, port) != 1 {
			t.Errorf("the silent host was sent %d SYN(s) on discovery port %d, want 1", w.synsTo(hostB, port), port)
		}
	}
	if w.synsTo(hostB, 8000) != 0 {
		t.Error("a port of a host that is down was scanned")
	}
	if n := dialler.attemptsOnHost(hostA) + dialler.attemptsOnHost(hostB); n != 0 {
		t.Errorf("discovery under a half-open scan opened %d connection(s)", n)
	}
	if !slices.ContainsFunc(got.messages, func(m string) bool {
		return strings.Contains(m, "Host "+hostA+" is up") && strings.Contains(m, "answered the SYN with a reset")
	}) {
		t.Errorf("no message says how host A was found up: %q", got.messages)
	}
	if methods := cfg.DiscoveryMethods(); !strings.HasPrefix(methods, "a SYN to port(s) ") {
		t.Errorf("discovery is described as %q, want it to name the SYN", methods)
	}
}

// TestHalfOpenScanThatCannotSendLeavesThePortUntested checks that a SYN
// this machine could not send is tried again and, when it never can be,
// leaves its port untested: silence of our own making is not a filter.
func TestHalfOpenScanThatCannotSendLeavesThePortUntested(t *testing.T) {
	w := newWire(func(_ string, port, _ int) wireAnswer {
		if port == wireMute {
			return wireLocal
		}
		return wireReset
	})
	got := scanFake(t, context.Background(), noDial(), halfOpenConfig(w), []string{hostA}, []int{wireClosed, wireMute})
	h := got.host(t, hostA)
	if h.Closed != 1 || h.Filtered != 0 {
		t.Errorf("host = %+v, want 1 closed and nothing filtered", h)
	}
	if got.scanner.LocalFailures() != 1 || got.scanner.LocalRetries() == 0 {
		t.Errorf("local failures = %d, retries = %d; want the port left untested after new tries",
			got.scanner.LocalFailures(), got.scanner.LocalRetries())
	}
	if !slices.ContainsFunc(got.messages, func(m string) bool { return strings.Contains(m, "probe(s) again") }) {
		t.Errorf("no message speaks of the probes made again: %q", got.messages)
	}
}

// TestHalfOpenScanWithoutTheRightStopsBeforeItStarts checks the rule that
// a scan asked for and not allowed is refused and never replaced: New
// fails, with a message that says what is needed and that nothing was sent.
func TestHalfOpenScanWithoutTheRightStopsBeforeItStarts(t *testing.T) {
	cfg := Config{Rate: fakeRate, Concurrency: 1, ConnectTimeout: fakeTimeout, ProbeTimeout: time.Second, Technique: TechniqueSYN}
	cfg.OpenTransport = func(func(packet.Reply)) (packet.Transport, error) {
		return nil, fmt.Errorf("%w (socket: operation not permitted)", packet.ErrPermission)
	}
	s, err := New(cfg)
	var refused *PrivilegeError
	if s != nil || !errors.As(err, &refused) {
		t.Fatalf("New = %v, %v; want no scanner and a PrivilegeError", s, err)
	}
	for _, part := range []string{"-sS", packet.PermissionHelp(), "Nothing was sent", "-sT"} {
		if !strings.Contains(err.Error(), part) {
			t.Errorf("the message does not hold %q: %s", part, err)
		}
	}
	if !errors.Is(err, packet.ErrPermission) {
		t.Error("the error does not carry what the system answered")
	}

	cfg.OpenTransport = func(func(packet.Reply)) (packet.Transport, error) { return nil, packet.ErrUnsupported }
	if s, err := New(cfg); s != nil || err == nil || !strings.Contains(err.Error(), "not offered on this system") {
		t.Errorf("on a system with no transport New = %v, %v", s, err)
	}
	cfg.OpenTransport = func(func(packet.Reply)) (packet.Transport, error) { return nil, errors.New("no buffer space") }
	if s, err := New(cfg); s != nil || err == nil || !strings.Contains(err.Error(), "Nothing was sent") {
		t.Errorf("when the sockets cannot be opened New = %v, %v", s, err)
	}
	cfg.Technique = Technique(9)
	if _, err := New(cfg); err == nil {
		t.Error("a technique RaadMap does not have was accepted")
	}
}

// traced runs a scan with a packet trace and returns its lines.
func traced(t *testing.T, cfg Config, f *fakeNet, ports []int) []string {
	t.Helper()
	var mu sync.Mutex
	var lines []string
	cfg.PacketTrace = func(line string) {
		mu.Lock()
		defer mu.Unlock()
		lines = append(lines, line)
	}
	scanFake(t, context.Background(), f, cfg, []string{hostA}, ports)
	mu.Lock()
	defer mu.Unlock()
	return slices.Clone(lines)
}

// TestPacketTraceOfAHalfOpenScan checks that every packet of the scan has
// its line: each SYN sent, each answer received, and the reset.
func TestPacketTraceOfAHalfOpenScan(t *testing.T) {
	w := newWire(portAnswers)
	lines := traced(t, halfOpenConfig(w), noDial(), []int{wireOpen, wireClosed, wireMute, wireBlocked})
	local, host := wireLocalAddr.String(), hostA
	syn, _ := w.synTo(hostA, wireOpen)
	want := []string{
		fmt.Sprintf("SENT TCP %s > %s:80 SYN seq=%d win=65535 mss=1460", local, host, syn.Seq),
		fmt.Sprintf("RCVD TCP %s:80 > %s SYN-ACK seq=4242 ack=%d win=29200", host, local, syn.Seq+1),
		fmt.Sprintf("SENT TCP %s > %s:80 RST seq=%d win=0", local, host, syn.Seq+1),
		fmt.Sprintf("RCVD ICMP %s > %s destination unreachable (type 3, code 13) about TCP %s > %s:83",
			wireRouter, wireLocalAddr.Addr(), local, host),
	}
	for _, line := range want {
		if !slices.Contains(lines, line) {
			t.Errorf("the trace lacks the line %q", line)
		}
	}
	count := func(part string) int {
		n := 0
		for _, line := range lines {
			if strings.Contains(line, part) {
				n++
			}
		}
		return n
	}
	if count("SENT TCP") != 5 || count("RCVD ") != 3 || count(":81 > "+local+" RST-ACK") != 1 {
		t.Errorf("the trace holds %d sent and %d received lines, want 5 and 3:\n%s",
			count("SENT TCP"), count("RCVD "), strings.Join(lines, "\n"))
	}
}

// TestPacketTraceOfAConnectionScan checks that a scan by connection, which
// builds no packet, traces one line for each attempt with how it ended.
func TestPacketTraceOfAConnectionScan(t *testing.T) {
	f := newFakeNet(func(_ string, port, _ int) fakeAnswer {
		switch port {
		case wireOpen:
			return fakeOpen
		case wireClosed:
			return fakeRefused
		case wireBlocked:
			return fakeUnreachable
		default:
			return fakeSilent
		}
	})
	lines := traced(t, Config{}, f, []int{wireOpen, wireClosed, wireMute, wireBlocked})
	if len(lines) != 4 {
		t.Fatalf("the trace holds %d lines, want one for each of the 4 attempts:\n%s", len(lines), strings.Join(lines, "\n"))
	}
	for _, prefix := range []string{
		"CONN TCP " + hostA + ":80: open (connected) after ",
		"CONN TCP " + hostA + ":81: closed (refused) after ",
		"CONN TCP " + hostA + ":82: filtered (no-answer) after ",
		"CONN TCP " + hostA + ":83: filtered (unreachable) after ",
	} {
		if !slices.ContainsFunc(lines, func(line string) bool { return strings.HasPrefix(line, prefix) }) {
			t.Errorf("the trace lacks a line that begins %q:\n%s", prefix, strings.Join(lines, "\n"))
		}
	}
}

// TestNoTraceIsWrittenUnasked checks that a scan given no trace function
// runs without one: the trace is never built for nobody.
func TestNoTraceIsWrittenUnasked(t *testing.T) {
	w := newWire(portAnswers)
	got := scanFake(t, context.Background(), noDial(), halfOpenConfig(w), []string{hostA}, []int{wireOpen})
	if got.host(t, hostA).Open != 1 {
		t.Error("the scan without a trace did not find the open port")
	}
}

// halfOpenOfThisMachine returns a scanner for a half-open scan through the
// system's own transport, or skips the test where this run has not the
// right to open one.
func halfOpenOfThisMachine(t *testing.T, cfg Config) *Scanner {
	t.Helper()
	cfg.Technique = TechniqueSYN
	s, err := New(cfg)
	var refused *PrivilegeError
	if errors.As(err, &refused) {
		t.Skipf("this run may not open raw sockets: %s", refused.Help)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

// statesOf runs a scan of this machine and returns the state and reason of
// each port.
func statesOf(t *testing.T, s *Scanner, addr string, ports []int) map[int][2]string {
	t.Helper()
	var mu sync.Mutex
	states := map[int][2]string{}
	s.Run(context.Background(), []targets.Target{{Addr: netip.MustParseAddr(addr)}}, ports, func(r output.Record) {
		mu.Lock()
		defer mu.Unlock()
		states[r.Port] = [2]string{r.State, r.Reason}
	})
	return states
}

// TestHalfOpenScanOfThisMachineAgreesWithTheConnectionScan runs where the
// tests may open raw sockets (as root, or with CAP_NET_RAW on Linux): it
// scans listening and closed ports of this machine both ways, through the
// real sockets, for each address family the machine has, and checks that
// the two scans report the same states and that each gives its own reason.
// The listeners accept nothing from the half-open scan: no connection is
// ever completed.
func TestHalfOpenScanOfThisMachineAgreesWithTheConnectionScan(t *testing.T) {
	base := Config{
		Rate: testRate, Concurrency: 16, ConnectTimeout: time.Second, ProbeTimeout: testProbeTimeout,
		MaxRetries: 1, ReportClosed: true, ReportFiltered: true,
	}
	half := halfOpenOfThisMachine(t, base)
	connect, err := New(base)
	if err != nil {
		t.Fatal(err)
	}
	for _, loopback := range []string{"127.0.0.1", "::1"} {
		var accepted sync.WaitGroup
		var completed atomic.Int64
		listeners := make([]net.Listener, 3)
		var ports []int
		for i := range listeners {
			ln, err := net.Listen("tcp", net.JoinHostPort(loopback, "0"))
			if err != nil {
				t.Logf("%s: no listener (%v), so this family is left out", loopback, err)
				break
			}
			listeners[i] = ln
			ports = append(ports, ln.Addr().(*net.TCPAddr).Port)
		}
		if len(ports) < len(listeners) {
			continue
		}
		// The last listener is closed again: its port is the closed one.
		listeners[2].Close()
		for _, ln := range listeners[:2] {
			accepted.Go(func() {
				for {
					conn, err := ln.Accept()
					if err != nil {
						return
					}
					completed.Add(1)
					conn.Close()
				}
			})
		}

		bySYN := statesOf(t, half, loopback, ports)
		if n := completed.Load(); n != 0 {
			t.Errorf("%s: the half-open scan completed %d connection(s)", loopback, n)
		}
		byConnection := statesOf(t, connect, loopback, ports)
		for _, ln := range listeners[:2] {
			ln.Close()
		}
		accepted.Wait()

		wantReason := map[string][2]string{
			output.StateOpen:   {output.ReasonSynAck, output.ReasonConnected},
			output.StateClosed: {output.ReasonReset, output.ReasonRefused},
		}
		for i, port := range ports {
			want := output.StateOpen
			if i == 2 {
				want = output.StateClosed
			}
			if bySYN[port][0] != want || byConnection[port][0] != want {
				t.Errorf("%s port %d: half-open says %q and connection says %q, want both %q",
					loopback, port, bySYN[port][0], byConnection[port][0], want)
			}
			if bySYN[port][1] != wantReason[want][0] || byConnection[port][1] != wantReason[want][1] {
				t.Errorf("%s port %d: reasons %q and %q, want %q and %q",
					loopback, port, bySYN[port][1], byConnection[port][1], wantReason[want][0], wantReason[want][1])
			}
		}
	}
}
