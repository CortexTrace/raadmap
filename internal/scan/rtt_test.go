package scan

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/packet"
	"github.com/cortextrace/raadmap/internal/probe"
	"github.com/cortextrace/raadmap/internal/targets"
)

// TestTheEstimatorFollowsTheTimerOfTCP holds the arithmetic to RFC 6298
// section 2: the first sample sets the smoothed time to itself and the
// variance to half of it; each later one moves the variance by a quarter of
// its distance and the smoothed time by an eighth.
func TestTheEstimatorFollowsTheTimerOfTCP(t *testing.T) {
	const ceiling = 10 * time.Second
	var e rttEstimator
	if got := e.timeout(700*time.Millisecond, 0, ceiling); got != 700*time.Millisecond {
		t.Errorf("before any answer the wait is %s, want the first wait", got)
	}
	e.observe(100 * time.Millisecond)
	if e.srtt != 100*time.Millisecond || e.rttvar != 50*time.Millisecond {
		t.Fatalf("after the first sample: smoothed %s, variance %s; want 100ms and 50ms", e.srtt, e.rttvar)
	}
	// 100ms + 4 x 50ms.
	if got := e.timeout(time.Second, 0, ceiling); got != 300*time.Millisecond {
		t.Errorf("after the first sample the wait is %s, want 300ms", got)
	}
	e.observe(200 * time.Millisecond)
	// variance: 50 + (|100-200| - 50)/4 = 62.5ms; smoothed: 100 + (200-100)/8 = 112.5ms.
	if e.rttvar != 62500*time.Microsecond || e.srtt != 112500*time.Microsecond {
		t.Fatalf("after the second sample: smoothed %s, variance %s; want 112.5ms and 62.5ms", e.srtt, e.rttvar)
	}
	if got := e.timeout(time.Second, 0, ceiling); got != 362500*time.Microsecond {
		t.Errorf("after the second sample the wait is %s, want 362.5ms", got)
	}
	// The wait is kept between its floor and its ceiling.
	if got := e.timeout(time.Second, 500*time.Millisecond, ceiling); got != 500*time.Millisecond {
		t.Errorf("under a floor of 500ms the wait is %s", got)
	}
	if got := e.timeout(time.Second, 0, 200*time.Millisecond); got != 200*time.Millisecond {
		t.Errorf("under a ceiling of 200ms the wait is %s", got)
	}
	// A host that answers at once still gets the clock's granularity.
	var quick rttEstimator
	for range 50 {
		quick.observe(time.Microsecond)
	}
	if got := quick.timeout(time.Second, 0, ceiling); got < rttClockGranularity || got > 2*rttClockGranularity {
		t.Errorf("a host that answers in a microsecond is waited for %s, want about %s", got, rttClockGranularity)
	}
}

// waitsOf scans one host on a network that records how long each attempt
// was allowed to take, in the order of the attempts to each port. The host
// refuses its first answering ports after latency, and stays silent on the
// port silent.
func waitsOf(t *testing.T, cfg Config, latency time.Duration, answering []int, silent int) (map[int][]time.Duration, fakeScan) {
	t.Helper()
	var mu sync.Mutex
	waits := make(map[int][]time.Duration)
	f := newFakeNet(func(_ string, port, _ int) fakeAnswer {
		if port == silent {
			return fakeSilent
		}
		return fakeRefused
	})
	dial := func(ctx context.Context, address string, timeout time.Duration) (net.Conn, error) {
		_, portText, _ := net.SplitHostPort(address)
		port, _ := strconv.Atoi(portText)
		mu.Lock()
		waits[port] = append(waits[port], timeout)
		mu.Unlock()
		if port != silent {
			time.Sleep(latency)
		}
		return f.dial(ctx, address, timeout)
	}
	// One attempt at a time, in port order, so that every answer is taken
	// in before the next wait is worked out.
	cfg.Concurrency = 1
	portList := append(append([]int{}, answering...), silent)
	out := scanWith(t, context.Background(), dial, cfg, []string{"192.0.2.10"}, portList)
	mu.Lock()
	defer mu.Unlock()
	return waits, out
}

func TestAFastHostIsNotWaitedForTheWholeTimeoutTwice(t *testing.T) {
	const ceiling = 2 * time.Second
	answering := []int{1, 2, 3, 4, 5, 6, 7, 8}
	cfg := Config{ConnectTimeout: ceiling, InitialRTTTimeout: time.Second, MinRTTTimeout: 40 * time.Millisecond, MaxRetries: 1, ReportFiltered: true}
	begun := time.Now()
	waits, out := waitsOf(t, cfg, 2*time.Millisecond, answering, 9)
	if waits[1][0] != time.Second {
		t.Errorf("the first port of a host that has not answered was waited for %s, want the first wait, 1s", waits[1][0])
	}
	if len(waits[9]) != 2 || waits[9][0] != 40*time.Millisecond || waits[9][1] != ceiling {
		t.Errorf("the silent port of a host that answers in 2ms was waited for %v, want the least wait, 40ms, then the ceiling on its last try", waits[9])
	}
	if took := time.Since(begun); took > ceiling+ceiling/2 {
		t.Errorf("the scan took %s: the silent port was waited for the whole timeout on both tries", took)
	}
	rec, ok := out.record("192.0.2.10", 9)
	if !ok || rec.State != "filtered" {
		t.Errorf("the silent port: %+v, want it filtered", rec)
	}
	host := out.host(t, "192.0.2.10")
	if host.Wait == nil || host.Wait.Samples != len(answering) || host.Wait.TimeoutMS != 40 {
		t.Fatalf("the host's answer wait: %+v, want one learnt from %d answers and held at the floor", host.Wait, len(answering))
	}
	if host.Wait.SmoothedMS < 2 || host.Wait.SmoothedMS > 30 {
		t.Errorf("the smoothed round trip is %vms for answers that took about 2ms", host.Wait.SmoothedMS)
	}
	if !contains(out.messages, "waited for at most 40ms") || !contains(out.messages, "a port is now waited for 40ms") {
		t.Errorf("the debug messages do not show the wait:\n%s", strings.Join(out.messages, "\n"))
	}
}

func TestASlowHostKeepsTheTimeItNeeds(t *testing.T) {
	cfg := Config{ConnectTimeout: 2 * time.Second, MinRTTTimeout: 10 * time.Millisecond, MaxRetries: 1}
	waits, out := waitsOf(t, cfg, 60*time.Millisecond, []int{1, 2, 3}, 4)
	if waits[1][0] != 2*time.Second {
		t.Errorf("with no first wait given, the first port was waited for %s, want the ceiling", waits[1][0])
	}
	// After answers of about 60ms the wait must stay well above 60ms.
	if waits[4][0] < 60*time.Millisecond || waits[4][0] >= 2*time.Second {
		t.Errorf("the last port of a host that answers in 60ms was waited for %s", waits[4][0])
	}
	if out.host(t, "192.0.2.10").Wait == nil {
		t.Error("the host carries no answer wait")
	}
}

// TestTheWaitAdaptsByDefault checks that a scan given no bound of its own
// adapts its wait, down to the default floor, on every try of a port but
// the last, which waits the whole timeout.
func TestTheWaitAdaptsByDefault(t *testing.T) {
	const ceiling = time.Second
	waits, out := waitsOf(t, Config{ConnectTimeout: ceiling, MaxRetries: 2, ReportFiltered: true}, time.Millisecond, []int{1, 2, 3, 4}, 5)
	if waits[1][0] != ceiling {
		t.Errorf("the first port of a host that has not answered was waited for %s, want the ceiling", waits[1][0])
	}
	want := []time.Duration{DefaultMinRTTTimeout, DefaultMinRTTTimeout, ceiling}
	if !slices.Equal(waits[5], want) {
		t.Errorf("the silent port was waited for %v, want %v", waits[5], want)
	}
	if rec, ok := out.record("192.0.2.10", 5); !ok || rec.State != "filtered" {
		t.Errorf("the silent port: %+v, want it filtered", rec)
	}
	if out.host(t, "192.0.2.10").Wait == nil {
		t.Error("a scan that adapts by default reports no answer wait")
	}
}

// TestTheOnlyTryOfAPortWaitsTheWholeTimeout checks that a scan with no
// retries gives each port its one try at the ceiling: that try is the
// last, and a port is never called filtered on a shortened wait.
func TestTheOnlyTryOfAPortWaitsTheWholeTimeout(t *testing.T) {
	const ceiling = 300 * time.Millisecond
	waits, _ := waitsOf(t, Config{ConnectTimeout: ceiling, MinRTTTimeout: 20 * time.Millisecond}, time.Millisecond, []int{1, 2, 3, 4}, 5)
	if !slices.Equal(waits[5], []time.Duration{ceiling}) {
		t.Errorf("the silent port's only try was waited for %v, want the ceiling", waits[5])
	}
}

func TestALeastWaitAtTheCeilingFixesTheWait(t *testing.T) {
	const fixed = 150 * time.Millisecond
	waits, out := waitsOf(t, Config{ConnectTimeout: fixed, MinRTTTimeout: fixed, MaxRetries: 1}, time.Millisecond, []int{1, 2, 3, 4}, 5)
	for port, list := range waits {
		for _, wait := range list {
			if wait != fixed {
				t.Errorf("port %d was waited for %s, want the fixed %s", port, wait, fixed)
			}
		}
	}
	if out.host(t, "192.0.2.10").Wait != nil {
		t.Error("a scan with a fixed wait reports an answer wait")
	}
	if contains(out.messages, "waited for at most") {
		t.Error("a scan with a fixed wait logs an adaptive one")
	}
}

func TestAdaptiveWaitBoundsAreChecked(t *testing.T) {
	base := Config{Rate: 10, Concurrency: 1, ConnectTimeout: time.Second, ProbeTimeout: time.Second}
	for name, change := range map[string]func(*Config){
		"a first wait above the ceiling": func(c *Config) { c.InitialRTTTimeout = 2 * time.Second },
		"a least wait above the ceiling": func(c *Config) { c.MinRTTTimeout = 2 * time.Second },
		"a least wait above the first":   func(c *Config) { c.InitialRTTTimeout, c.MinRTTTimeout = 100*time.Millisecond, 200*time.Millisecond },
		"a negative first wait":          func(c *Config) { c.InitialRTTTimeout = -1 },
	} {
		cfg := base
		change(&cfg)
		if err := cfg.Validate(); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	cfg := base
	cfg.InitialRTTTimeout = 50 * time.Millisecond
	if filled := cfg.withAdaptiveDefaults(); filled.MinRTTTimeout != 50*time.Millisecond {
		t.Errorf("a first wait below the default floor leaves the floor at %s, above it", filled.MinRTTTimeout)
	}
}

// contains reports whether any message holds the text.
func contains(messages []string, text string) bool {
	for _, m := range messages {
		if strings.Contains(m, text) {
			return true
		}
	}
	return false
}

func TestAStoppedScanMarksTheHostsItWasNotDoneWith(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// The second host's ports never answer, and the scan is stopped while
	// it waits for them; the third host is never reached.
	f := newFakeNet(func(host string, _, _ int) fakeAnswer {
		if host == "192.0.2.1" {
			return fakeRefused
		}
		cancel()
		return fakeSilent
	})
	cfg := Config{HostGroup: 1, ConnectTimeout: 5 * time.Second}
	out := scanFake(t, ctx, f, cfg, []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"}, portRange(1, 4))
	if h := out.host(t, "192.0.2.1"); h.Unfinished || h.Closed != 4 {
		t.Errorf("the host the scan was done with: %+v", h)
	}
	for _, ip := range []string{"192.0.2.2", "192.0.2.3"} {
		if !out.host(t, ip).Unfinished {
			t.Errorf("%s is not marked unfinished, though the scan was stopped before it was done with it", ip)
		}
	}
}

func TestAScanThatRunsToItsEndLeavesNoHostUnfinished(t *testing.T) {
	f := newFakeNet(func(host string, port, _ int) fakeAnswer {
		if host == "192.0.2.2" {
			return fakeSilent
		}
		return fakeRefused
	})
	for _, cfg := range []Config{
		{ConnectTimeout: 20 * time.Millisecond},
		{ConnectTimeout: 20 * time.Millisecond, Discover: true, DiscoveryPorts: []int{80}},
		{ConnectTimeout: 20 * time.Millisecond, Discover: true, DiscoveryOnly: true, DiscoveryPorts: []int{80}},
		{ConnectTimeout: 20 * time.Millisecond, HostTimeout: time.Millisecond, HostGroup: 1},
	} {
		out := scanFake(t, context.Background(), f, cfg, []string{"192.0.2.1", "192.0.2.2"}, portRange(1, 3))
		for _, h := range out.stats.HostDetails {
			if h.Unfinished {
				t.Errorf("%+v: %s is marked unfinished after a scan that ran to its end", cfg, h.IP)
			}
		}
	}
}

// TestTheHalfOpenScanWaitsAsTheConnectionScanDoes checks that the adaptive
// wait reaches a half-open scan: the silent port of a host whose other
// ports answered at once is first waited for the floor, and only its last
// try is waited for the whole timeout.
func TestTheHalfOpenScanWaitsAsTheConnectionScanDoes(t *testing.T) {
	w := newWire(portAnswers)
	cfg := halfOpenConfig(w)
	cfg.ConnectTimeout, cfg.MaxRetries, cfg.Concurrency = time.Second, 1, 1
	out := scanFake(t, context.Background(), noDial(), cfg, []string{hostA}, []int{wireOpen, wireClosed, wireMute})
	first := fmt.Sprintf("%s port %d: filtered (no-answer) after ", hostA, wireMute)
	if !containsBoth(out.messages, first, "waited for at most 100ms") || !containsBoth(out.messages, first, "waited for at most 1s") {
		t.Errorf("the silent port was not waited for the floor, then the ceiling:\n%s", strings.Join(out.messages, "\n"))
	}
	if rec, ok := out.record(hostA, wireMute); !ok || rec.State != "filtered" {
		t.Errorf("the silent port: %+v, want it filtered", rec)
	}
}

// TestTheUDPScanAdaptsItsWaitWhenAsked checks that a UDP scan given a
// bound of the adaptive wait adapts as the connection scan does: a silent
// port is first waited for the floor and last for the whole timeout, and is
// open|filtered only after that.
func TestTheUDPScanAdaptsItsWaitWhenAsked(t *testing.T) {
	udp := &fakeUDP{answer: fourStates}
	cfg := Config{ConnectTimeout: time.Second, MinRTTTimeout: DefaultMinRTTTimeout, MaxRetries: 1, Concurrency: 1, ReportFiltered: true}
	lists := PortLists{UDP: []int{udpAnswering, udpRefusing, udpSilent}}
	out := scanFakeUDP(t, context.Background(), nil, udp, cfg, []string{hostA}, lists)
	sent := udp.datagramsTo(hostA, udpSilent)
	if len(sent) != 2 {
		t.Fatalf("the silent port was sent %d datagrams, want 2", len(sent))
	}
	first := fmt.Sprintf("%s port %d/udp: open|filtered (no-answer) after ", hostA, udpSilent)
	if !containsBoth(out.messages, first, "waited for at most 100ms") || !containsBoth(out.messages, first, "waited for at most 1s") {
		t.Errorf("the silent port was not waited for the floor, then the ceiling:\n%s", strings.Join(out.messages, "\n"))
	}
	if rec, ok := out.udpRecord(hostA, udpSilent); !ok || rec.State != output.StateOpenFiltered {
		t.Errorf("the silent port: %+v, want it open|filtered", rec)
	}
	if out.host(t, hostA).Wait == nil {
		t.Error("a UDP scan whose wait adapts reports no answer wait")
	}
}

// TestAUDPScanWaitsTheWholeTimeoutUnlessAsked checks that a UDP scan given
// no bound of the adaptive wait waits the whole timeout on every try, even
// after its host has answered at once many times: the answers it learns
// from are the kernel's, and a service may answer far later.
func TestAUDPScanWaitsTheWholeTimeoutUnlessAsked(t *testing.T) {
	const ceiling = 200 * time.Millisecond
	udp := &fakeUDP{answer: func(d fakeDatagram) ([]byte, syscall.Errno) {
		if d.port == udpSilent {
			return nil, 0
		}
		return nil, refusedErrnos[0]
	}}
	cfg := Config{ConnectTimeout: ceiling, MaxRetries: 2, Concurrency: 1}
	lists := PortLists{UDP: append(portRange(30000, 30020), udpSilent)}
	out := scanFakeUDP(t, context.Background(), nil, udp, cfg, []string{hostA}, lists)
	sent := udp.datagramsTo(hostA, udpSilent)
	if len(sent) != 3 {
		t.Fatalf("the silent port was sent %d datagrams, want 3", len(sent))
	}
	for i, d := range sent {
		if d.wait != ceiling {
			t.Errorf("try %d of the silent port was waited for %s, want the whole timeout, %s", i+1, d.wait, ceiling)
		}
	}
	if out.host(t, hostA).Wait != nil {
		t.Error("a UDP scan with a fixed wait reports an answer wait")
	}
	if contains(out.messages, "waited for at most") {
		t.Error("a UDP scan with a fixed wait logs an adaptive one")
	}
}

// slowAnswer is how late the slow services of these tests answer: far
// later than a host's kernel reports a closed port, and well within the
// whole timeout.
const slowAnswer = 300 * time.Millisecond

// slowSNMPHost returns the network of a UDP host that reports its closed
// ports at once and runs an SNMP agent on port 161 that answers only the
// version 2c request, slowAnswer late, and is deaf to the requests sent on
// the retries.
func slowSNMPHost(t *testing.T) *fakeUDP {
	t.Helper()
	v2c, ok := probe.DatagramByID(probe.IDUDPSNMPv2cGet)
	if !ok {
		t.Fatal("no SNMP version 2c request")
	}
	isV2c := func(d fakeDatagram) bool {
		to := netip.AddrPortFrom(netip.MustParseAddr(d.host), uint16(d.port))
		return string(d.payload) == string(v2c.Build(to))
	}
	return &fakeUDP{
		answer: func(d fakeDatagram) ([]byte, syscall.Errno) {
			switch {
			case d.port != portSNMP:
				return nil, refusedErrnos[0]
			case isV2c(d):
				return []byte("an SNMP answer"), 0
			}
			return nil, 0
		},
		delay: func(d fakeDatagram) time.Duration {
			if d.port == portSNMP {
				return slowAnswer
			}
			return 0
		},
	}
}

// TestAPortThatAnswersOneRequestSlowlyIsFoundOpen scans an SNMP agent that
// answers only the request sent on the first try, 300 milliseconds late,
// beside closed ports reported at once. With the fixed wait UDP has by
// default, and with an adaptive wait the caller asked for, the agent must
// be found open: the last try of each request a port is sent waits the
// whole timeout.
func TestAPortThatAnswersOneRequestSlowlyIsFoundOpen(t *testing.T) {
	closed := portRange(100, 160)
	lists := PortLists{UDP: append(closed, portSNMP)}
	for name, cfg := range map[string]Config{
		"the default fixed wait": {ConnectTimeout: 2 * time.Second, MaxRetries: 1, Concurrency: 1},
		"an adaptive wait asked": {ConnectTimeout: 2 * time.Second, MinRTTTimeout: 50 * time.Millisecond, MaxRetries: 1, Concurrency: 1},
	} {
		t.Run(name, func(t *testing.T) {
			udp := slowSNMPHost(t)
			out := scanFakeUDP(t, context.Background(), nil, udp, cfg, []string{hostA}, lists)
			rec, ok := out.udpRecord(hostA, portSNMP)
			if !ok || rec.State != output.StateOpen || rec.Reason != output.ReasonUDPResponse {
				t.Errorf("the slow agent: %+v, want it open on its answer\n%s", rec, strings.Join(out.messages, "\n"))
			}
			// The first request is sent on the first try alone, which is
			// therefore its last and waits the whole timeout.
			if sent := udp.datagramsTo(hostA, portSNMP); len(sent) != 1 || sent[0].wait != cfg.ConnectTimeout {
				t.Errorf("the agent was sent %d datagram(s) (%+v); want one, waited for the whole timeout", len(sent), sent)
			}
		})
	}
}

// TestASampledScanFindsAPortThatAnswersSlowly scans, under the brisk
// template's retries and retry sample, a host that reports 31 closed ports
// at once, stays silent on 201 more and echoes on one port 300
// milliseconds late. That port must be found open with the default fixed
// wait, and with an adaptive wait the caller asked for: the sample holds
// the port back from its retry, so the try it is owed waits the whole
// timeout before the port is settled.
func TestASampledScanFindsAPortThatAnswersSlowly(t *testing.T) {
	const slow = 30400
	closed, silent := portRange(30000, 30030), portRange(30100, 30300)
	lists := PortLists{UDP: append(append(closed, silent...), slow)}
	for name, cfg := range map[string]Config{
		"the default fixed wait": {ConnectTimeout: 1500 * time.Millisecond, MaxRetries: 1, RetrySample: 64, Rate: 1000, MinRate: 1000},
		"an adaptive wait asked": {ConnectTimeout: 1500 * time.Millisecond, MinRTTTimeout: 50 * time.Millisecond, MaxRetries: 1, RetrySample: 64, Rate: 1000, MinRate: 1000},
	} {
		t.Run(name, func(t *testing.T) {
			udp := &fakeUDP{
				answer: func(d fakeDatagram) ([]byte, syscall.Errno) {
					switch {
					case d.port == slow:
						return []byte("echo"), 0
					case d.port <= closed[len(closed)-1]:
						return nil, refusedErrnos[0]
					}
					return nil, 0
				},
				delay: func(d fakeDatagram) time.Duration {
					if d.port == slow {
						return slowAnswer
					}
					return 0
				},
			}
			out := scanFakeUDP(t, context.Background(), nil, udp, cfg, []string{hostA}, lists)
			if sent := udp.datagramsTo(hostA, slow); cfg.MinRTTTimeout > 0 && (len(sent) == 0 || sent[0].wait >= slowAnswer) {
				t.Fatalf("the slow port's first try was not shortened, so the test proves nothing: %+v", sent)
			}
			if rec, ok := out.udpRecord(hostA, slow); !ok || rec.State != output.StateOpen {
				t.Errorf("the slow port: %+v, want it open\n%s", rec, strings.Join(out.messages, "\n"))
			}
			if got := out.host(t, hostA).UDP; got == nil || got.OpenFiltered != len(silent) || got.Closed != len(closed) {
				t.Errorf("UDP counts = %+v, want %d closed and %d open|filtered", got, len(closed), len(silent))
			}
		})
	}
}

// TestASampledScanGivesAShortenedTCPPortAWholeWait is the same for a TCP
// scan, whose wait adapts by default: a port that accepts 300 milliseconds
// late is first waited for less than that, then held back by the retry
// sample when none of the sampled silent ports answers. It must get one
// try that waits the whole timeout and be found open, not settled as
// filtered on its shortened wait.
func TestASampledScanGivesAShortenedTCPPortAWholeWait(t *testing.T) {
	const ceiling, slow = time.Second, 30400
	closed, silent := portRange(30000, 30030), portRange(30100, 30300)
	var mu sync.Mutex
	waits := make(map[int][]time.Duration)
	f := newFakeNet(func(_ string, port, _ int) fakeAnswer {
		switch {
		case port == slow:
			return fakeOpen
		case port <= closed[len(closed)-1]:
			return fakeRefused
		}
		return fakeSilent
	})
	dial := func(ctx context.Context, address string, timeout time.Duration) (net.Conn, error) {
		_, portText, _ := net.SplitHostPort(address)
		port, _ := strconv.Atoi(portText)
		mu.Lock()
		waits[port] = append(waits[port], timeout)
		mu.Unlock()
		if port == slow {
			if timeout <= slowAnswer {
				time.Sleep(timeout)
				return nil, &net.OpError{Op: "dial", Err: os.ErrDeadlineExceeded}
			}
			time.Sleep(slowAnswer)
		}
		return f.dial(ctx, address, timeout)
	}
	cfg := Config{ConnectTimeout: ceiling, MaxRetries: 1, RetrySample: 64, Rate: 1000, MinRate: 1000, ReportFiltered: true}
	out := scanWith(t, context.Background(), dial, cfg, []string{hostA}, append(append(closed, silent...), slow))
	mu.Lock()
	tries := slices.Clone(waits[slow])
	mu.Unlock()
	if len(tries) != 2 || tries[0] >= slowAnswer || tries[1] != ceiling {
		t.Fatalf("the slow port was waited for %v, want a shortened wait and then the whole timeout", tries)
	}
	if rec, ok := out.record(hostA, slow); !ok || rec.State != output.StateOpen {
		t.Errorf("the slow port: %+v, want it open\n%s", rec, strings.Join(out.messages, "\n"))
	}
	if h := out.host(t, hostA); h.Filtered != len(silent) || h.Closed != len(closed) {
		t.Errorf("host = %+v, want %d closed and %d filtered", h, len(closed), len(silent))
	}
}

// TestTheRetrySampleWaitsTheWholeTimeout checks that the tries of a retry
// sample wait the whole timeout even in a round before the last, since the
// rest of the host's silent ports are judged by them, and that a port the
// sample held back, whose every try was shortened, gets one try that waits
// the whole timeout before it is filtered.
func TestTheRetrySampleWaitsTheWholeTimeout(t *testing.T) {
	const ceiling, sample = 200 * time.Millisecond, 4
	closed, silent := portRange(10, 13), portRange(20, 29)
	var mu sync.Mutex
	waits := make(map[int][]time.Duration)
	f := newFakeNet(func(_ string, port, _ int) fakeAnswer {
		if port <= closed[len(closed)-1] {
			return fakeRefused
		}
		return fakeSilent
	})
	dial := func(ctx context.Context, address string, timeout time.Duration) (net.Conn, error) {
		_, portText, _ := net.SplitHostPort(address)
		port, _ := strconv.Atoi(portText)
		mu.Lock()
		waits[port] = append(waits[port], timeout)
		mu.Unlock()
		return f.dial(ctx, address, timeout)
	}
	cfg := Config{ConnectTimeout: ceiling, MinRTTTimeout: 20 * time.Millisecond, MaxRetries: 2, RetrySample: sample, Concurrency: 1, ReportFiltered: true}
	out := scanWith(t, context.Background(), dial, cfg, []string{hostA}, append(closed, silent...))
	mu.Lock()
	defer mu.Unlock()
	for i, port := range silent {
		// A sampled port waits the whole timeout on both retries. A port
		// held back by the sample had only its shortened first try, so it
		// is owed one that waits the whole timeout.
		want := []time.Duration{20 * time.Millisecond, ceiling, ceiling}
		if i >= sample {
			want = want[:2]
		}
		if !slices.Equal(waits[port], want) {
			t.Errorf("silent port %d was waited for %v, want %v", port, waits[port], want)
		}
		if rec, ok := out.record(hostA, port); !ok || rec.State != output.StateFiltered {
			t.Errorf("silent port %d: %+v, want it filtered", port, rec)
		}
	}
}

// TestAnOwedTryIsSentWithTheSample scans, under the brisk template's
// retries and retry sample, a host that refuses some ports at once and is
// silent on many more. A held-back port whose first try was shortened is
// owed one try that waits the whole timeout. That try must start while the
// sample's tries are still waiting, not in a pass of its own after them, so
// that the adaptive wait costs no time against the fixed one; and the
// states must be those of the fixed wait.
func TestAnOwedTryIsSentWithTheSample(t *testing.T) {
	const ceiling, sample = 400 * time.Millisecond, 4
	closed, silent := portRange(10, 19), portRange(100, 129)
	var mu sync.Mutex
	starts := make(map[int][]time.Time)
	f := newFakeNet(func(_ string, port, _ int) fakeAnswer {
		if port <= closed[len(closed)-1] {
			return fakeRefused
		}
		return fakeSilent
	})
	dial := func(ctx context.Context, address string, timeout time.Duration) (net.Conn, error) {
		_, portText, _ := net.SplitHostPort(address)
		port, _ := strconv.Atoi(portText)
		mu.Lock()
		starts[port] = append(starts[port], time.Now())
		mu.Unlock()
		return f.dial(ctx, address, timeout)
	}
	for name, minWait := range map[string]time.Duration{"adaptive": 20 * time.Millisecond, "fixed": ceiling} {
		t.Run(name, func(t *testing.T) {
			mu.Lock()
			clear(starts)
			mu.Unlock()
			cfg := Config{ConnectTimeout: ceiling, MinRTTTimeout: minWait, MaxRetries: 1, RetrySample: sample, Rate: 1000, MinRate: 1000, ReportFiltered: true}
			out := scanWith(t, context.Background(), dial, cfg, []string{hostA}, append(closed, silent...))
			mu.Lock()
			defer mu.Unlock()
			firstSample := starts[silent[0]][1]
			for i, port := range silent {
				// With the fixed wait a held-back port has already waited
				// the whole timeout, and is not tried again.
				tries := 2
				if minWait == ceiling && i >= sample {
					tries = 1
				}
				if len(starts[port]) != tries {
					t.Fatalf("silent port %d was tried %d time(s), want %d", port, len(starts[port]), tries)
				}
				if lag := starts[port][tries-1].Sub(firstSample); tries == 2 && lag > ceiling/2 {
					t.Errorf("silent port %d had its second try %s after the sample began, want it in the same pass", port, lag)
				}
				if rec, ok := out.record(hostA, port); !ok || rec.State != output.StateFiltered {
					t.Errorf("silent port %d: %+v, want it filtered", port, rec)
				}
			}
			if h := out.host(t, hostA); h.Filtered != len(silent) || h.Closed != len(closed) {
				t.Errorf("host = %+v, want %d closed and %d filtered", h, len(closed), len(silent))
			}
		})
	}
}

// containsBoth reports whether one message holds both texts.
func containsBoth(messages []string, a, b string) bool {
	for _, m := range messages {
		if strings.Contains(m, a) && strings.Contains(m, b) {
			return true
		}
	}
	return false
}

// TestEachRequestAPortDrewNothingToOnAShortenedWaitIsRepaid scans, with
// an adaptive UDP wait asked for and a retry sample of one, a DNS server
// that answers 300 milliseconds late, a port a filter drops and an SNMP
// agent that answers only the version 2c request, 300 milliseconds late,
// beside closed ports reported at once. The agent is sent version 2c on a
// shortened first try and version 3 on a retry that waits the whole
// timeout. Silence to version 3 must not be booked against version 2c: the
// agent is owed a version 2c try that waits the whole timeout, and is
// found open on it. A scan that books every silence against the first
// request leaves the agent open|filtered.
func TestEachRequestAPortDrewNothingToOnAShortenedWaitIsRepaid(t *testing.T) {
	const dns, dropped = 53, 100
	udp := slowSNMPHost(t)
	snmp := udp.answer
	udp.answer = func(d fakeDatagram) ([]byte, syscall.Errno) {
		switch d.port {
		case dns:
			return []byte("a DNS answer"), 0
		case dropped:
			return nil, 0
		}
		return snmp(d)
	}
	snmpDelay := udp.delay
	udp.delay = func(d fakeDatagram) time.Duration {
		if d.port == dns {
			return slowAnswer
		}
		return snmpDelay(d)
	}
	cfg := Config{ConnectTimeout: time.Second, InitialRTTTimeout: 60 * time.Millisecond, MaxRetries: 3, RetrySample: 1, Concurrency: 1, ReportFiltered: true}
	lists := PortLists{UDP: append([]int{dns, dropped, portSNMP}, portRange(30000, 30005)...)}
	out := scanFakeUDP(t, context.Background(), nil, udp, cfg, []string{hostA}, lists)
	sent := udp.datagramsTo(hostA, portSNMP)
	if len(sent) == 0 || sent[0].wait >= slowAnswer {
		t.Fatalf("the agent's first try was not shortened, so the test proves nothing: %+v", sent)
	}
	if rec, ok := out.udpRecord(hostA, portSNMP); !ok || rec.State != output.StateOpen {
		t.Errorf("the SNMP agent: %+v, want it open\n%s", rec, strings.Join(out.messages, "\n"))
	}
	if rec, ok := out.udpRecord(hostA, dns); !ok || rec.State != output.StateOpen {
		t.Errorf("the DNS server: %+v, want it open", rec)
	}
	if rec, ok := out.udpRecord(hostA, dropped); !ok || rec.State != output.StateOpenFiltered {
		t.Errorf("the dropped port: %+v, want it open|filtered", rec)
	}
}

// epochCounts returns what the epoch a scanner's pacer is filling has
// recorded so far: attempts that drew nothing in the whole timeout, and
// attempts left out as neutral.
func epochCounts(s *Scanner) (dropped, neutral int) {
	s.pacer.mu.Lock()
	defer s.pacer.mu.Unlock()
	return s.pacer.cur.unanswered, s.pacer.cur.neutral
}

// TestASilenceOnAShortenedWaitIsNoDropToThePacer makes one try of a silent
// port on a shortened wait, then its last try on the whole timeout, by
// connection and by half-open probe, and reads what reached the pacer. The
// shortened try may only have stopped listening before a slow answer came,
// so it must reach the pacer as neutral, never as a drop: counted as one,
// it slows a scan of a host with filtered ports and late services to a
// crawl. The try that waited the whole timeout is a drop.
func TestASilenceOnAShortenedWaitIsNoDropToThePacer(t *testing.T) {
	const ceiling, floor = 200 * time.Millisecond, 20 * time.Millisecond
	for name, c := range map[string]struct {
		cfg  Config
		port int
	}{
		"connection": {Config{}, 9},
		"half-open":  {halfOpenConfig(newWire(portAnswers)), wireMute},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := c.cfg
			cfg.ConnectTimeout, cfg.MinRTTTimeout, cfg.MaxRetries, cfg.Rate, cfg.Concurrency = ceiling, floor, 1, fakeRate, 1
			cfg.ProbeTimeout = time.Second
			s, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			s.dialTCP = newFakeNet(func(string, int, int) fakeAnswer { return fakeSilent }).dial
			h := newHostState(targets.Target{Addr: netip.MustParseAddr(hostA)}, 1)
			// The host has answered at once, so a try before the last is
			// given the least wait.
			h.rtt.observe(time.Millisecond)
			j := job{target: h.target, port: c.port, host: h}

			if out := s.try(context.Background(), j); out.reason != output.ReasonNoAnswer || out.wait != floor {
				t.Fatalf("the first try: %s after a wait of %s, want no answer after the least wait, %s", out.reason, out.wait, floor)
			}
			if dropped, neutral := epochCounts(s); dropped != 0 || neutral != 1 {
				t.Errorf("after a silence on a shortened wait the pacer counts %d dropped and %d neutral, want 0 and 1", dropped, neutral)
			}
			j.round = cfg.MaxRetries
			if out := s.try(context.Background(), j); out.reason != output.ReasonNoAnswer || out.wait != ceiling {
				t.Fatalf("the last try: %s after a wait of %s, want no answer after the whole timeout, %s", out.reason, out.wait, ceiling)
			}
			if dropped, neutral := epochCounts(s); dropped != 1 || neutral != 1 {
				t.Errorf("after a silence on the whole timeout the pacer counts %d dropped and %d neutral, want 1 and 1", dropped, neutral)
			}
		})
	}
}

// TestASlowReportIsNotTakenForAWithheldOne scans, with an adaptive UDP
// wait asked for, a host that reports most closed ports at once and a few
// 300 milliseconds late. The late ones are silent on their shortened first
// try and reported closed on the last, which waits the whole timeout, as
// late as before. That is a slow report, not a host holding its reports
// back: it must not widen the spacing of the datagrams, earn the host
// extra rounds or a try after a pause.
func TestASlowReportIsNotTakenForAWithheldOne(t *testing.T) {
	quick, slow := portRange(30000, 30020), portRange(31000, 31004)
	udp := &fakeUDP{
		answer: func(fakeDatagram) ([]byte, syscall.Errno) { return nil, refusedErrnos[0] },
		delay: func(d fakeDatagram) time.Duration {
			if d.port >= slow[0] {
				return slowAnswer
			}
			return 0
		},
	}
	cfg := Config{ConnectTimeout: time.Second, MinRTTTimeout: 50 * time.Millisecond, MaxRetries: 1, Concurrency: 1}
	out := scanFakeUDP(t, context.Background(), nil, udp, cfg, []string{hostA}, PortLists{UDP: append(quick, slow...)})
	for _, port := range slow {
		sent := udp.datagramsTo(hostA, port)
		if len(sent) != 2 || sent[0].wait >= slowAnswer || sent[1].wait != cfg.ConnectTimeout {
			t.Fatalf("slow port %d was sent %+v, want a shortened try and then one of the whole timeout", port, sent)
		}
	}
	for _, said := range []string{"limits the errors it sends", "extra round", "after a pause"} {
		if contains(out.messages, said) {
			t.Errorf("reports that came late only for a shortened wait were taken for a host holding them back (%q):\n%s", said, strings.Join(out.messages, "\n"))
		}
	}
	if got := out.host(t, hostA).UDP; got == nil || got.Closed != len(quick)+len(slow) {
		t.Errorf("UDP counts = %+v, want every port closed", got)
	}
}

// TestAWithheldReportIsToldFromASlowOne holds noteLateReport to its rule
// for a port silent on shortened waits alone. A report that comes well
// inside the longest such wait was held back on the earlier try, and
// counts towards a limit; one that comes as late as that wait, or later,
// was slow, and does not. A port silent on a try of the whole timeout
// counts however late its report.
func TestAWithheldReportIsToldFromASlowOne(t *testing.T) {
	const wait = 80 * time.Millisecond
	for _, c := range []struct {
		name    string
		latency time.Duration
		full    bool
		late    int
	}{
		{"a report as quick as the host's others", time.Millisecond, false, 1},
		{"a report within three quarters of the wait", wait - wait/udpJitterDivisor, false, 1},
		{"a report that only just fits the wait", wait - time.Millisecond, false, 0},
		{"a report slower than the wait", 4 * wait, false, 0},
		{"a slow report after a silence of the whole timeout", 4 * wait, true, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHostState(targets.Target{Addr: netip.MustParseAddr(hostA)}, 4)
			h.noteSilence(2, 0, false)
			h.noteUnheard(2, wait/2)
			h.noteUnheard(2, wait)
			if c.full {
				h.noteSilence(2, 0, true)
			}
			h.noteLateReport(2, c.latency)
			if h.pace.late != c.late {
				t.Errorf("a report after %s counts %d towards a limit, want %d", c.latency, h.pace.late, c.late)
			}
		})
	}
	h := newHostState(targets.Target{Addr: netip.MustParseAddr(hostA)}, 4)
	h.noteLateReport(3, time.Millisecond)
	if h.pace.late != 0 {
		t.Error("a report for a port never silent counts towards a limit")
	}
}

// TestTheAdaptiveWaitFindsAHostThatLimitsItsErrors scans, with an adaptive
// wait asked for, a host that reports at most one closed port in each
// interval and gives no burst, as a host at a kernel's default ICMP limit
// does once its first reports are spent. It does so twice: once by UDP,
// whose closed ports the host reports, and once by the IP protocol scan
// (-sO), whose closed protocols it reports under the same limit. Every
// closed port or protocol must end closed and the host must be recognised
// as limiting its errors, both with retries above one and at one retry.
//
// With three retries and an interval shorter than a shortened wait, each
// shortened retry draws a report the earlier try was refused, in no time
// at all. That is a withheld report, and must be counted as one: the host
// is recognised before any pause is needed. With one retry and an interval
// longer than the first try and the second together, every try is over
// before the host can report again and no report is ever late; the try
// after a pause must find the limit.
func TestTheAdaptiveWaitFindsAHostThatLimitsItsErrors(t *testing.T) {
	for _, c := range []struct {
		name           string
		interval, rest time.Duration
		retries        int
		paused         bool
	}{
		{"three retries", 20 * time.Millisecond, fakeRest, 3, false},
		{"one retry", 250 * time.Millisecond, 400 * time.Millisecond, 1, true},
	} {
		cfg := Config{ConnectTimeout: 200 * time.Millisecond, MinRTTTimeout: 30 * time.Millisecond, MaxRetries: c.retries}
		ports := portRange(30000, 30015)
		if c.paused {
			ports = portRange(30000, 30005)
		}
		t.Run("UDP, "+c.name, func(t *testing.T) {
			silent := 30003
			host := &throttledHost{interval: c.interval, silent: []int{silent}}
			udp := &fakeUDP{answer: host.answer}
			out := scanFakeUDPWithRest(t, context.Background(), nil, udp, cfg, []string{hostA}, PortLists{UDP: ports}, c.rest)
			if got := out.host(t, hostA).UDP; got == nil || got.Closed != len(ports)-1 || got.OpenFiltered != 1 {
				t.Fatalf("UDP counts = %+v, want %d closed and 1 open|filtered: a closed port was mistaken for a silent one\n%s",
					got, len(ports)-1, strings.Join(out.messages, "\n"))
			}
			wantLimitFound(t, out, c.paused)
			if sent := udp.datagramsTo(hostA, silent); len(sent) < 2 || sent[0].wait >= cfg.ConnectTimeout {
				t.Errorf("the silent port was sent %+v, want a shortened first try and more after it", sent)
			}
		})
		t.Run("IP protocols, "+c.name, func(t *testing.T) {
			const dropped = 50
			l := newLab(map[string]labHost{labA: {
				protocols: []int{packet.ProtoICMP}, filteredProtocols: []int{dropped}, echo: true,
				errors: &errorLimit{interval: c.interval},
			}})
			pcfg := cfg
			pcfg.OpenTransport, pcfg.ProtocolScan = l.open, true
			list := []int{packet.ProtoICMP, dropped}
			for p := 60; p < 60+len(ports)-2; p++ {
				list = append(list, p)
			}
			out := scanFakeUDPWithRest(t, context.Background(), noDial(), silentUDP(), pcfg, []string{labA}, PortLists{Protocols: list}, c.rest)
			if got := out.host(t, labA).Protocols; got == nil || *got != (output.PortCounts{Open: 1, Closed: len(list) - 2, OpenFiltered: 1}) {
				t.Fatalf("protocol counts = %+v, want 1 open, %d closed and 1 open|filtered: a closed protocol was mistaken for a silent one\n%s",
					got, len(list)-2, strings.Join(out.messages, "\n"))
			}
			wantLimitFound(t, out, c.paused)
			if sent := l.sentOf(labA, dropped); len(sent) < 2 {
				t.Errorf("the dropped protocol was sent %d probes, want a shortened first try and more after it", len(sent))
			}
			// The try after a pause waits what the host's answers show
			// is needed, as a UDP port's does: with the first try, two
			// of the dropped protocol's tries are shortened.
			if got := shortenedTries(out, labA, dropped, cfg.ConnectTimeout); c.paused && got != 2 {
				t.Errorf("the dropped protocol had %d shortened tries, want 2\n%s", got, strings.Join(out.messages, "\n"))
			}
		})
	}
}

// shortenedTries counts the tries of an IP protocol of a host that the
// scan's log says waited less than ceiling.
func shortenedTries(out fakeScan, host string, proto int, ceiling time.Duration) int {
	prefix := fmt.Sprintf("%s protocol %d: ", host, proto)
	n := 0
	for _, m := range out.messages {
		_, waited, ok := strings.Cut(m, ", waited for at most ")
		if !ok || !strings.HasPrefix(m, prefix) {
			continue
		}
		if d, err := time.ParseDuration(waited); err == nil && d < ceiling {
			n++
		}
	}
	return n
}

// wantLimitFound checks that a scan recognised its host as limiting its
// errors, and that it paused before a last try exactly when paused says.
func wantLimitFound(t *testing.T, out fakeScan, paused bool) {
	t.Helper()
	if !contains(out.messages, "limits the errors it sends") {
		t.Errorf("the host was never recognised as limiting its errors\n%s", strings.Join(out.messages, "\n"))
	}
	if got := contains(out.messages, "after a pause"); got != paused {
		t.Errorf("a try after a pause was made: %v, want %v\n%s", got, paused, strings.Join(out.messages, "\n"))
	}
}

// TestAQuietHostIsAskedAfterAPauseOnce scans, with an adaptive UDP wait
// asked for, a host that reports its closed ports without any limit and
// keeps one port silent. The silent port's first try was shortened, so
// before it is called open|filtered it is tried once more after a pause,
// on the wait the host's answers show is needed. That try draws nothing
// too, which explains the silence, and the port is open|filtered with no
// further round.
func TestAQuietHostIsAskedAfterAPauseOnce(t *testing.T) {
	udp := &fakeUDP{answer: func(d fakeDatagram) ([]byte, syscall.Errno) {
		if d.port == udpSilent {
			return nil, 0
		}
		return nil, refusedErrnos[0]
	}}
	cfg := Config{ConnectTimeout: 150 * time.Millisecond, MinRTTTimeout: 20 * time.Millisecond, MaxRetries: 1, ReportFiltered: true}
	lists := PortLists{UDP: append(portRange(30000, 30009), udpSilent)}
	out := scanFakeUDP(t, context.Background(), nil, udp, cfg, []string{hostA}, lists)
	sent := udp.datagramsTo(hostA, udpSilent)
	if len(sent) != 3 {
		t.Fatalf("the silent port was sent %d datagrams, want a shortened try, a try of the whole timeout and one after a pause", len(sent))
	}
	if sent[1].wait != cfg.ConnectTimeout || sent[2].wait != cfg.MinRTTTimeout {
		t.Errorf("the silent port's second and third tries waited %s and %s, want the whole timeout and then the least wait, %s",
			sent[1].wait, sent[2].wait, cfg.MinRTTTimeout)
	}
	if gap := sent[2].at.Sub(sent[1].at); gap < fakeRest {
		t.Errorf("the try after a pause came %s after the one before, want at least the rest, %s", gap, fakeRest)
	}
	if rec, ok := out.udpRecord(hostA, udpSilent); !ok || rec.State != output.StateOpenFiltered {
		t.Errorf("the silent port: %+v, want it open|filtered", rec)
	}
	if contains(out.messages, "extra round") {
		t.Error("a host with no limit was given extra rounds")
	}
}

// TestATryAfterAPauseComesARestAfterTheLatestReport scans the quiet host
// of TestAQuietHostIsAskedAfterAPauseOnce with a rest longer than the whole
// timeout. The try after a pause must come at least the rest after the
// host's latest report, which is what lets a host that limits its errors
// report again; a try sent as soon as the retry before it ended would come
// sooner.
func TestATryAfterAPauseComesARestAfterTheLatestReport(t *testing.T) {
	const rest = 400 * time.Millisecond
	udp := &fakeUDP{answer: func(d fakeDatagram) ([]byte, syscall.Errno) {
		if d.port == udpSilent {
			return nil, 0
		}
		return nil, refusedErrnos[0]
	}}
	cfg := Config{ConnectTimeout: 150 * time.Millisecond, MinRTTTimeout: 20 * time.Millisecond, MaxRetries: 1, ReportFiltered: true}
	closed := portRange(30000, 30009)
	scanFakeUDPWithRest(t, context.Background(), nil, udp, cfg, []string{hostA}, PortLists{UDP: append(closed, udpSilent)}, rest)
	sent := udp.datagramsTo(hostA, udpSilent)
	if len(sent) != 3 {
		t.Fatalf("the silent port was sent %d datagrams, want a shortened try, a try of the whole timeout and one after a pause", len(sent))
	}
	var latestReport time.Time
	for _, port := range closed {
		for _, d := range udp.datagramsTo(hostA, port) {
			if d.at.After(latestReport) {
				latestReport = d.at
			}
		}
	}
	if gap := sent[2].at.Sub(latestReport); gap < rest {
		t.Errorf("the try after a pause came %s after the latest report, want at least the rest, %s", gap, rest)
	}
}

// TestASampleIsSpreadOverTheList checks spreadSample: a list no longer
// than the sample is kept whole; a longer one gives the sample's size,
// spread from the first port to near the last, in order, and every port
// left out is handed back.
func TestASampleIsSpreadOverTheList(t *testing.T) {
	var skipped []int
	skip := func(i int) { skipped = append(skipped, i) }
	if got := spreadSample([]int{4, 7}, 3, skip); !slices.Equal(got, []int{4, 7}) || skipped != nil {
		t.Errorf("a short list gave %v and left out %v", got, skipped)
	}
	list := portRange(0, 9)
	got := spreadSample(list, 4, skip)
	if !slices.Equal(got, []int{0, 2, 5, 7}) {
		t.Errorf("a sample of 4 from 10 is %v, want 0, 2, 5 and 7", got)
	}
	if all := slices.Sorted(slices.Values(append(skipped, got...))); !slices.Equal(all, list) {
		t.Errorf("the sample and the ports left out make %v, want the whole list", all)
	}
}

// TestEveryPortWhoseWaitAdaptsIsOwedAWholeWait plans the retries of a host
// whose TCP and SCTP ports were each tried only on shortened waits, beside
// a UDP port and an IP protocol, with a retry sample of one. Every TCP and
// SCTP port past the sample is owed a try that waits the whole timeout,
// since the wait of both adapts; the UDP port and the protocol are paced,
// settled when the group ends, and owed nothing here.
func TestEveryPortWhoseWaitAdaptsIsOwedAWholeWait(t *testing.T) {
	s, err := New(Config{ConnectTimeout: time.Second, MaxRetries: 1, RetrySample: 1, Rate: 1000, MinRate: 1000, Concurrency: 1, ProbeTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	lists := PortLists{TCP: []int{80, 81}, UDP: []int{53}, SCTP: []int{2905, 3868}, Protocols: []int{47}}
	r := newRun(context.Background(), s, []targets.Target{{Addr: netip.MustParseAddr(hostA)}}, lists, func(output.Record) {})
	h := r.hosts[0]
	for index := range r.ports {
		h.noteSilence(index, 0, false)
		h.postpone(index)
	}
	plans, _ := r.planRetries(r.hosts)
	if len(plans) != 1 {
		t.Fatalf("%d plans, want 1", len(plans))
	}
	owed := map[int]bool{}
	for _, index := range plans[0].owed {
		owed[r.ports[index]] = true
	}
	for _, want := range []int{81, 2905, 3868} {
		if !owed[want] {
			t.Errorf("port %d was tried only on shortened waits and is not owed a whole wait: owed %v", want, plans[0].owed)
		}
	}
	for _, paced := range []int{53, 47} {
		if owed[paced] {
			t.Errorf("paced port %d is owed a whole wait in the retry pass", paced)
		}
	}
}
