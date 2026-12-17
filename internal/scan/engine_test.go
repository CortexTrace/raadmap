package scan

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/internal/output"
)

// Addresses of the in-memory network's hosts.
const (
	hostA = "192.0.2.1"
	hostB = "192.0.2.2"
	hostC = "192.0.2.3"
)

func TestDiscoveryScansOnlyHostsThatAnswer(t *testing.T) {
	f := newFakeNet(func(host string, port, _ int) fakeAnswer {
		switch {
		case host == hostA && port == 8000:
			return fakeOpen
		case host == hostA:
			return fakeRefused
		case host == hostC && port == discoveryHTTPS:
			return fakeOpen
		default:
			return fakeSilent
		}
	})
	portList := portRange(8000, 8009)
	got := scanFake(t, context.Background(), f, Config{Discover: true}, []string{hostA, hostB, hostC}, portList)

	a, b, c := got.host(t, hostA), got.host(t, hostB), got.host(t, hostC)
	if !a.Up || a.Open != 1 || a.Closed != 9 || a.Filtered != 0 {
		t.Errorf("host A = %+v, want up with 1 open and 9 closed", a)
	}
	if b.Up || b.Open+b.Closed+b.Filtered != 0 {
		t.Errorf("host B = %+v, want down and unscanned", b)
	}
	if want := len(DefaultDiscoveryPorts()); f.attemptsOnHost(hostB) != want {
		t.Errorf("down host got %d attempts, want only the %d of discovery", f.attemptsOnHost(hostB), want)
	}
	if !c.Up || c.Filtered != len(portList) {
		t.Errorf("host C = %+v, want up with every listed port filtered", c)
	}
	if _, ok := got.record(hostC, discoveryHTTPS); ok {
		t.Error("a discovery port outside the port list was reported")
	}
	if got.stats.Open != 1 || got.stats.Hosts != 3 || len(got.stats.HostDetails) != 3 {
		t.Errorf("stats = %+v", got.stats)
	}
	if a.LatencyMS < 0 {
		t.Errorf("latency = %v", a.LatencyMS)
	}
}

func TestDiscoveryOutcomeCountsForListedPort(t *testing.T) {
	f := newFakeNet(func(_ string, port, _ int) fakeAnswer {
		if port == discoveryHTTP {
			return fakeOpen
		}
		return fakeRefused
	})
	portList := []int{discoverySSH, discoveryHTTP, 8001, 8002, 8003}
	got := scanFake(t, context.Background(), f, Config{Discover: true}, []string{hostA}, portList)
	if h := got.host(t, hostA); h.Open != 1 || h.Closed != 4 {
		t.Errorf("host = %+v, want 1 open and 4 closed", h)
	}
	for _, p := range []int{discoverySSH, discoveryHTTP} {
		if n := f.attemptsOn(hostA, p); n != 1 {
			t.Errorf("port %d was tried %d times, want once: discovery already settled it", p, n)
		}
	}
	if r, ok := got.record(hostA, discoveryHTTP); !ok || r.State != output.StateOpen || r.Reason != output.ReasonConnected {
		t.Errorf("record = %+v, %v", r, ok)
	}
}

func TestDiscoveryOnlyScansNoPort(t *testing.T) {
	f := newFakeNet(func(host string, _, _ int) fakeAnswer {
		if host == hostA {
			return fakeRefused
		}
		return fakeSilent
	})
	got := scanFake(t, context.Background(), f, Config{Discover: true, DiscoveryOnly: true}, []string{hostA, hostB}, nil)
	if !got.host(t, hostA).Up || got.host(t, hostB).Up {
		t.Errorf("hosts = %+v", got.stats.HostDetails)
	}
	if len(got.records) != 0 {
		t.Errorf("discovery-only emitted %d record(s)", len(got.records))
	}
}

func TestDiscoveryIsSkippedWhenTheScanIsNoLarger(t *testing.T) {
	f := newFakeNet(func(_ string, port, _ int) fakeAnswer {
		if port == 5432 {
			return fakeOpen
		}
		return fakeSilent
	})
	got := scanFake(t, context.Background(), f, Config{Discover: true}, []string{hostA}, []int{5432})
	if h := got.host(t, hostA); !h.Up || h.Open != 1 {
		t.Errorf("host = %+v, want the open port found without discovery", h)
	}
	if n := f.attemptsOnHost(hostA); n != 1 {
		t.Errorf("%d attempts, want 1: no discovery port should be touched", n)
	}
}

func TestRetryFindsPortThatAnsweredSecondTime(t *testing.T) {
	answer := func(_ string, port, nth int) fakeAnswer {
		if port == 9001 && nth >= 2 {
			return fakeOpen
		}
		if port == 9002 {
			return fakeRefused
		}
		return fakeSilent
	}
	portList := []int{9001, 9002, 9003}
	without := scanFake(t, context.Background(), newFakeNet(answer), Config{}, []string{hostA}, portList)
	if h := without.host(t, hostA); h.Open != 0 || h.Filtered != 2 {
		t.Errorf("without retries host = %+v, want the lost port filtered", h)
	}
	f := newFakeNet(answer)
	with := scanFake(t, context.Background(), f, Config{MaxRetries: 2}, []string{hostA}, portList)
	if h := with.host(t, hostA); h.Open != 1 || h.Closed != 1 || h.Filtered != 1 {
		t.Errorf("with retries host = %+v, want 1 open, 1 closed, 1 filtered", h)
	}
	if n := f.attemptsOn(hostA, 9002); n != 1 {
		t.Errorf("refused port tried %d times; a refusal is an answer and is never retried", n)
	}
	if n := f.attemptsOn(hostA, 9003); n != 3 {
		t.Errorf("silent port tried %d times, want 3 (one attempt and two retries)", n)
	}
}

func TestRetrySampleStopsRetryingAFilter(t *testing.T) {
	const sample = 4
	portList := portRange(10000, 10099)
	f := newFakeNet(func(host string, port, nth int) fakeAnswer {
		if host == hostB && port == 10000 && nth >= 2 {
			return fakeOpen
		}
		return fakeSilent
	})
	got := scanFake(t, context.Background(), f, Config{MaxRetries: 1, RetrySample: sample}, []string{hostA, hostB}, portList)
	if n := f.attemptsOnHost(hostA); n != len(portList)+sample {
		t.Errorf("filtered host got %d attempts, want %d: only the sample retried", n, len(portList)+sample)
	}
	if h := got.host(t, hostA); h.Filtered != len(portList) {
		t.Errorf("filtered host = %+v", h)
	}
	if n := f.attemptsOnHost(hostB); n != 2*len(portList) {
		t.Errorf("lossy host got %d attempts, want %d: a retried port answered, so all are retried", n, 2*len(portList))
	}
	if h := got.host(t, hostB); h.Open != 1 || h.Filtered != len(portList)-1 {
		t.Errorf("lossy host = %+v", h)
	}
}

func TestUnreachableIsFilteredAndNotRetried(t *testing.T) {
	f := newFakeNet(func(string, int, int) fakeAnswer { return fakeUnreachable })
	got := scanFake(t, context.Background(), f, Config{MaxRetries: 2, ReportFiltered: true}, []string{hostA}, []int{7001})
	r, ok := got.record(hostA, 7001)
	if !ok || r.State != output.StateFiltered || r.Reason != output.ReasonUnreachable {
		t.Errorf("record = %+v, %v", r, ok)
	}
	if n := f.attemptsOn(hostA, 7001); n != 1 {
		t.Errorf("unreachable port tried %d times, want 1", n)
	}
	// With host discovery skipped the host is scanned as up, and the
	// report says it is up only because it was told to be.
	if h := got.host(t, hostA); h.FoundBy != output.FoundAssumed || h.FoundReason != output.ReasonSkipDiscovery {
		t.Errorf("a host the network reported unreachable counts as having answered: %+v", h)
	}
}

func TestClosedAndFilteredAreReportedOnlyWhenAsked(t *testing.T) {
	answer := func(_ string, port, _ int) fakeAnswer {
		switch port {
		case 22:
			return fakeRefused
		case 9999:
			return fakeSilent
		}
		return fakeOpen
	}
	portList := []int{22, 4444, 9999}
	quiet := scanFake(t, context.Background(), newFakeNet(answer), Config{}, []string{hostA}, portList)
	if len(quiet.records) != 1 || quiet.records[0].Port != 4444 {
		t.Errorf("default records = %+v, want only the open port", quiet.records)
	}
	all := scanFake(t, context.Background(), newFakeNet(answer), Config{ReportClosed: true, ReportFiltered: true}, []string{hostA}, portList)
	closed, _ := all.record(hostA, 22)
	filtered, _ := all.record(hostA, 9999)
	if closed.State != output.StateClosed || closed.Reason != output.ReasonRefused || closed.ServiceGuess != "ssh" {
		t.Errorf("closed record = %+v", closed)
	}
	if filtered.State != output.StateFiltered || filtered.Reason != output.ReasonNoAnswer || filtered.Service != output.ServiceUnknown {
		t.Errorf("filtered record = %+v", filtered)
	}
	if len(all.records) != 3 {
		t.Errorf("%d records, want 3", len(all.records))
	}
}

func TestHostTimeLimitLeavesPortsUntested(t *testing.T) {
	const limit = 60 * time.Millisecond
	f := newFakeNet(func(string, int, int) fakeAnswer { return fakeSilent })
	portList := portRange(20000, 20199)
	got := scanFake(t, context.Background(), f, Config{HostTimeout: limit, Rate: 200, MinRate: 200}, []string{hostA}, portList)
	h := got.host(t, hostA)
	if settled := h.Open + h.Closed + h.Filtered; settled == 0 || settled >= len(portList) {
		t.Errorf("settled %d of %d ports; the time limit should stop the host part-way", settled, len(portList))
	}
	if done, total := got.scanner.Progress(); done != total {
		t.Errorf("progress %d of %d, want every port accounted for", done, total)
	}
	if !slices.ContainsFunc(got.logs, func(s string) bool { return strings.Contains(s, "time limit") }) {
		t.Error("the time limit was not reported")
	}
}

func TestLocalFailureIsNeverBlamedOnTheTarget(t *testing.T) {
	f := newFakeNet(func(_ string, port, nth int) fakeAnswer {
		if port == 1 {
			return fakeLocal
		}
		if nth == 1 {
			return fakeLocal
		}
		return fakeRefused
	})
	got := scanFake(t, context.Background(), f, Config{Rate: 1000, MinRate: 10}, []string{hostA}, []int{1, 2})
	h := got.host(t, hostA)
	if h.Closed != 1 || h.Filtered != 0 {
		t.Errorf("host = %+v, want the recovered port closed and nothing filtered", h)
	}
	if n := got.scanner.LocalFailures(); n != 1 {
		t.Errorf("local failures = %d, want 1", n)
	}
	if n := got.scanner.LocalRetries(); n != 3 {
		t.Errorf("local retries = %d, want 3: both ports once, then the one still failing once more", n)
	}
	if rate := got.scanner.CurrentRate(); rate >= 1000 {
		t.Errorf("rate stayed at %.0f after this machine ran out of sockets", rate)
	}
}

func TestStoppedScanCountsNothingAsFiltered(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	f := newFakeNet(func(string, int, int) fakeAnswer { return fakeSilent })
	time.AfterFunc(fakeTimeout/4, cancel)
	got := scanFake(t, ctx, f, Config{ConnectTimeout: time.Second}, []string{hostA}, portRange(1, 50))
	if h := got.host(t, hostA); h.Filtered != 0 {
		t.Errorf("host = %+v; attempts cut short by the stop must not be reported as filtered", h)
	}
}

// fakeResolver answers reverse lookups from a table.
type fakeResolver map[string][]string

func (f fakeResolver) LookupAddr(_ context.Context, addr string) ([]string, error) {
	return f[addr], nil
}

func TestReverseNamesAreCleaned(t *testing.T) {
	resolver := fakeResolver{
		hostA: {"web.example.test.", "web.example.test.", "bad\x1b[2Jname.test.", ""},
		hostB: {"never.asked.test."},
	}
	answer := func(host string, _, _ int) fakeAnswer {
		if host == hostA {
			return fakeRefused
		}
		return fakeSilent
	}
	up := scanFake(t, context.Background(), newFakeNet(answer), Config{Reverse: ReverseUp, Resolver: resolver}, []string{hostA, hostB}, []int{80})
	if names := up.host(t, hostA).ReverseNames; !slices.Equal(names, []string{"web.example.test"}) {
		t.Errorf("names = %q, want the one well-formed name once", names)
	}
	if names := up.host(t, hostB).ReverseNames; names != nil {
		t.Errorf("a host that never answered was looked up: %q", names)
	}
	all := scanFake(t, context.Background(), newFakeNet(answer), Config{Reverse: ReverseAll, Resolver: resolver}, []string{hostA, hostB}, []int{80})
	if names := all.host(t, hostB).ReverseNames; !slices.Equal(names, []string{"never.asked.test"}) {
		t.Errorf("names = %q", names)
	}
	off := scanFake(t, context.Background(), newFakeNet(answer), Config{Resolver: resolver}, []string{hostA}, []int{80})
	if names := off.host(t, hostA).ReverseNames; names != nil {
		t.Errorf("lookups are off by default, got %q", names)
	}
}

func TestMedianAndOSRanking(t *testing.T) {
	if got := medianMS([]time.Duration{3 * time.Millisecond, time.Millisecond, 2 * time.Millisecond}); got != 2 {
		t.Errorf("median of three = %v, want 2", got)
	}
	if got := medianMS([]time.Duration{time.Millisecond, 2 * time.Millisecond}); got != 1.5 {
		t.Errorf("median of two = %v, want 1.5", got)
	}
	if got := medianMS(nil); got != 0 {
		t.Errorf("median of none = %v", got)
	}
	got := rankOS(map[string]int{"Linux": 1, "Debian": 3, "Alpine": 1})
	if !slices.Equal(got, []string{"Debian", "Alpine", "Linux"}) {
		t.Errorf("ranking = %v", got)
	}
}

func TestBitset(t *testing.T) {
	b := newBitset(130)
	for _, i := range []int{129, 0, 64} {
		b.set(i)
	}
	if !b.has(64) || b.has(63) {
		t.Error("membership is wrong")
	}
	if got := b.drain(); !slices.Equal(got, []int{0, 64, 129}) {
		t.Errorf("drain = %v", got)
	}
	if got := b.drain(); len(got) != 0 {
		t.Errorf("second drain = %v", got)
	}
	if bitset(nil).has(5) {
		t.Error("an unallocated set holds nothing")
	}
}

// unregisteredPort lies in the range IANA sets aside for private and
// short-lived use (RFC 6335 s6), where no service is ever registered.
const unregisteredPort = 50000

func TestOpenPortGetsARegisteredNameAsAGuessWhenNothingIsAsked(t *testing.T) {
	f := newFakeNet(func(string, int, int) fakeAnswer { return fakeOpen })
	got := scanFake(t, context.Background(), f, Config{}, []string{hostA}, []int{discoverySSH, unregisteredPort})
	ssh, _ := got.record(hostA, discoverySSH)
	if ssh.Service != output.ServiceUnknown || ssh.ServiceGuess != "ssh" {
		t.Errorf("record = %+v, want an unknown service with the registered name as a guess", ssh)
	}
	if other, _ := got.record(hostA, unregisteredPort); other.ServiceGuess != "" {
		t.Errorf("a port with no registration got the guess %q", other.ServiceGuess)
	}
}

func TestDiscoversSaysWhenADiscoveryPassRuns(t *testing.T) {
	four := Config{Discover: true}
	cases := []struct {
		cfg   Config
		ports int
		want  bool
	}{
		{Config{}, 1000, false},
		{four, len(DefaultDiscoveryPorts()), false},
		{four, len(DefaultDiscoveryPorts()) + 1, true},
		{Config{Discover: true, DiscoveryOnly: true}, 0, true},
		{Config{Discover: true, DiscoveryPorts: []int{}}, 1000, false},
		{Config{Discover: true, DiscoveryPorts: []int{22}}, 2, true},
	}
	for _, c := range cases {
		if got := c.cfg.Discovers(c.ports); got != c.want {
			t.Errorf("%+v with %d ports: Discovers = %v, want %v", c.cfg, c.ports, got, c.want)
		}
	}
}
