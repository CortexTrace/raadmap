package scan

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/targets"
)

// fakeAnswer is how the in-memory network answers one connection attempt.
type fakeAnswer int

const (
	// fakeSilent never answers: the attempt waits out its timeout.
	fakeSilent fakeAnswer = iota
	fakeOpen
	fakeRefused
	fakeUnreachable
	// fakeLocal fails as if this machine had run out of sockets.
	fakeLocal
)

// Timings for scans of the in-memory network.
const (
	fakeTimeout = 40 * time.Millisecond
	fakeRate    = 5000
)

// fakeNet is a network that exists only in memory, so the engine's
// handling of silence, refusals and failures can be tested exactly.
type fakeNet struct {
	// answer decides the outcome of the nth attempt (from 1) on a host and
	// port.
	answer func(host string, port, nth int) fakeAnswer

	mu       sync.Mutex
	attempts map[string]int
}

// newFakeNet returns a network that answers with answer.
func newFakeNet(answer func(host string, port, nth int) fakeAnswer) *fakeNet {
	return &fakeNet{answer: answer, attempts: make(map[string]int)}
}

// dial is the dialFunc of the network.
func (f *fakeNet) dial(ctx context.Context, address string, timeout time.Duration) (net.Conn, error) {
	host, portText, _ := net.SplitHostPort(address)
	port, _ := strconv.Atoi(portText)
	f.mu.Lock()
	f.attempts[address]++
	nth := f.attempts[address]
	f.mu.Unlock()
	switch f.answer(host, port, nth) {
	case fakeOpen:
		client, server := net.Pipe()
		go func() {
			_, _ = io.Copy(io.Discard, server)
			_ = server.Close()
		}()
		return client, nil
	case fakeRefused:
		return nil, dialError(refusedErrnos[0])
	case fakeUnreachable:
		return nil, dialError(unreachableErrnos[0])
	case fakeLocal:
		return nil, dialError(localErrnos[0])
	default:
		select {
		case <-time.After(timeout):
			return nil, &net.OpError{Op: "dial", Err: os.ErrDeadlineExceeded}
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// dialError wraps an error number the way the net package does. The
// numbers come from the engine's own lists, so the in-memory network
// answers correctly on every operating system.
func dialError(number syscall.Errno) error {
	return &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", number)}
}

// attemptsOn returns how many attempts were made on a host and port.
func (f *fakeNet) attemptsOn(host string, port int) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.attempts[net.JoinHostPort(host, strconv.Itoa(port))]
}

// attemptsOnHost returns how many attempts were made on a host.
func (f *fakeNet) attemptsOnHost(host string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	total := 0
	for address, n := range f.attempts {
		if h, _, _ := net.SplitHostPort(address); h == host {
			total += n
		}
	}
	return total
}

// fakeScan is the result of scanning the in-memory network.
type fakeScan struct {
	stats   output.Stats
	records []output.Record
	scanner *Scanner
	// logs are the formats of the messages the scan logged, and messages
	// the same messages written out.
	logs     []string
	messages []string
}

// host returns the details of the host with the given address.
func (fs fakeScan) host(t *testing.T, ip string) output.Host {
	t.Helper()
	for _, h := range fs.stats.HostDetails {
		if h.IP == ip {
			return h
		}
	}
	t.Fatalf("no host %s in %+v", ip, fs.stats.HostDetails)
	return output.Host{}
}

// record returns the record for a host and port, if one was emitted.
func (fs fakeScan) record(ip string, port int) (output.Record, bool) {
	for _, r := range fs.records {
		if r.IP == ip && r.Port == port {
			return r, true
		}
	}
	return output.Record{}, false
}

// scanFake scans hosts and ports on the in-memory network. Fields of cfg
// left at zero get values that suit a fast, fixed-rate test.
func scanFake(t *testing.T, ctx context.Context, f *fakeNet, cfg Config, hosts []string, portList []int) fakeScan {
	t.Helper()
	return scanWith(t, ctx, f.dial, cfg, hosts, portList)
}

// scanWith is scanFake with the dialler given, for a test that wraps the
// in-memory network's own.
func scanWith(t *testing.T, ctx context.Context, dial dialFunc, cfg Config, hosts []string, portList []int) fakeScan {
	t.Helper()
	if cfg.Rate == 0 {
		cfg.Rate, cfg.MinRate = fakeRate, fakeRate
	}
	if cfg.Concurrency == 0 {
		cfg.Concurrency = 256
	}
	if cfg.ConnectTimeout == 0 {
		cfg.ConnectTimeout = fakeTimeout
	}
	cfg.ProbeTimeout = time.Second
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
	s.dialTCP = dial
	s.localPauses = []time.Duration{time.Millisecond, time.Millisecond}
	tgts := make([]targets.Target, len(hosts))
	for i, h := range hosts {
		tgts[i] = targets.Target{Addr: netip.MustParseAddr(h)}
	}
	out.scanner = s
	out.stats = s.Run(ctx, tgts, portList, func(r output.Record) {
		mu.Lock()
		defer mu.Unlock()
		out.records = append(out.records, r)
	})
	return out
}

// portRange lists the ports from first to last.
func portRange(first, last int) []int {
	var out []int
	for p := first; p <= last; p++ {
		out = append(out, p)
	}
	return out
}
