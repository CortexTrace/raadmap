package scan

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/internal/output"
)

// Benchmarks of the connect scan. docs/PERFORMANCE.md explains how to run
// them and how to read the numbers. Every connection goes to 127.0.0.1.

// Sizes of the loopback targets.
const (
	// benchFarmSize is the number of listeners in the farm.
	benchFarmSize = 128
	// benchClosedFirst and benchClosedCount name a block of loopback ports
	// that is expected to have nothing listening. It lies below the ranges
	// operating systems draw the local ports of outgoing connections from
	// (49152 and up by RFC 6335 section 6; 32768 and up on Linux), so the
	// scan's own connections can never land in it. A benchmark fails,
	// rather than report a wrong figure, if a port of the block is in use.
	benchClosedFirst = 20000
	benchClosedCount = 2000
	// benchUnlimited is a rate no machine reaches, used to measure what the
	// engine can do when the limiter is not what holds it back.
	benchUnlimited = 1e9
)

// farm opens n loopback listeners that accept each connection and close
// it, and returns their ports.
func farm(b *testing.B, n int) []int {
	b.Helper()
	portList := make([]int, n)
	for i := range n {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			b.Fatal(err)
		}
		b.Cleanup(func() { ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				c.Close()
			}
		}()
		portList[i] = ln.Addr().(*net.TCPAddr).Port
	}
	return portList
}

// benchScanner returns a scanner fixed at rate, or with the limiter out of
// the way when rate is benchUnlimited.
func benchScanner(b *testing.B, rate float64, concurrency int) *Scanner {
	b.Helper()
	fixed := MaxRate
	if rate < benchUnlimited {
		fixed = int(rate)
	}
	s, err := New(Config{Rate: fixed, MinRate: fixed, Concurrency: concurrency, ConnectTimeout: time.Second, ProbeTimeout: time.Second})
	if err != nil {
		b.Fatal(err)
	}
	if rate >= benchUnlimited {
		s.limiter.setRate(rate)
	}
	return s
}

// runBench scans portList b.N times and reports the connections made each
// second. It fails if any attempt went wrong, so a number is never reported
// for a run that this machine could not carry out cleanly.
func runBench(b *testing.B, s *Scanner, portList []int, wantOpen bool) {
	b.Helper()
	attempts := 0
	b.ResetTimer()
	for range b.N {
		st := s.Run(context.Background(), loopback, portList, func(output.Record) {})
		attempts += len(portList)
		right := st.Closed
		if wantOpen {
			right = st.Open
		}
		if right != len(portList) || s.LocalFailures() != 0 || s.LocalRetries() != 0 {
			b.Fatalf("scan of %d ports gave %d open, %d closed, %d filtered, with %d attempt(s) this machine could not make and %d made again after a wait, so the figure would be wrong. "+
				"Attempts this machine could not make, and filtered ports, mean it ran short of local ports or sockets: wait a minute, then use a smaller -benchtime and -count 1. "+
				"An open port in a run against closed ports means something is listening in %d-%d.",
				len(portList), st.Open, st.Closed, st.Filtered, s.LocalFailures(), s.LocalRetries(), benchClosedFirst, benchClosedFirst+benchClosedCount-1)
		}
	}
	b.ReportMetric(float64(attempts)/b.Elapsed().Seconds(), "conn/s")
	b.ReportMetric(0, "ns/op")
}

// BenchmarkEngineInMemory measures the engine alone: the feeder, limiter,
// pacer and bookkeeping, with a dial that answers at once from memory.
func BenchmarkEngineInMemory(b *testing.B) {
	s := benchScanner(b, benchUnlimited, 256)
	refused := &net.OpError{Op: "dial", Err: refusedErrnos[0]}
	s.dialTCP = func(context.Context, string, time.Duration) (net.Conn, error) { return nil, refused }
	runBench(b, s, portRange(1, benchClosedCount), false)
}

// BenchmarkLoopbackClosedUnlimited measures how many refused connections a
// second the dial path manages on loopback with no rate limit.
func BenchmarkLoopbackClosedUnlimited(b *testing.B) {
	s := benchScanner(b, benchUnlimited, 256)
	runBench(b, s, portRange(benchClosedFirst, benchClosedFirst+benchClosedCount-1), false)
}

// BenchmarkLoopbackClosedAtRate measures how closely the scan keeps to a
// requested rate against closed ports.
func BenchmarkLoopbackClosedAtRate(b *testing.B) {
	for _, rate := range []float64{1000, 5000, MaxRate} {
		b.Run(rateName(rate), func(b *testing.B) {
			s := benchScanner(b, rate, 256)
			runBench(b, s, portRange(benchClosedFirst, benchClosedFirst+benchClosedCount-1), false)
		})
	}
}

// BenchmarkLoopbackFarmUnlimited measures accepted connections a second
// against the farm of listeners with no rate limit.
func BenchmarkLoopbackFarmUnlimited(b *testing.B) {
	s := benchScanner(b, benchUnlimited, 64)
	runBench(b, s, farm(b, benchFarmSize), true)
}

// BenchmarkLoopbackFarmAtRate measures how closely the scan keeps to a
// requested rate against the farm of listeners.
func BenchmarkLoopbackFarmAtRate(b *testing.B) {
	for _, rate := range []float64{1000, 5000, MaxRate} {
		b.Run(rateName(rate), func(b *testing.B) {
			s := benchScanner(b, rate, 64)
			runBench(b, s, farm(b, benchFarmSize), true)
		})
	}
}

// BenchmarkLimiterWait measures the cost of taking one slot when none has
// to be waited for.
func BenchmarkLimiterWait(b *testing.B) {
	l := newLimiter(MaxRate)
	l.setRate(benchUnlimited)
	ctx := context.Background()
	for b.Loop() {
		_ = l.wait(ctx)
	}
}

// rateName labels a sub-benchmark with its rate.
func rateName(rate float64) string {
	switch rate {
	case 1000:
		return "1000-a-second"
	case 5000:
		return "5000-a-second"
	default:
		return "10000-a-second"
	}
}
