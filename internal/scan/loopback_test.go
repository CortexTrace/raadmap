package scan

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/db"
	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/targets"
)

// loopback is the only real address the tests connect to.
var loopback = []targets.Target{{Addr: netip.MustParseAddr("127.0.0.1")}}

// TestFirstProbeReusesTheScanConnection checks that a service identified
// from its greeting sees one connection in all: the one that found the port
// open is handed to the greeting probe rather than closed and reopened.
func TestFirstProbeReusesTheScanConnection(t *testing.T) {
	var accepted atomic.Int32
	port := listen(t, func(c net.Conn) {
		accepted.Add(1)
		c.Write([]byte("SSH-2.0-OpenSSH_9.9p1\r\n"))
		time.Sleep(testGreetingWait * 2)
	})
	fdb, err := db.Load()
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{
		Rate: testRate, Concurrency: 4, ConnectTimeout: time.Second,
		ProbeTimeout: testProbeTimeout, GreetingWait: testGreetingWait,
		Identify: true, DB: fdb,
	})
	if err != nil {
		t.Fatal(err)
	}
	var got []output.Record
	s.Run(context.Background(), loopback, []int{port}, func(r output.Record) { got = append(got, r) })
	if len(got) != 1 || got[0].Product != "OpenSSH" || got[0].Reason != output.ReasonConnected {
		t.Fatalf("records = %+v", got)
	}
	if n := accepted.Load(); n != 1 {
		t.Errorf("the service saw %d connections, want 1", n)
	}
}

// TestHostDetailsFromALoopbackScan checks the per-host entry: up, a
// latency, the counts and the operating system a service stated.
func TestHostDetailsFromALoopbackScan(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "Apache/2.4.69 (Debian)")
		w.Write([]byte("hello"))
	}))
	defer srv.Close()
	fdb, err := db.Load()
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{
		Rate: testRate, Concurrency: 4, ConnectTimeout: time.Second,
		ProbeTimeout: testProbeTimeout, GreetingWait: testGreetingWait,
		Identify: true, DB: fdb,
	})
	if err != nil {
		t.Fatal(err)
	}
	closed := closedPort(t)
	var mu sync.Mutex
	var records []output.Record
	stats := s.Run(context.Background(), loopback, []int{serverPort(t, srv), closed}, func(r output.Record) {
		mu.Lock()
		defer mu.Unlock()
		records = append(records, r)
	})
	if len(stats.HostDetails) != 1 {
		t.Fatalf("host details = %+v", stats.HostDetails)
	}
	h := stats.HostDetails[0]
	if !h.Up || h.IP != "127.0.0.1" || h.Open != 1 || h.Closed != 1 || h.Filtered != 0 {
		t.Errorf("host = %+v, want up with 1 open and 1 closed", h)
	}
	if h.LatencyMS <= 0 {
		t.Errorf("latency = %v, want a positive median", h.LatencyMS)
	}
	if len(records) != 1 || records[0].OS == "" {
		t.Fatalf("records = %+v, want one with the operating system the server stated", records)
	}
	if !slices.Equal(h.OS, []string{records[0].OS}) {
		t.Errorf("host OS = %v, want %q as its service stated", h.OS, records[0].OS)
	}
}

// TestClassifyRealRefusal checks the classification against the system's
// own error for a refused connection, not only the in-memory one.
func TestClassifyRealRefusal(t *testing.T) {
	port := closedPort(t)
	s, err := New(Config{Rate: testRate, Concurrency: 1, ConnectTimeout: time.Second, ProbeTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	h := newHostState(loopback[0], 1)
	res := s.connect(context.Background(), job{target: loopback[0], port: port, host: h})
	if res.state != stateClosed || res.reason != output.ReasonRefused || !res.fromHost() {
		t.Errorf("outcome = %+v, want closed and refused", res)
	}
}

// TestIdentificationDoesNotHoldUpTheScan checks that the connect scan
// settles every port while the services found first are still being
// identified: identification has its own workers and never borrows the
// scan's.
func TestIdentificationDoesNotHoldUpTheScan(t *testing.T) {
	const (
		silentPorts = 8
		lastPort    = 400
		greeting    = 300 * time.Millisecond
	)
	// The lowest ports are open and never say a word, so identifying each
	// one costs at least the greeting wait; every other port refuses.
	f := newFakeNet(func(_ string, port, _ int) fakeAnswer {
		if port <= silentPorts {
			return fakeOpen
		}
		return fakeRefused
	})
	fdb, err := db.Load()
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{
		Rate: fakeRate, MinRate: fakeRate, Concurrency: 4, IdentifyConcurrency: 4,
		ConnectTimeout: fakeTimeout, ProbeTimeout: greeting, GreetingWait: greeting, PortBudget: greeting,
		Identify: true, DB: fdb,
	})
	if err != nil {
		t.Fatal(err)
	}
	s.dialTCP = f.dial
	settled := make(chan time.Duration, 1)
	begun := time.Now()
	go func() {
		for {
			if done, total := s.Progress(); total > 0 && done == total {
				settled <- time.Since(begun)
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
	var mu sync.Mutex
	records := 0
	target := []targets.Target{{Addr: netip.MustParseAddr(hostA)}}
	s.Run(context.Background(), target, portRange(1, lastPort), func(output.Record) {
		mu.Lock()
		defer mu.Unlock()
		records++
	})
	whole := time.Since(begun)
	scanTook := <-settled
	if records != silentPorts {
		t.Fatalf("%d records, want %d", records, silentPorts)
	}
	if scanTook >= greeting {
		t.Errorf("every port was settled only after %s; the scan waited for identification, which takes at least %s a port", scanTook, greeting)
	}
	if whole < greeting {
		t.Errorf("the run took %s, less than one greeting wait: the silent services were not identified", whole)
	}
}
