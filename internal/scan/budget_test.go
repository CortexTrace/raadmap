package scan

import (
	"bufio"
	"context"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/db"
	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/probe"
	"github.com/cortextrace/raadmap/internal/targets"
)

// Budget test timings. Without a budget a silent port would cost the
// greeting wait plus a probe timeout for the TLS handshake, GET / and each
// of the twelve protocol probes: about 14 s at these settings, so a scan
// that ends near the budget shows the budget did the stopping.
const (
	budgetProbeTimeout = time.Second
	budgetGreetingWait = 300 * time.Millisecond
	testPortBudget     = 1500 * time.Millisecond
	// budgetMargin allows for the connect scan, the rate limiter and
	// goroutine scheduling on a busy test machine.
	budgetMargin = 750 * time.Millisecond
	// hintedRedisPort is the IANA Redis port, used only as the port number
	// the identifier sees; the server itself listens on an ephemeral port.
	hintedRedisPort = 6379
)

// listenSilent opens a loopback listener that accepts every connection and
// never sends a byte, holding each connection open until the test ends.
func listenSilent(t *testing.T) int {
	t.Helper()
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	return listen(t, func(net.Conn) { <-stop })
}

// TestPortBudgetStopsSilentPort scans a port that accepts and never
// answers. The scan must end within the budget plus a small margin, and
// the record must say identification stopped on its budget.
func TestPortBudgetStopsSilentPort(t *testing.T) {
	port := listenSilent(t)
	fdb, err := db.Load()
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{
		Rate: testRate, Concurrency: 1, ConnectTimeout: time.Second,
		ProbeTimeout: budgetProbeTimeout, GreetingWait: budgetGreetingWait,
		PortBudget: testPortBudget, Identify: true, DB: fdb,
	})
	if err != nil {
		t.Fatal(err)
	}
	var got []output.Record
	start := time.Now()
	s.Run(context.Background(), []targets.Target{{Addr: netip.MustParseAddr("127.0.0.1")}}, []int{port},
		func(r output.Record) { got = append(got, r) })
	elapsed := time.Since(start)

	if elapsed > testPortBudget+budgetMargin {
		t.Errorf("scan took %v, want at most %v", elapsed, testPortBudget+budgetMargin)
	}
	if len(got) != 1 {
		t.Fatalf("got %d records, want 1", len(got))
	}
	r := got[0]
	if r.Service != output.ServiceUnknown || r.Product != "" {
		t.Errorf("silent port identified as %s/%q", r.Service, r.Product)
	}
	if !r.StoppedOnBudget {
		t.Error("record does not state that identification stopped on its budget")
	}
}

// TestPortBudgetNeverStarvesHintedProbe gives a port a budget shorter than
// the greeting wait, so the budget is spent before the hinted probe starts,
// and the server takes longer than the budget to answer that probe. The
// hinted Redis probe must still run to the end and identify the service.
func TestPortBudgetNeverStarvesHintedProbe(t *testing.T) {
	const (
		tinyBudget = 100 * time.Millisecond
		slowAnswer = 600 * time.Millisecond
	)
	port := listen(t, func(c net.Conn) {
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil || !strings.HasPrefix(line, "INFO") {
			return
		}
		time.Sleep(slowAnswer)
		body := "# Server\r\nredis_version:9.8.7\r\n"
		c.Write([]byte("$" + strconv.Itoa(len(body)) + "\r\n" + body + "\r\n"))
	})
	fdb, err := db.Load()
	if err != nil {
		t.Fatal(err)
	}
	runner := probe.NewRunner(probe.Config{Timeout: budgetProbeTimeout, GreetingWait: budgetGreetingWait, UserAgent: probe.DefaultUserAgent})
	id := Identifier{Runner: runner, DB: fdb, Budget: tinyBudget}
	target := probe.Target{
		Address:    net.JoinHostPort("127.0.0.1", strconv.Itoa(port)),
		HostHeader: "127.0.0.1",
		Port:       hintedRedisPort,
	}
	got := id.Identify(context.Background(), target)
	if got.Match == nil || got.Match.ID != "redis-info" || got.Match.Version != "9.8.7" {
		t.Fatalf("match = %+v, want redis-info 9.8.7 from the hinted probe", got.Match)
	}
	if got.StoppedOnBudget {
		t.Error("identification finished on a match but is marked as stopped on its budget")
	}
}

// TestPortBudgetZeroMeansNoLimit checks that an identifier without a budget
// never marks a record as stopped on one.
func TestPortBudgetZeroMeansNoLimit(t *testing.T) {
	port := listen(t, func(c net.Conn) { c.Write([]byte("SSH-2.0-OpenSSH_9.9p1\r\n")) })
	fdb, err := db.Load()
	if err != nil {
		t.Fatal(err)
	}
	runner := probe.NewRunner(probe.Config{Timeout: budgetProbeTimeout, GreetingWait: budgetGreetingWait, UserAgent: probe.DefaultUserAgent})
	id := Identifier{Runner: runner, DB: fdb}
	got := id.Identify(context.Background(), ProbeTarget("127.0.0.1", port, ""))
	if got.Match == nil || got.Match.ID != "openssh-banner" || got.StoppedOnBudget {
		t.Fatalf("match = %+v, stopped on budget = %v", got.Match, got.StoppedOnBudget)
	}
}
