package scan

import (
	"context"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/db"
	"github.com/cortextrace/raadmap/internal/probe"
)

// Echo test settings: an echo answers at once, so short waits suffice.
const (
	echoProbeWait = 300 * time.Millisecond
	echoGreeting  = 50 * time.Millisecond
	echoIdleGap   = 50 * time.Millisecond
)

// listenEcho opens a loopback listener that sends every byte it receives
// straight back, as an echo service does.
func listenEcho(t *testing.T) int {
	t.Helper()
	return listen(t, func(c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(echoProbeWait * 4))
		_, _ = io.Copy(c, c)
	})
}

// TestNoTCPRequestIsNamedFromItsOwnEcho sends each protocol probe to an
// echo service, so the probe's own request comes back as its answer, and
// matches that answer against the database. Nothing of the probe's
// protocol may match: an echo is not the service (the TCP side of the
// database's TestNoUDPRequestMatchesAsItsOwnAnswer).
func TestNoTCPRequestIsNamedFromItsOwnEcho(t *testing.T) {
	port := listenEcho(t)
	fdb, err := db.Load()
	if err != nil {
		t.Fatal(err)
	}
	runner := probe.NewRunner(probe.Config{Timeout: echoProbeWait, GreetingWait: echoGreeting, IdleGap: echoIdleGap, UserAgent: probe.DefaultUserAgent})
	for _, p := range probe.Protocol() {
		if p.Service == "" {
			continue
		}
		target := probe.Target{Address: net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), HostHeader: "127.0.0.1"}
		if len(p.Ports) > 0 {
			target.Port = p.Ports[0]
		}
		resp, err := runner.Run(context.Background(), target, p)
		if err != nil || len(resp.Data) == 0 {
			continue
		}
		for _, m := range fdb.MatchAll(p.ID, resp.Data) {
			if m.Service == p.Service {
				t.Errorf("the echo of %s is named %s (%s, entry %s)", p.ID, m.Service, m.Product, m.ID)
			}
		}
	}
}
