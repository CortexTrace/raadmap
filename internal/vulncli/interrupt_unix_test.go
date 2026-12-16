//go:build unix

package vulncli

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/cortextrace/raadmap/internal/vuln"
)

// TestInterruptStopsAnUpdateCleanly sends this process an interrupt, as
// Ctrl-C does, while an update waits for a slow answer. The update must stop
// at once, say how to continue, leave no index and no lock behind, and the
// next update must continue from the product that had already arrived.
func TestInterruptStopsAnUpdateCleanly(t *testing.T) {
	h := newHarness(t)
	var stall atomic.Bool
	stall.Store(true)
	var once sync.Once
	reached := make(chan struct{})
	// The stand-in answers the first product from its fixture and keeps
	// the second waiting for as long as stall is set.
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		product := r.URL.Query().Get("virtualMatchString")
		if strings.HasSuffix(product, "openssh") && stall.Load() {
			once.Do(func() { close(reached) })
			<-r.Context().Done()
			return
		}
		if strings.HasSuffix(product, "openssh") {
			w.Write(h.read(filepath.Join("nvd", "a_openbsd_openssh.json")))
			return
		}
		w.Write(h.read(filepath.Join("nvd", "a_apache_http_server.json")))
	}))
	t.Cleanup(slow.Close)
	h.env.endpoints.NVD = slow.URL

	go func() {
		<-reached
		syscall.Kill(os.Getpid(), syscall.SIGINT)
	}()
	h.stdout.Reset()
	h.stderr.Reset()
	status := runInterruptible(context.Background(), []string{"update", "-dir", h.indexDir, "-db", h.dbDir}, h.env)
	if status != ExitFailed || !strings.Contains(h.stderr.String(), "Run the update again to continue") {
		t.Fatalf("interrupted update: exit %d, %q", status, h.stderr.String())
	}
	if _, err := vuln.Open(h.indexDir); !errors.Is(err, vuln.ErrNoIndex) {
		t.Errorf("an interrupted first update must leave no index: %v", err)
	}
	if _, err := os.Stat(filepath.Join(h.indexDir, "update.lock")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the lock must be released after an interrupt: %v", err)
	}
	if pending, ok := vuln.ReadPending(h.indexDir); !ok || pending.Done != 1 || pending.Total != 2 {
		t.Errorf("pending = %+v, %v; want the one finished product kept", pending, ok)
	}

	stall.Store(false)
	if status := h.run("update", "-dir", h.indexDir, "-db", h.dbDir); status != ExitOK || !strings.Contains(h.stderr.String(), "a:apache:http_server: 7 records (kept from the interrupted update)") {
		t.Fatalf("continued update: exit %d, %q", status, h.stderr.String())
	}
	if _, err := vuln.Open(h.indexDir); err != nil {
		t.Errorf("the continued update must leave an index: %v", err)
	}
}
