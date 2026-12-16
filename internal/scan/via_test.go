package scan

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/db"
	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/probe"
	"github.com/cortextrace/raadmap/internal/targets"
)

// TestFrontServerKeptAsVia serves what a reverse proxy in front of an
// application sends: every answer carries the proxy's product-only Server
// header, and the application's documented health path states its version.
// The record must name the application and keep the proxy under "via".
func TestFrontServerKeptAsVia(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Caddy")
		if r.URL.Path == "/api/health" {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"database": "ok", "version": "11.4.0", "commit": "test"}`))
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<!doctype html><title>Application</title>"))
	}))
	defer srv.Close()
	fdb, err := db.Load()
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{
		Rate: testRate, Concurrency: 1, ConnectTimeout: time.Second,
		ProbeTimeout: testProbeTimeout, GreetingWait: testGreetingWait,
		PortBudget: DefaultPortBudget, Identify: true, DB: fdb,
	})
	if err != nil {
		t.Fatal(err)
	}
	var got []output.Record
	s.Run(context.Background(), []targets.Target{{Addr: netip.MustParseAddr("127.0.0.1")}}, []int{serverPort(t, srv)},
		func(r output.Record) { got = append(got, r) })
	if len(got) != 1 {
		t.Fatalf("got %d records, want 1", len(got))
	}
	r := got[0]
	if r.Product != "Grafana" || r.Version != "11.4.0" || r.FingerprintID != "grafana-api-health" {
		t.Errorf("application = %q %q (%s), want Grafana 11.4.0 (grafana-api-health)", r.Product, r.Version, r.FingerprintID)
	}
	if r.Via == nil || r.Via.Product != "Caddy" || r.Via.FingerprintID != "caddy-server-header" {
		t.Fatalf("via = %+v, want Caddy (caddy-server-header)", r.Via)
	}
	line, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if want := `"via":{"product":"Caddy","fingerprint_id":"caddy-server-header"}`; !strings.Contains(string(line), want) {
		t.Errorf("JSON %s lacks %s", line, want)
	}
}

// TestNoViaForSameProduct serves an application whose front page names it
// without a version and whose version path then states the version. That is
// one product seen twice, not a front server, so there must be no "via".
func TestNoViaForSameProduct(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/version" {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"version":"1.22.6"}`))
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "i_like_gitea", Value: "test"})
		w.Write([]byte("<!doctype html><title>Gitea</title>"))
	}))
	defer srv.Close()
	fdb, err := db.Load()
	if err != nil {
		t.Fatal(err)
	}
	runner := probe.NewRunner(probe.Config{Timeout: testProbeTimeout, GreetingWait: testGreetingWait, UserAgent: probe.DefaultUserAgent})
	id := Identifier{Runner: runner, DB: fdb}
	got := id.Identify(context.Background(), ProbeTarget("127.0.0.1", serverPort(t, srv), ""))
	if got.Match == nil || got.Match.ID != "gitea-api-version" || got.Match.Version != "1.22.6" {
		t.Fatalf("match = %+v", got.Match)
	}
	if got.Via != nil {
		t.Errorf("via = %+v, want none for the same product", got.Via)
	}
}
