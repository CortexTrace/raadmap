package scan

import (
	"bufio"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/fingerprint"
	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/probe"
)

// juiceShopVersionPath is the address the Juice Shop follow-up asks for.
const juiceShopVersionPath = "/rest/admin/application-version"

// juiceShop answers the way the lab's OWASP Juice Shop did on 2026-12-15:
// an anonymous Node.js server whose page title and X-Recruiting header
// name the application. server, when not empty, is the Server header a
// reverse proxy in front of it would add.
func juiceShop(log *requestLog, server string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		h := w.Header()
		if server != "" {
			h.Set("Server", server)
		}
		h.Set("X-Recruiting", "/#/jobs")
		h.Set("X-Frame-Options", "SAMEORIGIN")
		if r.Method == http.MethodOptions {
			h.Set("Access-Control-Allow-Methods", "GET,HEAD,PUT,PATCH,POST,DELETE")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.URL.Path == juiceShopVersionPath {
			h.Set("Content-Type", "application/json; charset=utf-8")
			w.Write([]byte(`{"version":"19.2.1"}`))
			return
		}
		h.Set("Content-Type", "text/html; charset=UTF-8")
		w.Write([]byte("<!--\n  ~ Copyright (c) the contributors.\n  -->\n<!doctype html>\n<html lang=\"en\">\n<head>\n" +
			"  <meta charset=\"utf-8\">\n  <title>OWASP Juice Shop</title>\n</head></html>"))
	})
}

// TestApplicationBehindAnonymousServer is the lab's port 3000: the scan of
// 2026-12-15 reported only "HTTP server" there. The record must now name
// the application and its version, and the scan must ask only the
// follow-up that belongs to the application it has named.
func TestApplicationBehindAnonymousServer(t *testing.T) {
	var log requestLog
	srv := httptest.NewServer(juiceShop(&log, ""))
	defer srv.Close()
	res := identifyLocal(t, ProbeTarget("127.0.0.1", serverPort(t, srv), ""))
	rec := record(res)
	if rec.Service != "http" || rec.Product != "OWASP Juice Shop" || rec.Version != "19.2.1" {
		t.Errorf("identification = %s %q %q, want http OWASP Juice Shop 19.2.1", rec.Service, rec.Product, rec.Version)
	}
	if res.Match.ID != "juice-shop-version" || !res.Match.Application || rec.Via != nil {
		t.Errorf("match = %+v, via = %+v", res.Match, rec.Via)
	}
	if rec.HTTP == nil || rec.HTTP.Title != "OWASP Juice Shop" || rec.HTTP.Server != "" {
		t.Errorf("HTTP detail = %+v", rec.HTTP)
	}
	if !slices.Equal(rec.HTTP.Methods, []string{"GET", "HEAD", "PUT", "PATCH", "POST", "DELETE"}) {
		t.Errorf("methods = %q", rec.HTTP.Methods)
	}
	want := []string{"GET /", "GET " + juiceShopVersionPath, "OPTIONS /"}
	if got := log.list(); !slices.Equal(got, want) {
		t.Errorf("requests = %q, want only %q", got, want)
	}
}

// TestApplicationKeepsFrontServer is the lab's ports 80 and 443: nginx in
// front of the same application. The application is the product; the
// server that answered for it is kept, with its version when it states one.
func TestApplicationKeepsFrontServer(t *testing.T) {
	cases := []struct {
		server, viaVersion string
	}{
		{"nginx", ""},
		{"nginx/1.27.5", "1.27.5"},
	}
	for _, c := range cases {
		var log requestLog
		srv := httptest.NewServer(juiceShop(&log, c.server))
		rec := record(identifyLocal(t, ProbeTarget("127.0.0.1", serverPort(t, srv), "")))
		srv.Close()
		if rec.Product != "OWASP Juice Shop" || rec.Version != "19.2.1" {
			t.Errorf("%s: application = %q %q", c.server, rec.Product, rec.Version)
		}
		if rec.Via == nil || rec.Via.Product != "nginx" || rec.Via.Version != c.viaVersion {
			t.Errorf("%s: via = %+v, want nginx %q", c.server, rec.Via, c.viaVersion)
		}
		if rec.HTTP == nil || rec.HTTP.Server != c.server {
			t.Errorf("%s: HTTP detail = %+v", c.server, rec.HTTP)
		}
		line, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		if c.viaVersion != "" && !strings.Contains(string(line), `"via":{"product":"nginx","version":"1.27.5","fingerprint_id":"nginx-server-header"}`) {
			t.Errorf("JSON lacks the front server's version: %s", line)
		}
	}
}

// TestBetterPutsApplicationBeforeServer checks the order of preference
// between an application and the server that carries it.
func TestBetterPutsApplicationBeforeServer(t *testing.T) {
	server := fingerprint.Result{Product: "nginx", Version: "1.27.5"}
	app := fingerprint.Result{Product: "Demo Shop", Application: true}
	appVersioned := fingerprint.Result{Product: "Demo Shop", Version: "2.0", Application: true}
	sameProductPlain := fingerprint.Result{Product: "Demo Shop", Version: "2.0"}
	cases := []struct {
		name      string
		current   *fingerprint.Result
		candidate fingerprint.Result
		want      bool
	}{
		{"application beats a versioned server", &server, app, true},
		{"server never displaces an application", &app, server, false},
		{"version completes the same application", &app, appVersioned, true},
		{"version from a plain entry of the same product", &app, sameProductPlain, true},
		{"an application without a version does not displace its versioned self", &appVersioned, app, false},
	}
	for _, c := range cases {
		if got := Better(c.current, c.candidate); got != c.want {
			t.Errorf("%s: Better = %v, want %v", c.name, got, c.want)
		}
	}
}

// TestUnidentifiedServiceKeepsAnswersAndGuess scans a service no entry
// knows. Its record must quote what it said to each probe, bounded and
// free of raw control characters, and name the service its port number is
// registered for as a guess.
func TestUnidentifiedServiceKeepsAnswersAndGuess(t *testing.T) {
	const elasticsearchPort = 9200 // only the number the identifier sees
	port := listen(t, func(c net.Conn) {
		c.Write([]byte("MYSTERY/1 \x1b[2Jready " + strings.Repeat("x", 2*output.EvidenceMaxBytes) + "\r\n"))
		bufio.NewReader(c).ReadString('\n')
	})
	target := ProbeTarget("127.0.0.1", port, "")
	target.Port = elasticsearchPort
	res := identifyLocal(t, target)
	rec := record(res)
	if rec.Service != output.ServiceUnknown || rec.Product != "" {
		t.Fatalf("service = %s %q, want unknown", rec.Service, rec.Product)
	}
	if rec.ServiceGuess != "elasticsearch" {
		t.Errorf("guess = %q, want the service documented for port %d", rec.ServiceGuess, elasticsearchPort)
	}
	if len(rec.Answers) < 2 || len(rec.Answers) > maxAnswers {
		t.Fatalf("%d answers kept, want several and at most %d", len(rec.Answers), maxAnswers)
	}
	probes := make(map[string]bool)
	for _, a := range rec.Answers {
		probes[a.Probe] = true
		if a.Label != output.EvidenceLabel || !a.Truncated || len(a.Data) > 4*output.EvidenceMaxBytes {
			t.Errorf("answer to %s is not bounded evidence: %d bytes, truncated %v", a.Probe, len(a.Data), a.Truncated)
		}
		if strings.ContainsRune(a.Data, 0x1b) || !strings.Contains(a.Data, `\x1b[2J`) {
			t.Errorf("answer to %s carries a raw escape or lost it: %q", a.Probe, a.Data[:40])
		}
	}
	if !probes[probe.IDGreeting] || !probes[probe.IDHTTPGet] || !probes[probe.IDRedisInfo] {
		t.Errorf("answers should name the probe that drew each: %v", probes)
	}
	line, err := json.Marshal(rec)
	if err != nil || strings.ContainsRune(string(line), 0x1b) {
		t.Errorf("record JSON is unsafe: %v", err)
	}

	identified := output.Record{Service: "http"}
	res.AddDetail(&identified)
	if identified.ServiceGuess != "" {
		t.Error("a guess must only accompany an unknown service")
	}
	unregistered := res
	unregistered.Port = 4 // unassigned in the IANA registry
	blank := output.Record{Service: output.ServiceUnknown}
	unregistered.AddDetail(&blank)
	if blank.ServiceGuess != "" {
		t.Errorf("guess for an unassigned port = %q", blank.ServiceGuess)
	}
}

// TestGenericMatchKeepsAnswers checks that a port named only at protocol
// level (any HTTP server) still carries its answers, so the service can be
// described to the database.
func TestGenericMatchKeepsAnswers(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("plain"))
	}))
	defer srv.Close()
	rec := record(identifyLocal(t, ProbeTarget("127.0.0.1", serverPort(t, srv), "")))
	if rec.Product != "HTTP server" || len(rec.Answers) == 0 || rec.ServiceGuess != "" {
		t.Errorf("generic record = %q, %d answers, guess %q", rec.Product, len(rec.Answers), rec.ServiceGuess)
	}
}

// TestTLSReportsPreferredApplicationProtocol checks that a TLS server's
// choice between HTTP/2 and HTTP/1.1 is reported, and that asking does not
// disturb the HTTP/1.1 probes that describe the port.
func TestTLSReportsPreferredApplicationProtocol(t *testing.T) {
	for _, http2 := range []bool{true, false} {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Write([]byte("<title>Over TLS</title>"))
		}))
		srv.EnableHTTP2 = http2
		srv.Config.ErrorLog = log.New(io.Discard, "", 0)
		srv.StartTLS()
		res := identifyLocal(t, ProbeTarget("127.0.0.1", serverPort(t, srv), ""))
		srv.Close()
		want := "http/1.1"
		if http2 {
			want = "h2"
		}
		if res.TLS == nil || res.TLS.ALPN != want {
			t.Errorf("HTTP/2 %v: TLS = %+v, want ALPN %s", http2, res.TLS, want)
		}
		if res.HTTP == nil || res.HTTP.Title != "Over TLS" || res.HTTP.Status != http.StatusOK {
			t.Errorf("HTTP/2 %v: HTTP detail = %+v", http2, res.HTTP)
		}
	}
}

// prometheusBuildInfoPath is the address the Prometheus follow-up asks for.
const prometheusBuildInfoPath = "/api/v1/status/buildinfo"

// TestApplicationNamedOnThePageARedirectLeadsTo covers an application that
// answers GET / with a redirect and names itself only on the page behind
// it, as Prometheus was observed to (db/observations/prometheus-3.0.1.yaml).
// The scan must follow the redirect once, name the application from that
// page's title, then ask only the application's own version address.
func TestApplicationNamedOnThePageARedirectLeadsTo(t *testing.T) {
	var log requestLog
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		switch {
		case r.Method == http.MethodOptions:
			w.Header().Set("Allow", "GET, OPTIONS")
		case r.URL.Path == "/":
			http.Redirect(w, r, "/query", http.StatusFound)
		case r.URL.Path == "/query":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Write([]byte("<!doctype html><html><head><title>Prometheus Time Series Collection and Processing Server</title></head></html>"))
		case r.URL.Path == prometheusBuildInfoPath:
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"status":"success","data":{"version":"3.0.1","revision":"1f56e8492c31","branch":"HEAD","buildUser":"root@host","buildDate":"20241128-17:23:49","goVersion":"go1.23.3"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	res := identifyLocal(t, ProbeTarget("127.0.0.1", serverPort(t, srv), ""))
	rec := record(res)
	if rec.Product != "Prometheus" || rec.Version != "3.0.1" || rec.Info != "built with Go 1.23.3" {
		t.Errorf("identification = %q %q info %q, want Prometheus 3.0.1 built with Go 1.23.3", rec.Product, rec.Version, rec.Info)
	}
	if rec.HTTP == nil || rec.HTTP.Status != http.StatusFound || rec.HTTP.Location != "/query" ||
		rec.HTTP.Title != "Prometheus Time Series Collection and Processing Server" {
		t.Errorf("HTTP detail = %+v, want the redirect and the title of the page behind it", rec.HTTP)
	}
	want := []string{"GET /", "GET /query", "GET " + prometheusBuildInfoPath, "OPTIONS /"}
	if got := log.list(); !slices.Equal(got, want) {
		t.Errorf("requests = %q, want only %q", got, want)
	}
}
