package scan

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/db"
	"github.com/cortextrace/raadmap/internal/fingerprint"
	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/probe"
	"github.com/cortextrace/raadmap/internal/targets"
)

// Test timings, short because every server is local.
const (
	testProbeTimeout = 1500 * time.Millisecond
	testGreetingWait = 500 * time.Millisecond
	testRate         = 500
)

// listen opens a loopback listener and serves each connection with handle.
func listen(t *testing.T, handle func(net.Conn)) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				handle(c)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// closedPort returns a loopback port with nothing listening on it.
func closedPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

func serverPort(t *testing.T, s *httptest.Server) int {
	t.Helper()
	return s.Listener.Addr().(*net.TCPAddr).Port
}

func TestScanIdentifiesLocalServers(t *testing.T) {
	sshPort := listen(t, func(c net.Conn) {
		c.Write([]byte("SSH-2.0-OpenSSH_9.9p1 TestBuild\r\n"))
		time.Sleep(testGreetingWait * 2)
	})
	redisPort := listen(t, func(c net.Conn) {
		line, err := bufio.NewReader(c).ReadString('\n')
		if err == nil && strings.HasPrefix(line, "INFO") {
			body := "# Server\r\nredis_version:9.8.7\r\nos:Linux test\r\n"
			c.Write([]byte("$" + strconv.Itoa(len(body)) + "\r\n" + body + "\r\n"))
		}
	})
	silentPort := listen(t, func(c net.Conn) { time.Sleep(testProbeTimeout) })

	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "nginx/1.99.1")
		w.Write([]byte("hello"))
	}))
	defer plain.Close()
	secure := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("hello"))
	}))
	// The connect scan opens and closes without a handshake; keep the
	// server's resulting complaints out of the test output.
	secure.Config.ErrorLog = log.New(io.Discard, "", 0)
	secure.StartTLS()
	defer secure.Close()

	fdb, err := db.Load()
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{
		Rate: testRate, Concurrency: 8, ConnectTimeout: time.Second,
		ProbeTimeout: testProbeTimeout, GreetingWait: testGreetingWait,
		Identify: true, DB: fdb,
	})
	if err != nil {
		t.Fatal(err)
	}
	closed := closedPort(t)
	portList := []int{sshPort, redisPort, silentPort, serverPort(t, plain), serverPort(t, secure), closed}
	tgts := []targets.Target{{Addr: netip.MustParseAddr("127.0.0.1")}}

	var mu sync.Mutex
	got := make(map[int]output.Record)
	stats := s.Run(context.Background(), tgts, portList, func(r output.Record) {
		mu.Lock()
		defer mu.Unlock()
		got[r.Port] = r
	})

	if stats.Open != 5 || stats.Closed != 1 {
		t.Errorf("stats = %+v, want 5 open and 1 closed", stats)
	}
	if _, ok := got[closed]; ok {
		t.Error("closed port was reported")
	}
	check := func(port int, service, product, version, id string) {
		t.Helper()
		r, ok := got[port]
		if !ok {
			t.Fatalf("port %d not reported", port)
		}
		if r.Service != service || r.Product != product || r.Version != version || r.FingerprintID != id {
			t.Errorf("port %d: got %s/%q/%q/%s, want %s/%q/%q/%s",
				port, r.Service, r.Product, r.Version, r.FingerprintID, service, product, version, id)
		}
		if r.State != output.StateOpen || r.Protocol != output.ProtocolTCP || r.IP != "127.0.0.1" {
			t.Errorf("port %d: bad base fields %+v", port, r)
		}
	}
	check(sshPort, "ssh", "OpenSSH", "9.9p1", "openssh-banner")
	check(redisPort, "redis", "Redis", "9.8.7", "redis-info")
	check(serverPort(t, plain), "http", "nginx", "1.99.1", "nginx-server-header")
	check(serverPort(t, secure), "http", "HTTP server", "", "http-generic")
	check(silentPort, output.ServiceUnknown, "", "", "")

	if r := got[sshPort]; r.Evidence == nil || r.Evidence.Probe != "greeting" || r.Evidence.Label != output.EvidenceLabel {
		t.Errorf("ssh evidence = %+v", r.Evidence)
	}
	tlsRec := got[serverPort(t, secure)]
	if tlsRec.TLS == nil || tlsRec.TLS.Certificate == nil {
		t.Fatalf("TLS details missing: %+v", tlsRec)
	}
	if tlsRec.TLS.Version != "TLS 1.3" || tlsRec.TLS.KeyExchange == "" || tlsRec.TLS.Certificate.KeyType == "" {
		t.Errorf("TLS details incomplete: %+v", tlsRec.TLS)
	}
	if !tlsRec.Evidence.OverTLS {
		t.Error("TLS evidence should be marked over_tls")
	}
	if got[serverPort(t, plain)].TLS != nil {
		t.Error("plain HTTP server reported TLS")
	}
}

func TestLimiterSpacesConnections(t *testing.T) {
	const perSecond, calls = 100, 6
	l := newLimiter(perSecond)
	start := time.Now()
	for range calls {
		if err := l.wait(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	minimum := time.Second / perSecond * (calls - 1)
	if elapsed := time.Since(start); elapsed < minimum {
		t.Errorf("%d calls took %s, want at least %s", calls, elapsed, minimum)
	}
}

func TestConfigValidate(t *testing.T) {
	good := Config{Rate: 1, Concurrency: 1, ConnectTimeout: time.Second, ProbeTimeout: time.Second}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := []Config{
		{Rate: 0, Concurrency: 1, ConnectTimeout: time.Second, ProbeTimeout: time.Second},
		{Rate: MaxRate + 1, Concurrency: 1, ConnectTimeout: time.Second, ProbeTimeout: time.Second},
		{Rate: 1, Concurrency: 0, ConnectTimeout: time.Second, ProbeTimeout: time.Second},
		{Rate: 1, Concurrency: 1, ProbeTimeout: time.Second},
		{Rate: 1, Concurrency: 1, ConnectTimeout: time.Second, ProbeTimeout: time.Second, Identify: true},
		{Rate: 1, Concurrency: 1, ConnectTimeout: time.Second, ProbeTimeout: time.Second, PortBudget: -time.Second},
	}
	for i, c := range bad {
		if c.Validate() == nil {
			t.Errorf("config %d should be refused", i)
		}
	}
}

func TestProbeTargetHostHeader(t *testing.T) {
	cases := []struct {
		ip, name  string
		port      int
		host, sni string
	}{
		{"127.0.0.1", "", 80, "127.0.0.1", ""},
		{"127.0.0.1", "", 8080, "127.0.0.1:8080", ""},
		{"::1", "", 443, "[::1]", ""},
		{"::1", "", 8443, "[::1]:8443", ""},
		{"127.0.0.1", "localhost", 443, "localhost", "localhost"},
	}
	for _, c := range cases {
		pt := ProbeTarget(c.ip, c.port, c.name)
		if pt.HostHeader != c.host || pt.ServerName != c.sni {
			t.Errorf("%+v: host %q sni %q", c, pt.HostHeader, pt.ServerName)
		}
	}
}

// selfSignedTLS returns a server TLS configuration with a fresh ECDSA
// certificate for 127.0.0.1.
func selfSignedTLS(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "raadmap-test"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

// TestTLSWrappedProtocolIsIdentified runs a Redis-speaking server inside
// TLS on a port with no Redis hint. The probes must run inside the TLS
// session and identify Redis, not stop at "TLS endpoint".
func TestTLSWrappedProtocolIsIdentified(t *testing.T) {
	cfg := selfSignedTLS(t)
	port := listen(t, func(c net.Conn) {
		tc := tls.Server(c, cfg)
		if err := tc.Handshake(); err != nil {
			return
		}
		line, err := bufio.NewReader(tc).ReadString('\n')
		if err != nil {
			return
		}
		if strings.HasPrefix(line, "INFO") {
			body := "# Server\r\nredis_version:9.8.7\r\nos:Linux test\r\n"
			tc.Write([]byte("$" + strconv.Itoa(len(body)) + "\r\n" + body + "\r\n"))
			return
		}
		tc.Write([]byte("-ERR unknown command\r\n"))
	})
	fdb, err := db.Load()
	if err != nil {
		t.Fatal(err)
	}
	runner := probe.NewRunner(probe.Config{Timeout: testProbeTimeout, GreetingWait: testGreetingWait, UserAgent: probe.DefaultUserAgent})
	id := Identifier{Runner: runner, DB: fdb}
	got := id.Identify(context.Background(), ProbeTarget("127.0.0.1", port, ""))
	if got.TLS == nil {
		t.Fatal("TLS handshake not recorded")
	}
	if got.Match == nil || got.Match.ID != "redis-info" || got.Match.Version != "9.8.7" {
		t.Fatalf("match = %+v", got.Match)
	}
	if got.Evidence == nil || !got.Evidence.TLS || got.Evidence.Probe != probe.IDRedisInfo {
		t.Errorf("evidence = %+v, want redis-info over TLS", got.Evidence)
	}
}

// TestHTTPFollowUpSharpensGenericMatch serves an HTTP API whose root says
// nothing but whose documented /version path names the product. The
// generic HTTP match on GET / must be replaced by the follow-up's answer.
func TestHTTPFollowUpSharpensGenericMatch(t *testing.T) {
	var paths sync.Map
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths.Store(r.URL.Path, true)
		if r.URL.Path == "/version" {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"etcdserver":"9.9.1","etcdcluster":"9.9.0"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	fdb, err := db.Load()
	if err != nil {
		t.Fatal(err)
	}
	runner := probe.NewRunner(probe.Config{Timeout: testProbeTimeout, GreetingWait: testGreetingWait, UserAgent: probe.DefaultUserAgent})
	id := Identifier{Runner: runner, DB: fdb}
	got := id.Identify(context.Background(), ProbeTarget("127.0.0.1", serverPort(t, srv), ""))
	if got.Match == nil || got.Match.ID != "etcd-version" || got.Match.Version != "9.9.1" {
		t.Fatalf("match = %+v", got.Match)
	}
	if got.Evidence == nil || got.Evidence.Probe != probe.IDHTTPVersion {
		t.Errorf("evidence = %+v", got.Evidence)
	}
	if _, asked := paths.Load("/api/health"); asked {
		t.Error("follow-ups continued after a specific match")
	}
	if got.Via != nil {
		t.Errorf("via = %+v, want none after a generic match", got.Via)
	}
}

func TestBetterPrefersSpecificThenVersioned(t *testing.T) {
	generic := fingerprint.Result{ID: "g", Generic: true}
	bare := fingerprint.Result{ID: "bare"}
	versioned := fingerprint.Result{ID: "v", Version: "1.0"}
	cases := []struct {
		current   *fingerprint.Result
		candidate fingerprint.Result
		want      bool
	}{
		{nil, generic, true},
		{&generic, generic, false},
		{&generic, bare, true},
		{&bare, generic, false},
		{&bare, versioned, true},
		{&versioned, bare, false},
		{&versioned, fingerprint.Result{ID: "v2", Version: "2.0"}, false},
		// The same product, the same version: the match that names the
		// operating system wins, and never gives way to one that does not.
		{&fingerprint.Result{ID: "engine", Product: "Net-SNMP"}, fingerprint.Result{ID: "descr", Product: "Net-SNMP", OS: "Linux"}, true},
		{&fingerprint.Result{ID: "descr", Product: "Net-SNMP", OS: "Linux"}, fingerprint.Result{ID: "engine", Product: "Net-SNMP"}, false},
		{&fingerprint.Result{ID: "a", Product: "A"}, fingerprint.Result{ID: "b", Product: "B", OS: "Linux"}, false},
	}
	for i, c := range cases {
		if got := Better(c.current, c.candidate); got != c.want {
			t.Errorf("case %d: Better = %v, want %v", i, got, c.want)
		}
	}
}
