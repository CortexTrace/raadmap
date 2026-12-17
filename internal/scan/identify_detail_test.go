package scan

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/db"
	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/probe"
)

// identifyLocal runs the whole identification of one loopback port against
// the built-in database.
func identifyLocal(t *testing.T, target probe.Target) Identification {
	t.Helper()
	fdb, err := db.Load()
	if err != nil {
		t.Fatal(err)
	}
	runner := probe.NewRunner(probe.Config{Timeout: testProbeTimeout, GreetingWait: testGreetingWait, UserAgent: probe.DefaultUserAgent})
	id := Identifier{Runner: runner, DB: fdb}
	return id.Identify(context.Background(), target)
}

// record builds the output record the scanner would emit for an
// identification, the way Scanner.describe does.
func record(res Identification) output.Record {
	rec := output.Record{Service: output.ServiceUnknown}
	if res.Match != nil {
		rec.Service, rec.Product, rec.Version, rec.OS = res.Match.Service, res.Match.Product, res.Match.Version, res.Match.OS
	} else if res.TLS != nil {
		rec.Service = "tls"
	}
	if res.Via != nil {
		rec.Via = &output.Via{Product: res.Via.Product, FingerprintID: res.Via.ID}
	}
	res.AddDetail(&rec)
	return rec
}

// sshKexInitPacket builds the unencrypted SSH_MSG_KEXINIT a server sends
// after its identification string (RFC 4253 s6 and s7.1) from ten
// name-lists.
func sshKexInitPacket(lists ...string) []byte {
	const (
		msgKexInit  = 20
		cookieBytes = 16
		padding     = 4
	)
	payload := append([]byte{msgKexInit}, make([]byte, cookieBytes)...)
	for _, list := range lists {
		payload = binary.BigEndian.AppendUint32(payload, uint32(len(list)))
		payload = append(payload, list...)
	}
	payload = append(payload, 0, 0, 0, 0, 0)
	packet := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+padding))
	packet = append(packet, padding)
	packet = append(packet, payload...)
	return append(packet, make([]byte, padding)...)
}

// TestSSHDetailTakesOneConnection plays an SSH server of a distribution's
// build: its identification string, then a key exchange initialisation
// once the client has identified itself. The scan must report the
// distribution and package revision, read the algorithm lists, and do all
// of it on a single connection without ever sending a key exchange message
// of its own.
func TestSSHDetailTakesOneConnection(t *testing.T) {
	var connections atomic.Int32
	var mu sync.Mutex
	var clientSent []string
	served := make(chan struct{}, 1)
	port := listen(t, func(c net.Conn) {
		defer func() { served <- struct{}{} }()
		connections.Add(1)
		c.Write([]byte("SSH-2.0-OpenSSH_9.6p1 Debian-4\r\n"))
		reader := bufio.NewReader(c)
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		c.Write(sshKexInitPacket(
			"curve25519-sha256,ecdh-sha2-nistp256", "ssh-ed25519,rsa-sha2-512",
			"chacha20-poly1305@openssh.com,aes256-ctr", "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
			"hmac-sha2-256", "hmac-sha2-256", "none,zlib@openssh.com", "none", "", ""))
		rest, _ := reader.ReadString(0) // anything more the client sends, until it closes
		mu.Lock()
		clientSent = append(clientSent, line, rest)
		mu.Unlock()
	})
	res := identifyLocal(t, ProbeTarget("127.0.0.1", port, ""))
	rec := record(res)

	if rec.Product != "OpenSSH" || rec.Version != "9.6p1" || rec.OS != "Debian" {
		t.Errorf("identification = %q %q on %q, want OpenSSH 9.6p1 on Debian", rec.Product, rec.Version, rec.OS)
	}
	if rec.Info != "Debian-4; protocol 2.0" {
		t.Errorf("info = %q", rec.Info)
	}
	ssh := rec.SSH
	if ssh == nil {
		t.Fatal("no SSH detail")
	}
	if ssh.Protocol != "2.0" || ssh.Software != "OpenSSH_9.6p1" || ssh.Comment != "Debian-4" || ssh.Distribution != "Debian" || ssh.PackageRevision != "4" {
		t.Errorf("identification fields = %+v", ssh)
	}
	if !slices.Equal(ssh.KeyExchange, []string{"curve25519-sha256", "ecdh-sha2-nistp256"}) || !slices.Equal(ssh.HostKeys, []string{"ssh-ed25519", "rsa-sha2-512"}) {
		t.Errorf("key exchange %q, host keys %q", ssh.KeyExchange, ssh.HostKeys)
	}
	if !slices.Equal(ssh.Ciphers, []string{"chacha20-poly1305@openssh.com", "aes256-ctr", "aes256-gcm@openssh.com"}) {
		t.Errorf("ciphers of both directions should be merged in order: %q", ssh.Ciphers)
	}
	if !slices.Equal(ssh.MACs, []string{"hmac-sha2-256"}) || !slices.Equal(ssh.Compression, []string{"none", "zlib@openssh.com"}) {
		t.Errorf("MACs %q, compression %q", ssh.MACs, ssh.Compression)
	}
	if n := connections.Load(); n != 1 {
		t.Errorf("%d connections to the SSH port, want 1", n)
	}
	if res.Evidence == nil || string(res.Evidence.Data) != "SSH-2.0-OpenSSH_9.6p1 Debian-4\r\n" {
		t.Errorf("evidence should be the identification string alone: %+v", res.Evidence)
	}
	if rec.Answers != nil || rec.ServiceGuess != "" {
		t.Errorf("an identified service must carry neither answers nor a guess: %+v", rec)
	}
	select {
	case <-served:
	case <-time.After(testProbeTimeout):
		t.Fatal("the test server never finished its conversation")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(clientSent) != 2 || !strings.HasPrefix(clientSent[0], "SSH-2.0-RaadMap_") || !strings.HasSuffix(clientSent[0], "\r\n") {
		t.Fatalf("client identification = %q", clientSent)
	}
	if strings.ContainsAny(strings.TrimSuffix(strings.TrimPrefix(clientSent[0], "SSH-2.0-"), "\r\n"), "- ") {
		t.Errorf("software version %q may not contain a minus sign or a space (RFC 4253 s4.2)", clientSent[0])
	}
	if clientSent[1] != "" {
		t.Errorf("the client went further into the exchange: %q", clientSent[1])
	}
}

// TestSSHDetailWithoutKeyExchange covers a server that sends only its
// identification string: the detail keeps what that line says.
func TestSSHDetailWithoutKeyExchange(t *testing.T) {
	port := listen(t, func(c net.Conn) {
		c.Write([]byte("SSH-2.0-OpenSSH_9.7\r\n"))
		bufio.NewReader(c).ReadString('\n')
	})
	rec := record(identifyLocal(t, ProbeTarget("127.0.0.1", port, "")))
	if rec.SSH == nil || rec.SSH.Software != "OpenSSH_9.7" || rec.SSH.Distribution != "" || rec.SSH.KeyExchange != nil {
		t.Errorf("SSH detail = %+v", rec.SSH)
	}
	if rec.Info != "protocol 2.0" || rec.OS != "" {
		t.Errorf("info %q, os %q", rec.Info, rec.OS)
	}
}

// requestLog records the requests a test web server received.
type requestLog struct {
	mu       sync.Mutex
	requests []string
}

// add notes one request as "METHOD path".
func (l *requestLog) add(r *http.Request) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.requests = append(l.requests, r.Method+" "+r.URL.RequestURI())
}

// list returns the requests seen so far.
func (l *requestLog) list() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.requests)
}

// TestHTTPDetail checks everything a web port's record states, and that a
// cookie's value and a hostile header never reach it.
func TestHTTPDetail(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			w.Header().Set("Allow", "GET, HEAD, OPTIONS")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		h := w.Header()
		h.Set("Server", "demo-httpd")
		h.Set("X-Powered-By", "DemoFramework")
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Strict-Transport-Security", "max-age=63072000")
		h.Set("Content-Security-Policy", "default-src 'self'; "+strings.Repeat("img-src https://cdn.example; ", 40))
		h.Set("X-Frame-Options", "DENY")
		h.Set("WWW-Authenticate", `Basic realm="demo"`)
		h.Add("Set-Cookie", "session=VERYSECRETTOKEN; Path=/; HttpOnly; SameSite=Strict")
		h.Set("X-Not-Reported", "left out")
		w.Write([]byte("<!doctype html><html><head><title> Demo &amp; Co \x1b[31m</title>" +
			`<meta name="generator" content="DemoCMS 3.1"></head><body>hello</body></html>`))
	}))
	defer srv.Close()
	rec := record(identifyLocal(t, ProbeTarget("127.0.0.1", serverPort(t, srv), "")))
	h := rec.HTTP
	if h == nil {
		t.Fatal("no HTTP detail")
	}
	if h.Status != 200 || h.Title != "Demo & Co \x1b[31m" || h.Generator != "DemoCMS 3.1" {
		t.Errorf("status %d, title %q, generator %q", h.Status, h.Title, h.Generator)
	}
	if h.Server != "demo-httpd" || h.PoweredBy != "DemoFramework" || h.ContentType != "text/html; charset=utf-8" || h.Location != "" {
		t.Errorf("header fields = %+v", h)
	}
	if !slices.Equal(h.Methods, []string{"GET", "HEAD", "OPTIONS"}) {
		t.Errorf("methods = %q", h.Methods)
	}
	want := map[string]string{
		"Strict-Transport-Security": "max-age=63072000",
		"X-Frame-Options":           "DENY",
		"WWW-Authenticate":          `Basic realm="demo"`,
		"Set-Cookie":                "session (HttpOnly; SameSite=Strict)",
	}
	for name, value := range want {
		if h.Headers[name] != value {
			t.Errorf("header %s = %q, want %q", name, h.Headers[name], value)
		}
	}
	if csp := h.Headers["Content-Security-Policy"]; len([]rune(csp)) > maxHeaderRunes || !strings.HasSuffix(csp, "...") {
		t.Errorf("long header not bounded and marked: %d runes", len([]rune(csp)))
	}
	if _, reported := h.Headers["X-Not-Reported"]; reported {
		t.Error("a header outside the reported list was copied")
	}
	line, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(line), "VERYSECRETTOKEN") {
		t.Error("a cookie value reached the record")
	}
	// The title keeps the escape character the page holds, for each
	// output format to escape: the record's JSON carries it written out,
	// and reads back to the title as the page held it.
	if strings.ContainsRune(string(line), 0x1b) {
		t.Error("an escape character reached the JSON of the record raw")
	}
	var back output.Record
	if err := json.Unmarshal(line, &back); err != nil || back.HTTP == nil || back.HTTP.Title != rec.HTTP.Title {
		t.Errorf("the record's JSON reads back to %+v (%v), want the title %q", back.HTTP, err, rec.HTTP.Title)
	}
}

// TestRedirectIsFollowedOnceOnTheSameOrigin serves a sign-in redirect, the
// way many applications answer GET /. The landing page is fetched once and
// gives the title; a redirect to another host is reported, not followed.
func TestRedirectIsFollowedOnceOnTheSameOrigin(t *testing.T) {
	var log requestLog
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, "/login?from=%2F", http.StatusFound)
		case "/login":
			w.Write([]byte("<html><head><title>Sign in to Demo</title></head></html>"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	res := identifyLocal(t, ProbeTarget("127.0.0.1", serverPort(t, srv), ""))
	h := res.HTTP
	if h == nil || h.Status != http.StatusFound || h.Location != "/login?from=%2F" || h.Title != "Sign in to Demo" {
		t.Errorf("HTTP detail = %+v", h)
	}
	landings := 0
	for _, req := range log.list() {
		if req == "GET /login?from=%2F" {
			landings++
		}
	}
	if landings != 1 {
		t.Errorf("landing page fetched %d times, want once; requests: %q", landings, log.list())
	}

	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://other.example/login", http.StatusMovedPermanently)
	}))
	defer elsewhere.Close()
	res = identifyLocal(t, ProbeTarget("127.0.0.1", serverPort(t, elsewhere), ""))
	if res.HTTP == nil || res.HTTP.Location != "https://other.example/login" {
		t.Errorf("a redirect to another host must still be reported: %+v", res.HTTP)
	}
	for _, r := range res.Responses {
		if r.Probe == probe.IDHTTPRedirect {
			t.Error("a redirect to another host was followed")
		}
	}
}
