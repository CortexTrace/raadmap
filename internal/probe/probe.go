// Package probe holds RaadMap's service probes and the code that sends
// them. Every probe is a request an ordinary client of that protocol sends
// when it connects; none alters data on the server or is designed to stress
// or crash it. Each probe records the specification it follows.
package probe

import (
	"context"
	"crypto/tls"
	"net"
	"time"

	"github.com/cortextrace/raadmap/internal/jarm"
)

// Probe identifiers, used by the fingerprint database.
const (
	IDGreeting        = "greeting"
	IDHTTPGet         = "http-get"
	IDRedisInfo       = "redis-info"
	IDMemcachedVer    = "memcached-version"
	IDPostgresStartup = "postgres-startup"
	IDMQTTConnect     = "mqtt-connect"
	IDMongoDBHello    = "mongodb-hello"
	IDAMQPHeader      = "amqp-header"
	IDBoltHandshake   = "bolt-handshake"
	IDKafkaAPIVer     = "kafka-apiversions"
	IDZooKeeperSrvr   = "zookeeper-srvr"
	IDLDAPRootDSE     = "ldap-rootdse"
	IDDNSVersionBind  = "dns-version-bind"
	IDSMBNegotiate    = "smb-negotiate"
	IDHTTPVersion     = "http-get-version"
	IDHTTPAPIHealth   = "http-get-api-health"
	IDHTTPAPIVersion  = "http-get-api-version"
	IDHTTPAPIV1Ver    = "http-get-api-v1-version"
	IDHTTPVaultHealth = "http-get-vault-health"
	IDHTTPConsulVer   = "http-get-consul-version"
	IDHTTPRegistryV2  = "http-get-v2"
	IDHTTPJuiceShop   = "http-get-juice-shop-version"
	IDHTTPPrometheus  = "http-get-prometheus-buildinfo"
	IDHTTPPortainer   = "http-get-portainer-status"
)

// Reading limits.
const (
	// MaxResponseBytes caps how much of an answer RaadMap keeps.
	MaxResponseBytes = 16 * 1024
	// readChunk is the buffer size for each read.
	readChunk = 4096
	// DefaultIdleGap ends a read once the server has gone quiet for this
	// long after sending something.
	DefaultIdleGap = 300 * time.Millisecond
)

// Dialer opens a TCP connection. The scanner supplies one that honours the
// configured connection rate.
type Dialer func(ctx context.Context, address string) (net.Conn, error)

// Probe is one request RaadMap may send to an open port.
type Probe struct {
	// ID names the probe in the database.
	ID string
	// Service is the protocol the probe speaks, used for draft fingerprints.
	// It is empty for the greeting, which any protocol may answer.
	Service string
	// Spec is the document the request follows.
	Spec string
	// Ports are the ports where this protocol is usually found; the probe is
	// tried early on those ports.
	Ports []int
	// HintOnly keeps the probe to the ports in Ports. A probe whose
	// conversation has several steps, or that only one well-known port
	// serves in practice, is not tried on every other port that has not
	// yet been identified.
	HintOnly bool
	// Confirming marks an HTTP follow-up that is sent only to a port whose
	// application an earlier answer has already named, to learn that
	// application's version. A follow-up without it is sent to any web
	// server that has not yet been identified with a version.
	Confirming bool
	// exchange performs the conversation on an open connection and returns
	// every byte the server sent.
	exchange func(c *session) []byte
}

// Response is what a server sent back to one probe.
type Response struct {
	// Probe is the probe ID.
	Probe string
	// TLS reports whether the probe ran inside a TLS session.
	TLS bool
	// Data is the server's answer, at most MaxResponseBytes.
	Data []byte
}

// Config controls timing and identity.
type Config struct {
	// Timeout bounds each probe's conversation.
	Timeout time.Duration
	// GreetingWait is how long to wait for a server that speaks first.
	GreetingWait time.Duration
	// IdleGap ends a read after the server goes quiet; zero means DefaultIdleGap.
	IdleGap time.Duration
	// UserAgent is sent in HTTP requests.
	UserAgent string
	// SkipCapabilityQuestions stops the greeting probe from asking a mail
	// or file transfer server what it supports (EHLO, FEAT, CAPA,
	// CAPABILITY; see askCapabilities). The greeting is then recorded as
	// it arrived and nothing is sent on its connection. The zero value
	// asks, which is the default.
	SkipCapabilityQuestions bool
	// Dial opens connections; nil means a plain net.Dialer.
	Dial Dialer
	// Trace, when set, is told of every request sent to a port and every
	// answer read from it, as they happen. It is called from several
	// goroutines.
	Trace func(Trace)
}

// TraceMaxBytes is how many bytes of a request or an answer a Trace
// carries: the first of them, which is where a protocol names itself.
const TraceMaxBytes = 64

// Trace is one step of the conversation with an open port: a request that
// was sent, or what was read after it.
type Trace struct {
	// Address is the "ip:port" the conversation is with.
	Address string
	// Probe is the ID of the probe the step belongs to.
	Probe string
	// TLS reports whether the conversation runs inside a TLS session.
	TLS bool
	// Sent is true for a request and false for an answer.
	Sent bool
	// Data holds the first bytes, at most TraceMaxBytes, and Size how many
	// bytes there were in all. An answer of no bytes is a port that said
	// nothing in the time it was given.
	Data []byte
	Size int
}

// Runner sends probes.
type Runner struct {
	cfg Config
}

// NewRunner returns a Runner with defaults filled in.
func NewRunner(cfg Config) *Runner {
	if cfg.IdleGap <= 0 {
		cfg.IdleGap = DefaultIdleGap
	}
	if cfg.GreetingWait <= 0 || cfg.GreetingWait > cfg.Timeout {
		cfg.GreetingWait = cfg.Timeout
	}
	if cfg.Dial == nil {
		d := &net.Dialer{Timeout: cfg.Timeout}
		cfg.Dial = func(ctx context.Context, a string) (net.Conn, error) { return d.DialContext(ctx, "tcp", a) }
	}
	return &Runner{cfg: cfg}
}

// Target identifies where a probe goes and what to call the host.
type Target struct {
	// Address is "ip:port" (IPv6 in brackets).
	Address string
	// HostHeader is the value for HTTP Host and TLS SNI decisions.
	HostHeader string
	// ServerName is sent as TLS SNI; empty for a literal address.
	ServerName string
	// Port is the TCP port.
	Port int
	// TLS makes every probe run inside a fresh TLS session, for a port that
	// has already completed a handshake.
	TLS bool
}

// Run opens a fresh connection (wrapped in TLS when t.TLS is set) and
// performs one probe. The conversation ends early when ctx is cancelled or
// its deadline passes; whatever the server sent before then is returned.
func (r *Runner) Run(ctx context.Context, t Target, p Probe) (Response, error) {
	conn, err := r.dial(ctx, t)
	if err != nil {
		return Response{Probe: p.ID, TLS: t.TLS}, err
	}
	defer conn.Close()
	defer interruptOnDone(ctx, conn)()
	s := r.newSession(ctx, conn, t, p.ID)
	return Response{Probe: p.ID, TLS: t.TLS, Data: p.exchange(s)}, nil
}

// interruptOnDone makes any read or write blocked on conn return as soon
// as ctx ends, by moving the connection's deadline to now. It returns the
// function that stops the watch; call it before closing conn.
func interruptOnDone(ctx context.Context, conn net.Conn) (stop func() bool) {
	return context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
}

// dial opens the connection for one probe.
func (r *Runner) dial(ctx context.Context, t Target) (net.Conn, error) {
	raw, err := r.cfg.Dial(ctx, t.Address)
	if err != nil || !t.TLS {
		return raw, err
	}
	conn, err := r.handshake(ctx, raw, t, nil)
	if err != nil {
		raw.Close()
		return nil, err
	}
	return conn, nil
}

// handshake runs a TLS client handshake on raw within the probe timeout.
// nextProtos are the application protocols offered through ALPN; nil
// offers none, which is what every probe session uses, because a server
// that selected HTTP/2 would not understand the HTTP/1.1 request that
// follows.
func (r *Runner) handshake(ctx context.Context, raw net.Conn, t Target, nextProtos []string) (*tls.Conn, error) {
	conn := tls.Client(raw, &tls.Config{
		// RaadMap records the certificate; it does not trust or reject it.
		InsecureSkipVerify: true, //nolint:gosec // identification, not authentication
		ServerName:         t.ServerName,
		MinVersion:         tls.VersionTLS10,
		NextProtos:         nextProtos,
	})
	hsCtx, cancel := context.WithTimeout(ctx, r.cfg.Timeout)
	defer cancel()
	if err := conn.HandshakeContext(hsCtx); err != nil {
		return nil, err
	}
	return conn, nil
}

// TLSResult is the outcome of a TLS handshake followed by a wait for a
// greeting inside the session.
type TLSResult struct {
	// State is the negotiated connection state.
	State tls.ConnectionState
	// Greeting is whatever the server said first inside the session.
	Greeting Response
}

// RunTLS performs a TLS handshake and, on success, waits for a greeting
// inside the session. Later probes for the same port run inside TLS by
// setting Target.TLS.
func (r *Runner) RunTLS(ctx context.Context, t Target) (*TLSResult, error) {
	raw, err := r.cfg.Dial(ctx, t.Address)
	if err != nil {
		return nil, err
	}
	defer raw.Close()
	defer interruptOnDone(ctx, raw)()
	conn, err := r.handshake(ctx, raw, t, nil)
	if err != nil {
		return nil, err
	}
	res := &TLSResult{State: conn.ConnectionState()}
	s := r.newSession(ctx, conn, t, IDGreeting)
	s.overTLS = true
	// A mail server that greets inside TLS is asked its capability question
	// here as it is in plain text. An SSH server is not answered here: the
	// scanner asks for its key exchange message on a connection of its own.
	res.Greeting = Response{Probe: IDGreeting, TLS: true, Data: s.askCapabilities(s.readFor(r.cfg.GreetingWait))}
	return res, nil
}

// alpnOffer lists the application protocols RaadMap offers when it asks a
// TLS server which one it prefers: HTTP/2 and HTTP/1.1, the two a browser
// offers, by their registered identifiers (RFC 7301 s6, RFC 9113 s3.2).
var alpnOffer = []string{"h2", "http/1.1"}

// RunALPN performs one more TLS handshake, this time offering application
// protocols through ALPN (RFC 7301), and returns the protocol the server
// selected: "" when it selected none. The connection is closed as soon as
// the handshake ends; nothing is sent inside it.
//
// It is a handshake of its own because the offer changes how a server
// behaves afterwards: one that selects HTTP/2 expects HTTP/2 frames, and
// one that knows none of the offered protocols may refuse the handshake
// (RFC 7301 s3.2). Neither may disturb the handshake that identifies the
// port, which therefore offers nothing.
func (r *Runner) RunALPN(ctx context.Context, t Target) (string, error) {
	raw, err := r.cfg.Dial(ctx, t.Address)
	if err != nil {
		return "", err
	}
	defer raw.Close()
	defer interruptOnDone(ctx, raw)()
	conn, err := r.handshake(ctx, raw, t, alpnOffer)
	if err != nil {
		return "", err
	}
	return conn.ConnectionState().NegotiatedProtocol, nil
}

// JARM computes the JARM fingerprint of the TLS server at t (package
// jarm): ten connections, each opened through the runner's dialer and
// ended after the server hello. The server name sent is t's name, or its
// address when it has none, as the method prescribes.
func (r *Runner) JARM(ctx context.Context, t Target) (string, error) {
	name := t.ServerName
	if name == "" {
		if host, _, err := net.SplitHostPort(t.Address); err == nil {
			name = host
		}
	}
	return jarm.Fingerprint(ctx, jarm.Dialer(r.cfg.Dial), t.Address, name, r.cfg.Timeout)
}

// session wraps one connection with the timing rules.
type session struct {
	// ctx ends the conversation early (a per-port budget or the scan
	// stopping); interruptOnDone moves the deadline when it does.
	ctx    context.Context
	conn   net.Conn
	cfg    Config
	target Target
	// probe is the ID of the probe the conversation belongs to, and
	// overTLS whether it runs inside a TLS session; both are for Trace.
	probe   string
	overTLS bool
}

// newSession wraps one open connection for the probe that will use it.
func (r *Runner) newSession(ctx context.Context, conn net.Conn, t Target, probeID string) *session {
	return &session{ctx: ctx, conn: conn, cfg: r.cfg, target: t, probe: probeID, overTLS: t.TLS}
}

// trace tells Config.Trace of one step of the conversation, when anybody
// asked to be told.
func (s *session) trace(sent bool, data []byte) {
	if s.cfg.Trace == nil {
		return
	}
	first := data[:min(len(data), TraceMaxBytes)]
	s.cfg.Trace(Trace{
		Address: s.target.Address, Probe: s.probe, TLS: s.overTLS,
		Sent: sent, Data: append([]byte(nil), first...), Size: len(data),
	})
}

// send writes a request within the probe timeout.
func (s *session) send(b []byte) bool {
	_ = s.conn.SetWriteDeadline(time.Now().Add(s.cfg.Timeout))
	// Checked after setting the deadline: if ctx ended before this point,
	// interruptOnDone's earlier deadline has just been overwritten.
	if s.ctx.Err() != nil {
		return false
	}
	_, err := s.conn.Write(b)
	if err == nil {
		s.trace(true, b)
	}
	return err == nil
}

// read collects the answer to the last request using the probe timeout.
func (s *session) read() []byte {
	return s.readFor(s.cfg.Timeout)
}

// readFor reads the answer as collect does and tells Config.Trace of it.
func (s *session) readFor(wait time.Duration) []byte {
	answer := s.collect(wait)
	s.trace(false, answer)
	return answer
}

// collect reads until the server closes, goes quiet for IdleGap after its
// first byte, the wait expires, the session's context ends, or
// MaxResponseBytes arrive.
func (s *session) collect(wait time.Duration) []byte {
	deadline := time.Now().Add(wait)
	var out []byte
	buf := make([]byte, readChunk)
	for len(out) < MaxResponseBytes {
		next := deadline
		if len(out) > 0 {
			if gap := time.Now().Add(s.cfg.IdleGap); gap.Before(next) {
				next = gap
			}
		}
		_ = s.conn.SetReadDeadline(next)
		// See send: a context that ended before the deadline was set would
		// otherwise leave this read waiting for the full time.
		if s.ctx.Err() != nil {
			return capBytes(out)
		}
		n, err := s.conn.Read(buf)
		out = append(out, buf[:n]...)
		if err != nil {
			// A deadline, an orderly close or a reset all end the answer;
			// whatever arrived before it is still the service's reply.
			return capBytes(out)
		}
	}
	return capBytes(out)
}

// capBytes trims an answer to MaxResponseBytes.
func capBytes(b []byte) []byte {
	if len(b) > MaxResponseBytes {
		return b[:MaxResponseBytes]
	}
	return b
}
