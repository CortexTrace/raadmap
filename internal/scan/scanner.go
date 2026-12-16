// Package scan runs the TCP connect scan and the service identification
// that follows it.
//
// A scan works through its targets in groups. For each group it first finds
// which hosts answer at all (host discovery), then tries every port of every
// answering host once, then tries again the ports that gave no answer, and
// identifies the service behind each open port while the scan carries on.
// One limiter paces every connection, and a pacer lowers that pace when the
// network stops keeping up.
//
// Host discovery is by connection and, for hosts on a network this machine
// is directly attached to, by the methods of internal/discover as well: a
// device there is up once it has answered address resolution, whatever its
// ports do (see local.go).
package scan

import (
	"context"
	"net"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/probe"
	"github.com/cortextrace/raadmap/internal/realnet"
	"github.com/cortextrace/raadmap/internal/targets"
)

// portState is the outcome of one connection attempt.
type portState int

const (
	stateOpen portState = iota
	stateClosed
	stateFiltered
)

// notListed is the index of a port that is not in the scan's port list: a
// discovery port the operator did not ask to have scanned.
const notListed = -1

// job is one host and port to try.
type job struct {
	target targets.Target
	port   int
	// host is the scan's record of the target.
	host *hostState
	// index is the port's position in the scan's port list, or notListed.
	index int
	// round is 0 for the first attempt and the retry number afterwards.
	round int
	// discovery marks an attempt made to learn whether the host is up.
	discovery bool
}

// dialFunc opens one TCP connection within a timeout. Tests replace it to
// scan a network that exists only in memory.
type dialFunc func(ctx context.Context, address string, timeout time.Duration) (net.Conn, error)

// Scanner performs scans.
type Scanner struct {
	cfg     Config
	limiter *limiter
	pacer   *pacer
	// dialTCP opens connections; it is the system's dialler outside tests.
	dialTCP dialFunc
	// parked holds connections the connect scan found open, for the first
	// probe of the same port to reuse.
	parked parkedConns
	// done and total feed Progress.
	done, total atomic.Int64
	// localFailures counts ports left untested because this machine could
	// not make the connection.
	localFailures atomic.Int64
	// localRetries counts connection attempts made again, after a wait,
	// because this machine could not make them the first time.
	localRetries atomic.Int64
	// downWithoutTable counts the hosts taken to be down by a sweep of
	// local network discovery that could not read the neighbour table.
	downWithoutTable atomic.Int64
	// localPauses are the waits before attempts this machine could not make
	// are made again.
	localPauses []time.Duration
}

// New returns a Scanner for a validated configuration.
func New(cfg Config) (*Scanner, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.UserAgent == "" {
		cfg.UserAgent = probe.DefaultUserAgent
	}
	if cfg.IdentifyConcurrency == 0 {
		cfg.IdentifyConcurrency = DefaultIdentifyConcurrency
	}
	if cfg.HostGroup == 0 {
		cfg.HostGroup = DefaultHostGroup
	}
	if cfg.ReverseTimeout == 0 {
		cfg.ReverseTimeout = DefaultReverseTimeout
	}
	if cfg.Resolver == nil {
		cfg.Resolver = systemReverse{}
	}
	if cfg.DiscoveryPorts == nil {
		cfg.DiscoveryPorts = DefaultDiscoveryPorts()
	}
	s := &Scanner{cfg: cfg, limiter: newLimiter(cfg.Rate), dialTCP: systemDial, localPauses: defaultLocalPauses}
	s.pacer = newPacer(s.limiter, cfg.MinRate, cfg.Rate, s.logf)
	return s, nil
}

// systemDial opens a TCP connection with the operating system's stack.
// Keep-alive is left off: no connection of a scan lives long enough to need
// it, and switching it on costs extra system calls on every open port.
//
// This is the real network. A test may come here for a loopback address
// only (see internal/realnet); a test of another address gives the scanner
// a scripted dialler.
func systemDial(ctx context.Context, address string, timeout time.Duration) (net.Conn, error) {
	realnet.MayReachText("scan: a connection", address)
	d := net.Dialer{Timeout: timeout, KeepAlive: -1}
	return d.DialContext(ctx, "tcp", address)
}

// Progress reports how many ports have been settled out of how many the
// scan expects to settle. The total shrinks as hosts are found down.
func (s *Scanner) Progress() (done, total int64) {
	return s.done.Load(), s.total.Load()
}

// LocalFailures reports how many ports were left untested because this
// machine could not make the connection, for example when it ran out of
// sockets. They are counted in no state.
func (s *Scanner) LocalFailures() int64 {
	return s.localFailures.Load()
}

// LocalRetries reports how many connection attempts had to be made again
// after a wait because this machine could not make them the first time. The
// scan's results are unaffected, but each wait costs seconds, so a scan
// that reports any was slowed by this machine and not by its targets.
func (s *Scanner) LocalRetries() int64 {
	return s.localRetries.Load()
}

// DownWithoutTable reports how many of the hosts that gave no answer to
// host discovery were looked for by a sweep that could not read the
// neighbour table. Of those a message says DiscoveryMethodsWithoutTable,
// and of the other hosts that gave no answer DiscoveryMethods.
func (s *Scanner) DownWithoutTable() int64 {
	return s.downWithoutTable.Load()
}

// CurrentRate reports the rate in force, which the pacer may have lowered
// below Config.Rate.
func (s *Scanner) CurrentRate() float64 {
	return s.pacer.current()
}

// Pace waits for the next slot of the scan's rate limit and returns when
// the caller may send; it returns ctx's error when ctx ends first. Whoever
// sends something for a scan before the scan itself runs (the request that
// looks for IPv6 devices, for one) waits here first, so the one rate bounds
// everything a run puts on the network.
func (s *Scanner) Pace(ctx context.Context) error {
	return s.limiter.wait(ctx)
}

// wants reports whether the caller asked for messages of this level.
func (s *Scanner) wants(level int) bool {
	return s.cfg.Logf != nil && level <= s.cfg.LogLevel
}

// logf sends a progress message to Config.Logf when the caller wants its
// level.
func (s *Scanner) logf(level int, format string, args ...any) {
	if s.wants(level) {
		s.cfg.Logf(level, format, args...)
	}
}

// dial opens a rate-limited TCP connection for a service probe. The first
// probe of a port reuses the connection that found the port open, when one
// is parked for it, so the service sees one connection fewer.
func (s *Scanner) dial(ctx context.Context, address string) (net.Conn, error) {
	if conn := s.parked.take(address); conn != nil {
		return conn, nil
	}
	if err := s.limiter.wait(ctx); err != nil {
		return nil, err
	}
	e := s.pacer.begin()
	conn, err := s.dialTCP(ctx, address, s.cfg.ConnectTimeout)
	switch {
	case err == nil, ctx.Err() != nil:
		// A probe stopped by its budget says nothing about the network.
		s.pacer.end(e, true)
	case isLocalFailure(err):
		s.pacer.localFailure(e)
		s.pacer.end(e, true)
	default:
		// The port was open a moment ago: a refusal or silence now means
		// the service or the path is no longer keeping up.
		s.pacer.end(e, false)
	}
	return conn, err
}

// Run scans every port on every target and calls emit for each port it
// reports: every open port, and every closed or filtered one when the
// configuration asks for them. emit is called from several goroutines. The
// returned totals carry one output.Host per target, in the order given.
func (s *Scanner) Run(ctx context.Context, tgts []targets.Target, portList []int, emit func(output.Record)) output.Stats {
	start := time.Now()
	r := newRun(ctx, s, tgts, portList, emit)
	r.scan()
	return r.stats(time.Since(start))
}

// identifier builds the probe sequence runner.
func (s *Scanner) identifier() *Identifier {
	if !s.cfg.Identify {
		return nil
	}
	runner := probe.NewRunner(probe.Config{
		Timeout:      s.cfg.ProbeTimeout,
		GreetingWait: s.cfg.GreetingWait,
		UserAgent:    s.cfg.UserAgent,
		Dial:         s.dial,

		SkipCapabilityQuestions: s.cfg.SkipCapabilityQuestions,
	})
	return &Identifier{Runner: runner, DB: s.cfg.DB, Budget: s.cfg.PortBudget, Exhaustive: s.cfg.Exhaustive}
}

// connect makes one connection attempt for a port and classifies how it
// ended. The caller has already taken a slot from the limiter. An open
// port's connection is returned in the outcome and belongs to the caller.
func (s *Scanner) connect(ctx context.Context, j job) outcome {
	address := net.JoinHostPort(j.target.Addr.String(), strconv.Itoa(j.port))
	e := s.pacer.begin()
	begun := time.Now()
	conn, err := s.dialTCP(ctx, address, s.cfg.ConnectTimeout)
	out := classify(err, ctx.Err() != nil)
	out.latency = time.Since(begun)
	out.conn = conn
	if out.local {
		s.pacer.localFailure(e)
	}
	s.pacer.end(e, out.answered())
	return out
}

// describe identifies an open port and builds its output record.
func (s *Scanner) describe(ctx context.Context, ident *Identifier, j job) output.Record {
	rec := output.Record{
		Host:     j.target.Name,
		IP:       j.target.Addr.String(),
		Port:     j.port,
		Protocol: output.ProtocolTCP,
		State:    output.StateOpen,
		Service:  output.ServiceUnknown,
		Reason:   output.ReasonConnected,
	}
	if rec.Host == "" {
		rec.Host = rec.IP
	}
	if ident == nil {
		// Nothing was asked of the port, so all that can be offered is the
		// service its number is registered for, marked as a guess.
		rec.ServiceGuess = registeredGuess(j.port)
		return rec
	}
	res := ident.Identify(ctx, ProbeTarget(rec.IP, j.port, j.target.Name))
	rec.TLS = res.TLS
	if res.Match != nil {
		rec.Service = res.Match.Service
		rec.Product = res.Match.Product
		rec.Version = res.Match.Version
		rec.OS = res.Match.OS
		rec.FingerprintID = res.Match.ID
	} else if res.TLS != nil {
		rec.Service = "tls"
	}
	if res.Via != nil {
		rec.Via = &output.Via{Product: res.Via.Product, FingerprintID: res.Via.ID}
	}
	rec.StoppedOnBudget = res.StoppedOnBudget
	if res.Evidence != nil {
		rec.Evidence = output.NewEvidence(res.Evidence.Probe, res.Evidence.TLS, res.Evidence.Data)
	}
	res.AddDetail(&rec)
	return rec
}
