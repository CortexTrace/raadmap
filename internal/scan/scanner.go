// Package scan runs the TCP scan, by connection or half-open (halfopen.go),
// the UDP scan (udp.go) and the service identification that follows them.
//
// A scan works through its targets in groups. For each group it first finds
// which hosts answer at all (host discovery), then tries every port of every
// answering host once, then tries again the ports that gave no answer, and
// identifies the service behind each open port while the scan carries on.
// One limiter paces every connection, and a pacer lowers that pace when the
// network stops keeping up.
//
// A port is tried by ordinary connection unless the configuration asks for
// the half-open scan (halfopen.go), which sends a SYN of the program's own
// making through internal/packet and reads the answer. Everything else is
// the same for both: the groups, the pace, the retries and the outcome
// states. Identification always connects.
//
// Host discovery is by connection and, for hosts on a network this machine
// is directly attached to, by the methods of internal/discover as well: a
// device there is up once it has answered address resolution, whatever its
// ports do (see local.go).
package scan

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/cortextrace/raadmap/internal/honeypot"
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
	// stateOpenFiltered is a port that gave no answer of any kind where an
	// open one may stay silent too: a UDP port, a TCP port under the
	// FIN-ACK scan, an IP protocol.
	stateOpenFiltered
	// stateUnfiltered is a TCP port an ACK scan reached.
	stateUnfiltered
)

// portKind is what a position of the scan's port list stands for.
type portKind int

const (
	// kindTCP is a TCP port, the zero value.
	kindTCP portKind = iota
	// kindUDP is a UDP port, asked with a datagram.
	kindUDP
	// kindSCTP is an SCTP port, asked with an INIT.
	kindSCTP
	// kindProtocol is an IP protocol number, asked with a packet of that
	// protocol.
	kindProtocol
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
	// kind says what the port is: a TCP, UDP or SCTP port or an IP
	// protocol. udp is set for a UDP port, which is asked with a datagram.
	kind portKind
	udp  bool
	// probe is the method of host discovery by packet the attempt is
	// made by, or nil for every other attempt.
	probe *Probe
	// full makes the try wait the whole ceiling whatever its round (see
	// Scanner.waitFor). It is set on the tries of a retry sample, by which
	// the rest of a host's silent ports are judged.
	full bool
	// repay marks a try made because the port drew nothing to one of its
	// requests on shortened waits alone: a TCP port the retry sample held
	// back (see run.retry), or a UDP port before its silence is settled
	// (see run.repayShortWaits). An answer to it shows a host that answers
	// slowly, not one that lost packets, so it never counts as a retried
	// port answering (hostState.retriesAnswered). For a UDP port, request
	// is the position of that request among those written for the port,
	// and the try sends it in place of the one its round would.
	repay   bool
	request int
	// rested marks a try of a UDP port or an IP protocol sent after a
	// pause, to draw a report a host may have held back (see
	// run.askAfterRest). It waits what the host's answers show is needed
	// and no more: a report held back comes as quickly as the host's
	// others, and the port has had, or is still owed, a try that waits the
	// whole ceiling (run.repayShortWaits).
	rested bool
	// offPort marks a try of a silent UDP port no request is written for,
	// made once its retries are over and only when services are being
	// identified (see run.askOffPort). It sends the off-port request at
	// position request (probe.OffPortDatagrams) and waits the whole
	// ceiling, and its silence settles nothing on its own.
	offPort bool
}

// paced reports whether the job's port is answered, when nothing is there,
// with an ICMP error that its host may hold back under a rate limit: a UDP
// port, whose closed state is such an error, and an IP protocol, whose
// closed state is one too. Such a port is waited for the whole timeout,
// its silence is settled only when its group ends, and its host's errors
// set the pace (udp_pace.go).
func (j job) paced() bool {
	return j.udp || j.kind == kindProtocol
}

// PortLists are the ports of one scan by transport, each in ascending
// order. Any may be empty.
type PortLists struct {
	// TCP are the ports scanned by connection or by a packet technique.
	TCP []int
	// UDP are the ports scanned by datagram.
	UDP []int
	// SCTP are the ports scanned by INIT (-sY); the configuration must ask
	// for the SCTP scan (Config.SCTPScan), which needs the packet
	// transport.
	SCTP []int
	// Protocols are the IP protocol numbers scanned (-sO); the
	// configuration must ask for the IP protocol scan
	// (Config.ProtocolScan).
	Protocols []int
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
	// raw makes the probes of everything that builds its own packets; nil
	// when the configuration asks for nothing of the kind.
	raw *prober
	// exchangeUDP sends a datagram and reads its answer; it is the
	// system's outside tests.
	exchangeUDP exchangeFunc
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
	// udpAdaptive is set when the caller gave a bound of the adaptive wait,
	// which is what lets the wait for a UDP port adapt (see adapts).
	udpAdaptive bool
	// udpRest is how long a host is left alone after its latest ICMP
	// report before a try that must find its error allowance refilled
	// (see run.askAfterRest): the widest spacing of its datagrams.
	udpRest time.Duration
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
	// Read before the defaults fill the bounds in.
	udpAdaptive := cfg.InitialRTTTimeout > 0 || cfg.MinRTTTimeout > 0
	cfg = cfg.withAdaptiveDefaults()
	s := &Scanner{cfg: cfg, limiter: newLimiter(cfg.Rate), dialTCP: systemDial, exchangeUDP: systemExchange, localPauses: defaultLocalPauses, udpAdaptive: udpAdaptive, udpRest: cfg.udpGapLimit()}
	s.pacer = newPacer(s.limiter, cfg.MinRate, cfg.Rate, s.logf)
	if needs := cfg.PacketNeeds(); len(needs) > 0 {
		// The sockets are opened here, before anything is sent, so a scan
		// this program has not the right to make never starts.
		raw, err := newProber(cfg, joinNeeds(needs))
		if err != nil {
			return nil, err
		}
		s.raw = raw
	}
	return s, nil
}

// Close releases what the scanner holds open beyond a run: the sockets of
// the packet transport. A scanner that builds no packet holds nothing, and
// closing it is harmless.
func (s *Scanner) Close() {
	if s.raw != nil {
		s.raw.close()
	}
}

// trace writes one line of the packet trace, when one was asked for.
func (s *Scanner) trace(format string, args ...any) {
	if s.cfg.PacketTrace != nil {
		s.cfg.PacketTrace(fmt.Sprintf(format, args...))
	}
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

// waitNote says, for a debug message, how long an attempt was allowed to
// take when the wait for a port of its transport adapts to each host; it
// is empty when that wait is the same for every port.
func (s *Scanner) waitNote(res outcome, udp bool) string {
	if !s.adapts(udp) {
		return ""
	}
	return ", waited for at most " + res.wait.Round(time.Microsecond).String()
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
	begun := time.Now()
	conn, err := s.dialChecked(ctx, address, s.cfg.ConnectTimeout)
	if err == nil {
		s.trace("%s TCP %s for identification: connected after %s", traceConnect, address, sinceRounded(begun))
	} else {
		s.trace("%s TCP %s for identification: %v", traceConnect, address, err)
	}
	switch {
	case err == nil, ctx.Err() != nil:
		// A probe stopped by its budget says nothing about the network.
		s.pacer.end(e, signalAnswered)
	case isLocalFailure(err):
		s.pacer.localFailure(e)
		s.pacer.end(e, signalAnswered)
	default:
		// The port was open a moment ago: a refusal or silence now means
		// the service or the path is no longer keeping up.
		s.pacer.end(e, signalDropped)
	}
	return conn, err
}

// Run scans every port on every target and calls emit for each port it
// reports: every open port, and every closed or filtered one when the
// configuration asks for them. emit is called from several goroutines. The
// returned totals carry one output.Host per target, in the order given.
func (s *Scanner) Run(ctx context.Context, tgts []targets.Target, portList []int, emit func(output.Record)) output.Stats {
	return s.RunPorts(ctx, tgts, PortLists{TCP: portList}, emit)
}

// RunPorts is Run for a scan that may try UDP ports as well as TCP ports,
// or UDP ports alone. Both transports are scanned in the one run, at the
// one rate, and a host is up as soon as a port of either answers.
func (s *Scanner) RunPorts(ctx context.Context, tgts []targets.Target, lists PortLists, emit func(output.Record)) output.Stats {
	start := time.Now()
	r := newRun(ctx, s, tgts, lists, emit)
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
		Trace:                   s.cfg.VersionTrace,
	})
	return &Identifier{Runner: runner, DB: s.cfg.DB, Budget: s.cfg.PortBudget, Exhaustive: s.cfg.Exhaustive, ProbeFragilePorts: s.cfg.ProbeFragilePorts}
}

// sinceRounded is the time since a moment, to the microsecond, for a
// message.
func sinceRounded(begun time.Time) time.Duration {
	return time.Since(begun).Round(time.Microsecond)
}

// try makes one attempt for a port by the scan's technique and classifies
// how it ended. The caller has already taken a slot from the limiter.
func (s *Scanner) try(ctx context.Context, j job) outcome {
	switch {
	case j.kind == kindSCTP:
		return s.sctpAttempt(ctx, j)
	case j.kind == kindProtocol:
		return s.protocolAttempt(ctx, j)
	case s.raw != nil && (s.cfg.Technique.Packet() || j.discovery):
		return s.halfOpenAttempt(ctx, j)
	}
	return s.connect(ctx, j)
}

// connect makes one connection attempt for a port and classifies how it
// ended. The caller has already taken a slot from the limiter. An open
// port's connection is returned in the outcome and belongs to the caller.
func (s *Scanner) connect(ctx context.Context, j job) outcome {
	address := net.JoinHostPort(j.target.Addr.String(), strconv.Itoa(j.port))
	e := s.pacer.begin()
	begun := time.Now()
	wait := s.waitFor(j)
	conn, err := s.dialChecked(ctx, address, wait)
	out := classify(err, ctx.Err() != nil)
	out.latency, out.wait = time.Since(begun), wait
	out.conn = conn
	if out.local {
		s.pacer.localFailure(e)
	}
	s.pacer.end(e, out.signal(s.cfg.ConnectTimeout))
	s.traceConnection(address, out, err)
	return out
}

// traceConnection writes the line of the packet trace for one connection
// attempt of the scan: the port and how the attempt ended.
func (s *Scanner) traceConnection(address string, out outcome, err error) {
	if s.cfg.PacketTrace == nil {
		return
	}
	switch {
	case out.aborted:
		s.trace("%s TCP %s: given up, the scan was stopped", traceConnect, address)
	case out.local:
		s.trace("%s TCP %s: not made by this machine: %v", traceConnect, address, err)
	default:
		s.trace("%s TCP %s: %s (%s) after %s", traceConnect, address, stateName(out.state), out.reason, out.latency.Round(time.Microsecond))
	}
}

// describe identifies an open port and builds its output record, with what
// the honeypot assessment reads of it. reason is what showed the port to
// be open.
func (s *Scanner) describe(ctx context.Context, ident *Identifier, j job, reason string) (output.Record, honeypot.Port) {
	rec := output.Record{
		Host:     j.target.Name,
		IP:       j.target.Addr.String(),
		Port:     j.port,
		Protocol: output.ProtocolTCP,
		State:    output.StateOpen,
		Service:  output.ServiceUnknown,
		Reason:   reason,
	}
	if rec.Host == "" {
		rec.Host = rec.IP
	}
	if ident == nil {
		// Nothing was asked of the port, so all that can be offered is the
		// service its number is registered for, marked as a guess.
		rec.ServiceGuess = registeredGuess(j.port)
		return rec, honeypotPort(rec, nil)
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
	res.fill(&rec)
	return rec, honeypotPort(rec, &res)
}

// fill writes what identification found into a port's record, after the
// service, product and version of the match.
func (r Identification) fill(rec *output.Record) {
	if r.Via != nil {
		rec.Via = &output.Via{Product: r.Via.Product, FingerprintID: r.Via.ID}
	}
	rec.StoppedOnBudget = r.StoppedOnBudget
	rec.KeptToOwnProtocol = r.KeptToOwnProtocol
	if r.Evidence != nil {
		rec.Evidence = output.NewEvidence(r.Evidence.Probe, r.Evidence.TLS, r.Evidence.Data)
	}
	r.AddDetail(rec)
}
