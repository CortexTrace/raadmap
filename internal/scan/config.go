package scan

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/cortextrace/raadmap/internal/fingerprint"
	"github.com/cortextrace/raadmap/internal/packet"
	"github.com/cortextrace/raadmap/internal/ports"
	"github.com/cortextrace/raadmap/internal/probe"
)

// Defaults for the scanner's knobs.
const (
	DefaultRate           = 100
	DefaultConcurrency    = 50
	DefaultConnectTimeout = 2 * time.Second
	DefaultProbeTimeout   = 3 * time.Second
	DefaultGreetingWait   = 2 * time.Second
	// DefaultPortBudget caps one port's identification. A port that accepts
	// a connection and never answers spends the greeting wait (2 s), the TLS
	// handshake (3 s), GET / (3 s) and then 3 s per protocol probe; 20 s
	// stops it after the first four protocol probes, the worst case the
	// scanner had before the wider probe set was added. A service that
	// answers, or closes on a probe it does not understand, finishes far
	// sooner.
	DefaultPortBudget = 20 * time.Second
	// MaxRate is a ceiling that keeps a typing slip from flooding a network.
	MaxRate = 10000
	// DefaultIdentifyConcurrency is how many services are identified at once.
	DefaultIdentifyConcurrency = 50
	// DefaultHostGroup is how many hosts are scanned side by side.
	DefaultHostGroup = 256
	// DefaultReverseTimeout bounds one reverse name lookup.
	DefaultReverseTimeout = 2 * time.Second
	// MaxRetries is the most retries a scan may be asked for.
	MaxRetries = 10
)

// Levels for Config.Logf, from least to most talkative.
const (
	// LogInfo reports what a person watching the scan wants to know: hosts
	// found up or down, open ports as they are found, retries, time limits.
	LogInfo = 1
	// LogDetail adds changes of rate and each host's totals.
	LogDetail = 2
	// LogDebug adds the outcome of every connection attempt.
	LogDebug = 3
)

// ReverseMode says which addresses get a reverse name lookup.
type ReverseMode int

// Reverse lookup modes.
const (
	// ReverseOff looks up no address.
	ReverseOff ReverseMode = iota
	// ReverseUp looks up each address that answered.
	ReverseUp
	// ReverseAll looks up every address, answering or not.
	ReverseAll
)

// Config controls a scan. The zero value of every field added after the
// first release means "as before", so a caller that sets only the original
// fields gets one plain pass with no discovery, retries or lookups.
type Config struct {
	// Rate is the maximum number of new connections per second, across the
	// connect scan and the probes.
	Rate int
	// MinRate is the rate the scan never slows below when the network stops
	// keeping up; zero means one connection a second. Setting it equal to
	// Rate fixes the rate.
	MinRate int
	// Concurrency is the number of connection attempts in flight at once.
	// AutoConcurrency suggests a value for a rate and timeout.
	Concurrency int
	// IdentifyConcurrency is the number of services identified at once; zero
	// means DefaultIdentifyConcurrency.
	IdentifyConcurrency int
	// ConnectTimeout bounds each connection attempt.
	ConnectTimeout time.Duration
	// InitialRTTTimeout and MinRTTTimeout bound the wait for a TCP port,
	// which adapts to each host (see rtt.go). A host's ports are waited for
	// InitialRTTTimeout until the host has answered once, and afterwards
	// for a time worked out from how quickly it answers, never less than
	// MinRTTTimeout and never more than ConnectTimeout. No port is settled
	// on a shortened wait: the last try of a port always waits the whole
	// ConnectTimeout. A zero InitialRTTTimeout means ConnectTimeout and a
	// zero MinRTTTimeout means DefaultMinRTTTimeout, or ConnectTimeout when
	// that is shorter. A MinRTTTimeout equal to ConnectTimeout makes the
	// wait fixed.
	//
	// A UDP port is waited for the whole ConnectTimeout unless either of
	// the two is set: then its wait adapts as well, and each request it is
	// sent gets one try that waits the whole ConnectTimeout.
	InitialRTTTimeout time.Duration
	MinRTTTimeout     time.Duration
	// ProbeTimeout bounds each probe's conversation.
	ProbeTimeout time.Duration
	// GreetingWait is how long to wait for a server that speaks first.
	GreetingWait time.Duration
	// PortBudget caps the time spent identifying one port; zero means no
	// limit. See Identifier.Budget.
	PortBudget time.Duration
	// Technique is how the state of a TCP port is learnt: by ordinary
	// connection, the zero value, or by a probe of RaadMap's own making.
	// Host discovery by TCP port (-PS) sends a bare SYN whenever the run
	// opens the packet transport for any reason (PacketNeeds), and
	// otherwise connects. Identification always connects.
	Technique Technique
	// SCTPScan asks for the SCTP INIT scan (-sY), whose ports are given to
	// RunPorts. It needs the packet transport.
	SCTPScan bool
	// ProtocolScan asks for the IP protocol scan (-sO), whose protocol
	// numbers are given to RunPorts. It needs the packet transport.
	ProtocolScan bool
	// Probes are the methods of host discovery by packet (-PA, -PU, -PY,
	// -PE, -PP, -PM), each sent to every target before its ports are
	// scanned. A host that answers any of them is up.
	Probes []Probe
	// SkipPortDiscovery leaves out the attempts to every discovery port
	// (-PS) that otherwise open host discovery, for a run that named other
	// methods and not that one.
	SkipPortDiscovery bool
	// packetDefault marks discovery methods RaadMap chose for a run that
	// named none (UsePacketDefault), so Discovers keeps the small-scan rule
	// for them.
	packetDefault bool
	// Traceroute traces the route to every host that is up, once its ports
	// are scanned (--traceroute). It needs the packet transport.
	Traceroute bool
	// OpenTransport opens the packet transport of a scan that needs one;
	// nil means packet.Open, the system's. A test supplies one that exists
	// only in memory.
	OpenTransport func(deliver func(packet.Reply)) (packet.Transport, error)
	// PacketTrace, when set, receives one line for each packet a half-open
	// scan sends or receives, one for each connection attempt and one for
	// each datagram exchange of a UDP scan, with how it ended. It is called
	// from several goroutines.
	PacketTrace func(line string)
	// Identify turns service identification on.
	Identify bool
	// Exhaustive sends every probe to every open port, even after one has
	// matched, so a later answer can add a version an earlier one lacked.
	Exhaustive bool
	// UserAgent is sent with the HTTP probe.
	UserAgent string
	// SkipCapabilityQuestions stops identification from asking a mail or
	// file transfer server what it supports on the connection its greeting
	// arrived on (EHLO, FEAT, CAPA, CAPABILITY). The zero value asks.
	SkipCapabilityQuestions bool
	// ProbeFragilePorts sends every probe to the fragile ports as well (see
	// probe.Fragile). The zero value keeps them to their own protocol.
	ProbeFragilePorts bool
	// DB is the fingerprint database; required when Identify is set.
	DB *fingerprint.DB

	// MaxRetries is how many more times a port that gave no answer is
	// tried. A refusal or an unreachable report is an answer and is never
	// retried.
	MaxRetries int
	// RetrySample, when positive, makes each retry round test this many of
	// a host's unanswered ports first, each waiting the whole
	// ConnectTimeout, and give up on the rest when none of them answers. It
	// trades a little certainty for a lot of time on hosts whose silence is
	// plainly a filter. A port of the rest whose every try was shortened is
	// first given one try that waits the whole ConnectTimeout. Zero retries
	// every port.
	RetrySample int
	// HostTimeout is the longest a host may take, counted from its first
	// connection attempt; zero means no limit. Ports not reached in time are
	// left untested and say so in the log.
	HostTimeout time.Duration
	// HostGroup is how many hosts are scanned side by side; zero means
	// DefaultHostGroup.
	HostGroup int

	// Discover makes the scan first find which hosts answer, by ordinary
	// TCP connections to DiscoveryPorts, and scan only those. A host that
	// accepts or refuses any of them is up.
	Discover bool
	// DiscoveryOnly stops after discovery: no port is scanned.
	DiscoveryOnly bool
	// DiscoveryPorts are the ports discovery connects to; nil means
	// DefaultDiscoveryPorts.
	DiscoveryPorts []int
	// Excluded are the ports the run never sends to (--exclude-ports), by
	// transport. The plan leaves them out of every list it builds, and the
	// scan checks them again where a segment, a datagram or a connection
	// leaves, so a port a method chose for itself is left alone too. The
	// zero value excludes nothing.
	Excluded ports.Excluded
	// Local adds, for targets on a network this machine is directly
	// attached to, the methods that need no port to answer: the system's
	// neighbour table, an echo request and an ordinary datagram. The zero
	// value leaves them off.
	Local LocalDiscovery

	// Reverse says which addresses get a reverse name lookup.
	Reverse ReverseMode
	// ReverseTimeout bounds one lookup; zero means DefaultReverseTimeout.
	ReverseTimeout time.Duration
	// Resolver performs the lookups; nil means the system resolver.
	Resolver ReverseResolver

	// ReportClosed and ReportFiltered make the scan emit a record for each
	// closed or filtered port as well as each open one.
	ReportClosed   bool
	ReportFiltered bool
	// OpenOnly keeps the scan from listing, unasked, the few silent UDP
	// ports of a host that reports its closed ones (see settleSilent). The
	// zero value lists them.
	OpenOnly bool

	// VersionTrace, when set, receives every request identification sends
	// to an open port and every answer it reads (see probe.Trace). It is
	// called from several goroutines.
	VersionTrace func(probe.Trace)

	// Logf, when set, receives progress messages of level LogLevel and
	// below; level is one of the Log constants. It is called from several
	// goroutines.
	Logf func(level int, format string, args ...any)
	// LogLevel is the most talkative level Logf is sent; zero sends nothing.
	LogLevel int
}

// Validate checks the configuration.
func (c Config) Validate() error {
	if c.Rate < 1 || c.Rate > MaxRate {
		return fmt.Errorf("rate must be between 1 and %d connections per second", MaxRate)
	}
	if c.MinRate < 0 || c.MinRate > c.Rate {
		return errors.New("minimum rate must lie between zero and the rate")
	}
	if c.Technique < TechniqueConnect || c.Technique > TechniqueMaimon {
		return errors.New("the scan technique is not one RaadMap has")
	}
	for _, p := range c.Probes {
		if err := p.validate(); err != nil {
			return err
		}
	}
	if c.Concurrency < 1 {
		return errors.New("concurrency must be at least 1")
	}
	if c.IdentifyConcurrency < 0 || c.HostGroup < 0 {
		return errors.New("identification concurrency and host group size cannot be negative")
	}
	if c.ConnectTimeout <= 0 || c.ProbeTimeout <= 0 {
		return errors.New("timeouts must be positive")
	}
	if c.InitialRTTTimeout < 0 || c.MinRTTTimeout < 0 {
		return errors.New("the first and the least wait for a port cannot be negative")
	}
	if c.InitialRTTTimeout > c.ConnectTimeout || c.MinRTTTimeout > c.ConnectTimeout {
		return errors.New("the first and the least wait for a port cannot be longer than the connection timeout, which is their ceiling")
	}
	if c.InitialRTTTimeout > 0 && c.MinRTTTimeout > c.InitialRTTTimeout {
		return errors.New("the least wait for a port cannot be longer than the first")
	}
	if c.PortBudget < 0 {
		return errors.New("port budget must be zero (no limit) or positive")
	}
	if c.MaxRetries < 0 || c.MaxRetries > MaxRetries {
		return fmt.Errorf("retries must be between 0 and %d", MaxRetries)
	}
	if c.RetrySample < 0 || c.HostTimeout < 0 || c.ReverseTimeout < 0 {
		return errors.New("retry sample, host time limit and reverse lookup timeout cannot be negative")
	}
	if c.DiscoveryOnly && !c.Discover {
		return errors.New("discovery-only needs discovery switched on")
	}
	if err := c.Local.validate(); err != nil {
		return err
	}
	if c.SkipPortDiscovery && len(c.Probes) == 0 && !c.Local.on() {
		return errors.New("host discovery that sends nothing to a port needs another method: a probe by packet or a finder for attached networks")
	}
	for _, p := range c.DiscoveryPorts {
		if p < minTCPPort || p > maxTCPPort {
			return fmt.Errorf("discovery port %d is outside %d-%d", p, minTCPPort, maxTCPPort)
		}
	}
	if c.Identify && c.DB == nil {
		return errors.New("identification needs a fingerprint database")
	}
	return nil
}

// PacketNeeds names, with its option, everything the configuration asks
// for that builds its own packets, in the order the reference describes
// them: "a half-open scan (-sS)", "host discovery by ACK (-PA)". An empty
// list means the run needs no special privileges. A run that asks for any
// of them opens the packet transport before it sends anything, and stops
// with a PrivilegeError when it may not.
func (c Config) PacketNeeds() []string {
	var needs []string
	if c.Technique.Packet() {
		needs = append(needs, c.Technique.title()+" ("+c.Technique.option()+")")
	}
	if c.SCTPScan {
		needs = append(needs, "an SCTP INIT scan (-sY)")
	}
	if c.ProtocolScan {
		needs = append(needs, "an IP protocol scan (-sO)")
	}
	for _, p := range c.Probes {
		if p.Kind != ProbeUDP {
			needs = append(needs, p.Kind.title()+" ("+p.Kind.option()+")")
		}
	}
	if c.Traceroute {
		needs = append(needs, "a route trace (--traceroute)")
	}
	return needs
}

// joinNeeds lists what needs the packet transport for a message: "a, b and
// c".
func joinNeeds(needs []string) string {
	if len(needs) == 1 {
		return needs[0]
	}
	return strings.Join(needs[:len(needs)-1], ", ") + " and " + needs[len(needs)-1]
}

// TCP port bounds, for validating discovery ports.
const (
	minTCPPort = 1
	maxTCPPort = 65535
)
