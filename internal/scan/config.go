package scan

import (
	"errors"
	"fmt"
	"time"

	"github.com/cortextrace/raadmap/internal/fingerprint"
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
	// ProbeTimeout bounds each probe's conversation.
	ProbeTimeout time.Duration
	// GreetingWait is how long to wait for a server that speaks first.
	GreetingWait time.Duration
	// PortBudget caps the time spent identifying one port; zero means no
	// limit. See Identifier.Budget.
	PortBudget time.Duration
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
	// DB is the fingerprint database; required when Identify is set.
	DB *fingerprint.DB

	// MaxRetries is how many more times a port that gave no answer is
	// tried. A refusal or an unreachable report is an answer and is never
	// retried.
	MaxRetries int
	// RetrySample, when positive, makes each retry round test this many of
	// a host's unanswered ports first and give up on the rest when none of
	// them answers. It trades a little certainty for a lot of time on hosts
	// whose silence is plainly a filter. Zero retries every port.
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
	if c.Concurrency < 1 {
		return errors.New("concurrency must be at least 1")
	}
	if c.IdentifyConcurrency < 0 || c.HostGroup < 0 {
		return errors.New("identification concurrency and host group size cannot be negative")
	}
	if c.ConnectTimeout <= 0 || c.ProbeTimeout <= 0 {
		return errors.New("timeouts must be positive")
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

// TCP port bounds, for validating discovery ports.
const (
	minTCPPort = 1
	maxTCPPort = 65535
)
