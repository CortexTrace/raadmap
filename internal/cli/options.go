package cli

import (
	"time"

	"github.com/cortextrace/raadmap/internal/scan"
)

// StdoutPath is the output path that stands for standard output.
const StdoutPath = "-"

// setting is an option value together with whether the operator gave it,
// so a value from a timing template can be told from one typed by hand.
type setting[T any] struct {
	// Value is what was given; meaningful only when Set is true.
	Value T
	// Set reports that the operator gave the option.
	Set bool
}

// set stores v as given by the operator.
func (s *setting[T]) set(v T) {
	s.Value, s.Set = v, true
}

// or returns the value given, or fallback when none was.
func (s setting[T]) or(fallback T) T {
	if s.Set {
		return s.Value
	}
	return fallback
}

// Depth is how far service identification goes on each open port.
type Depth int

// Identification depths.
const (
	// DepthStandard stops at the first fingerprint that matches, within the
	// template's time budget for one port.
	DepthStandard Depth = iota
	// DepthLight is DepthStandard with a short budget for one port.
	DepthLight
	// DepthFull sends every probe to every open port, with a long budget.
	DepthFull
)

// Output is one results file the operator asked for.
type Output struct {
	// Format is one of the output.Format constants.
	Format string
	// Path is the file to write, or StdoutPath for standard output.
	Path string
}

// Options is the command line as the operator typed it, before files are
// read, names resolved or a timing template applied. Build turns it into a
// Plan.
type Options struct {
	// Targets are the target expressions given as arguments or with
	// -targets; TargetFiles are files of further expressions.
	Targets     []string
	TargetFiles []string
	// Excludes and ExcludeFiles name addresses never to connect to.
	Excludes     []string
	ExcludeFiles []string
	// MaxTargets is the largest number of addresses a scan may expand to.
	MaxTargets setting[int]
	// OnlyIPv4 and OnlyIPv6 restrict name resolution and targets to one
	// address family; giving both is a mistake Build reports.
	OnlyIPv4 bool
	OnlyIPv6 bool
	// ListOnly lists the targets without connecting to any of them.
	ListOnly bool

	// Ports is the port expression; TopPorts asks for the N most common
	// ports and Fast for the fast set. Only one of the three may be given.
	Ports    setting[string]
	TopPorts setting[int]
	Fast     bool
	// ExcludePorts is a port expression never to connect to.
	ExcludePorts string

	// SkipDiscovery scans every target without first checking it answers;
	// DiscoveryOnly checks and scans nothing.
	SkipDiscovery bool
	DiscoveryOnly bool
	// DiscoveryPorts is the port expression discovery connects to, and
	// ConnectionDiscovery reports that discovery by connection was named
	// (-PS or -discovery-ports), with or without a list of ports.
	DiscoveryPorts      setting[string]
	ConnectionDiscovery bool
	// NeighbourDiscovery and EchoDiscovery name the methods of discovery on
	// the networks this machine is attached to: the neighbour table (-PR)
	// and the echo request (-PE).
	NeighbourDiscovery bool
	EchoDiscovery      bool
	// LocalNetwork finds the devices on the attached networks and scans no
	// port; Interface keeps local network discovery to one interface.
	LocalNetwork bool
	Interface    string
	// DiscoveryPasses is how many times local network discovery goes over
	// the addresses that have not answered.
	DiscoveryPasses setting[int]
	// Reverse says which addresses get a reverse name lookup.
	Reverse        setting[scan.ReverseMode]
	ReverseTimeout setting[time.Duration]

	// Identify turns service identification on or off; Depth says how far
	// it goes. Everything asks for every kind of detail RaadMap has.
	Identify   setting[bool]
	Depth      setting[Depth]
	Everything bool
	// NoCapabilityQuestions stops identification from asking a mail or file
	// transfer server what it supports after its greeting.
	NoCapabilityQuestions bool
	// UserAgent is sent with HTTP probes; DBDir replaces the built-in
	// fingerprint database.
	UserAgent setting[string]
	DBDir     string

	// Timing is the timing template, 0 to 5.
	Timing setting[int]
	// Rate is the most new connections a second and MinRate the least the
	// scan slows to when the network stops keeping up.
	Rate    setting[int]
	MinRate setting[int]
	// Concurrency is the number of connection attempts in flight;
	// MinConcurrency raises it to at least that many.
	Concurrency         setting[int]
	MinConcurrency      setting[int]
	IdentifyConcurrency setting[int]
	// The time limits: one connection attempt, one probe, the wait for a
	// greeting, the identification of one port, and one host as a whole.
	ConnectTimeout setting[time.Duration]
	ProbeTimeout   setting[time.Duration]
	GreetingWait   setting[time.Duration]
	PortBudget     setting[time.Duration]
	HostTimeout    setting[time.Duration]
	// MaxRetries is how often a silent port is tried again; RetrySample
	// limits each retry round to a sample of a host's silent ports.
	MaxRetries  setting[int]
	RetrySample setting[int]
	// HostGroup is how many hosts are scanned side by side; MinHostGroup
	// raises it to at least that many.
	HostGroup    setting[int]
	MinHostGroup setting[int]

	// Outputs are the results files asked for.
	Outputs []Output
	// ShowClosed and ShowFiltered list closed and filtered ports beside the
	// open ones; OpenOnly states the default out loud.
	ShowClosed   bool
	ShowFiltered bool
	OpenOnly     bool
	// Reason prints why each port is reported in its state.
	Reason bool
	// NoVuln leaves product identifiers and vulnerabilities out of the
	// results.
	NoVuln bool
	// VulnLimit is the most vulnerabilities listed for one port; zero
	// lists every match.
	VulnLimit setting[int]
	// Verbosity is 0 to 3; Quiet silences the summary.
	Verbosity int
	Quiet     bool
	// StatsEvery prints a progress line this often; zero never.
	StatsEvery time.Duration

	// Help and Version print and exit.
	Help    bool
	Version bool
}

// newOptions returns Options with nothing given.
func newOptions() *Options {
	return &Options{}
}
