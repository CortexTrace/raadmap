package cli

import (
	"context"
	"io"
	"os"
	"time"

	"github.com/cortextrace/raadmap/internal/discover"
	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/scan"
	"github.com/cortextrace/raadmap/internal/targets"
)

// Plan is a command line made ready to run: targets expanded, files read,
// the timing template applied and every setting checked against the others.
type Plan struct {
	// Targets are the addresses to scan, and Excluded how many addresses
	// the exclusions removed from them.
	Targets  []targets.Target
	Excluded int
	// Ports are the ports to scan, in ascending order; empty when only
	// host discovery or a list of targets was asked for.
	Ports []int
	// Scan configures the engine. Its fingerprint database, its message
	// sink and the finder of its local discovery are left for the caller
	// to set.
	Scan scan.Config
	// Local says how the run uses the networks this machine is directly
	// attached to.
	Local LocalPlan
	// Template is the timing template the settings started from.
	Template Template
	// Depth is how far identification goes.
	Depth Depth
	// DBDir is a directory of fingerprints to load instead of the built-in
	// database, or "".
	DBDir string
	// Outputs are where results are written, each in one format; never
	// empty for a scan. Standard output carries the readable report unless
	// another format was sent there, or -q was given with results files.
	Outputs []Output
	// Text chooses how the readable report is written: with a reason
	// column, and in full detail, when the command line asked for them.
	Text output.TextOptions
	// MatchVulnerabilities makes the run add product identifiers to its
	// results after the scan and match each product and version against
	// the local vulnerability index, when one has been built. Results are
	// then written when the scan ends, so every line carries what was
	// added.
	MatchVulnerabilities bool
	// VulnLimit is the most vulnerabilities listed for one port, in every
	// format that lists them; zero lists every match. Every match known
	// to be exploited is listed whatever the limit.
	VulnLimit int
	// ListOnly asks for the targets to be listed and nothing sent.
	ListOnly bool
	// Quiet silences everything on standard error but errors.
	Quiet bool
	// Verbosity is 0 to 3.
	Verbosity int
	// StatsEvery is how often a progress line is printed; zero never.
	StatsEvery time.Duration
	// Notes are things the operator should be told before the scan starts:
	// a setting that was adjusted, an option that has no effect here. A
	// note is added with Notef.
	Notes []string

	// family, exclude and limit are the rules the targets were chosen
	// under, kept for the addresses a run adds later (see Plan.AddTargets).
	family  targets.Family
	exclude *targets.Exclusions
	limit   int
}

// Notef adds a note for the operator. The format is one of the constants a
// package keeps in its notes file, where every note begins with a word and
// never with a value (see notes.go); the values go in args.
func (p *Plan) Notef(format string, args ...any) {
	p.Notes = append(p.Notes, sprintf(format, args...))
}

// Env is what Build needs from the machine. The zero value uses the real
// machine; tests supply their own.
type Env struct {
	// Stdin is read when a list file is named "-"; nil means os.Stdin.
	Stdin io.Reader
	// Open opens a list file; nil means os.Open.
	Open func(path string) (io.ReadCloser, error)
	// Resolver resolves host names; nil means the system resolver.
	Resolver targets.Resolver
	// SocketBudget is how many sockets a scan may hold open at once; zero
	// means scan.SocketBudget().
	SocketBudget int
	// Networks lists the networks this machine is directly attached to;
	// nil means discover.SystemNetworks.
	Networks func() ([]discover.Network, error)
}

// networks returns the networks this machine is attached to.
func (e Env) networks() ([]discover.Network, error) {
	if e.Networks != nil {
		return e.Networks()
	}
	return discover.SystemNetworks()
}

// stdin returns the reader for a list file named "-".
func (e Env) stdin() io.Reader {
	if e.Stdin != nil {
		return e.Stdin
	}
	return os.Stdin
}

// open opens a list file.
func (e Env) open(path string) (io.ReadCloser, error) {
	if e.Open != nil {
		return e.Open(path)
	}
	return os.Open(path)
}

// socketBudget returns how many sockets the scan may hold open.
func (e Env) socketBudget() int {
	if e.SocketBudget > 0 {
		return e.SocketBudget
	}
	return scan.SocketBudget()
}

// Build turns parsed options into a Plan. It reads the list files and
// resolves host names, so it can take as long as the resolver does; ctx
// stops it.
func Build(ctx context.Context, o *Options, env Env) (*Plan, error) {
	if err := checkConflicts(o); err != nil {
		return nil, err
	}
	p := &Plan{
		DBDir:      o.DBDir,
		ListOnly:   o.ListOnly,
		Quiet:      o.Quiet,
		Verbosity:  o.Verbosity,
		StatsEvery: o.StatsEvery,
	}
	if err := p.planNetworks(o, env); err != nil {
		return nil, err
	}
	if err := p.planTargets(ctx, o, env); err != nil {
		return nil, err
	}
	if p.ListOnly {
		return p, nil
	}
	if err := p.planPorts(o); err != nil {
		return nil, err
	}
	if err := p.planScan(o, env); err != nil {
		return nil, err
	}
	if err := p.planOutputs(o); err != nil {
		return nil, err
	}
	p.planMatching(o)
	return p, nil
}
