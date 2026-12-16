package cli

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/ports"
	"github.com/cortextrace/raadmap/internal/targets"
)

// planTargets reads the list files, applies the exclusions and expands the
// target expressions.
func (p *Plan) planTargets(ctx context.Context, o *Options, env Env) error {
	if countStdin(o.TargetFiles)+countStdin(o.ExcludeFiles) > 1 {
		return usagef("standard input (\"-\") can be read as only one list file")
	}
	exprs, err := withLists(o.Targets, o.TargetFiles, env)
	if err != nil {
		return err
	}
	named := len(targets.SplitList(exprs)) > 0
	p.Local.TargetsNamed = named
	switch {
	case !named && o.LocalNetwork:
		if exprs, err = p.localTargets(o); err != nil {
			return err
		}
	case !named:
		return usagef("no targets given; name at least one host, address, range or CIDR block (see -h), or find the devices on your own network with --local-network")
	}
	excluded, err := withLists(o.Excludes, o.ExcludeFiles, env)
	if err != nil {
		return err
	}
	parser := targets.Parser{Limit: o.MaxTargets.or(defaultMaxTargets), Resolver: env.Resolver, Family: family(o)}
	if len(excluded) > 0 {
		if parser.Exclude, err = parser.ParseExclusions(ctx, excluded); err != nil {
			return fmt.Errorf("exclusions: %w", err)
		}
	}
	p.family, p.exclude, p.limit = parser.Family, parser.Exclude, parser.Limit
	if len(exprs) == 0 {
		// A local network discovery of a machine whose attached networks
		// are IPv6 only: its targets are found when the run starts.
		return nil
	}
	expansion, err := parser.Expand(ctx, exprs)
	if err != nil {
		if !named && errors.Is(err, targets.ErrTooMany) {
			return p.sweepTooLarge(o, parser.Limit)
		}
		return err
	}
	p.Targets, p.Excluded = expansion.Targets, expansion.Excluded
	return nil
}

// family is the address family the options restrict the scan to.
func family(o *Options) targets.Family {
	switch {
	case o.OnlyIPv4:
		return targets.FamilyIPv4
	case o.OnlyIPv6:
		return targets.FamilyIPv6
	default:
		return targets.FamilyAny
	}
}

// countStdin counts the list files that name standard input.
func countStdin(paths []string) int {
	n := 0
	for _, path := range paths {
		if path == StdoutPath {
			n++
		}
	}
	return n
}

// withLists returns the expressions given directly followed by those read
// from each list file.
func withLists(direct, files []string, env Env) ([]string, error) {
	out := append([]string(nil), direct...)
	for _, path := range files {
		items, err := readList(path, env)
		if err != nil {
			return nil, err
		}
		out = append(out, items...)
	}
	return out, nil
}

// readList reads one list file, or standard input for "-".
func readList(path string, env Env) ([]string, error) {
	var r io.Reader = env.stdin()
	name := "standard input"
	if path != StdoutPath {
		f, err := env.open(path)
		if err != nil {
			return nil, fmt.Errorf("cannot read the list file: %w", output.EchoPathError(err))
		}
		defer f.Close()
		r, name = f, "list file "+output.EchoQuoted(path)
	}
	items, err := targets.ReadList(r)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return items, nil
}

// planPorts works out the ports to scan: the ones asked for, or the
// default set, less the excluded ones.
func (p *Plan) planPorts(o *Options) error {
	excluded, err := excludedPorts(o)
	if err != nil {
		return err
	}
	if o.DiscoveryOnly || o.LocalNetwork {
		return nil
	}
	list, err := chosenPorts(o)
	if err != nil {
		return err
	}
	if p.Ports = ports.Exclude(list, excluded); len(p.Ports) == 0 {
		return usagef("--exclude-ports leaves no port to scan")
	}
	return nil
}

// chosenPorts returns the ports the options ask for, before exclusions.
func chosenPorts(o *Options) ([]int, error) {
	switch {
	case o.Ports.Set:
		return ports.Parse(o.Ports.Value)
	case o.TopPorts.Set:
		return ports.Top(o.TopPorts.Value), nil
	case o.Fast:
		return ports.Top100(), nil
	default:
		return ports.Top1000(), nil
	}
}

// excludedPorts returns the ports never to connect to, in ascending order.
func excludedPorts(o *Options) ([]int, error) {
	if o.ExcludePorts == "" {
		return nil, nil
	}
	return ports.Parse(o.ExcludePorts)
}
