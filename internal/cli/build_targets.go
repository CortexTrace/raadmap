package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/cortextrace/raadmap/internal/ipproto"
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
	parser := targets.Parser{Limit: o.MaxTargets.or(defaultMaxTargets), Resolver: p.forwardResolver(env), Family: family(o)}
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
	r := env.stdin()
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
// default set, less the excluded ones, for each transport the run scans,
// and the IP protocol numbers of an IP protocol scan.
func (p *Plan) planPorts(o *Options) error {
	excluded, err := excludedPorts(o)
	if err != nil {
		return err
	}
	if o.DiscoveryOnly || o.LocalNetwork {
		return nil
	}
	if err := p.planProtocols(o); err != nil {
		return err
	}
	var named ports.Selection
	if o.Ports.Set && !protocolsOnly(o) {
		if named, err = ports.ParseSelection(o.Ports.Value); err != nil {
			return err
		}
		if err := checkTransports(o, named); err != nil {
			return err
		}
	}
	if scansTCP(o) {
		p.Ports = ports.Exclude(chosenPorts(o, named, ports.TCP), excluded.For(ports.TCP))
	}
	if o.UDP {
		p.UDPPorts = ports.Exclude(chosenPorts(o, named, ports.UDP), excluded.For(ports.UDP))
	}
	if o.SCTP {
		p.SCTPPorts = ports.Exclude(chosenPorts(o, named, ports.SCTP), excluded.For(ports.SCTP))
	}
	if len(p.Ports)+len(p.UDPPorts)+len(p.SCTPPorts)+len(p.Protocols) == 0 {
		if o.ExcludePorts == "" {
			return usagef("-p names no port for the kind of scan asked for")
		}
		return usagef("--exclude-ports leaves no port to scan")
	}
	return nil
}

// protocolsOnly reports whether the IP protocol scan is the only kind of
// scan asked for, which is when -p names protocol numbers.
func protocolsOnly(o *Options) bool {
	return o.Protocols && !o.UDP && !o.SCTP && !namesTCPScan(o)
}

// planProtocols sets the protocol numbers of an IP protocol scan: those -p
// names when the scan is the only kind asked for, every number otherwise.
// --top-ports and -F choose ports, and have nothing to choose from when
// the protocol scan is all the run does.
func (p *Plan) planProtocols(o *Options) error {
	if !o.Protocols {
		return nil
	}
	if !protocolsOnly(o) || !o.Ports.Set {
		if protocolsOnly(o) && (o.TopPorts.Set || o.Fast) {
			return usagef("-sO alone scans IP protocol numbers, not ports: name them with -p (for example -p 1,6,17), or leave -p out to try all 256")
		}
		if o.Ports.Set {
			p.Notef(protocolsAllNote)
		}
		p.Protocols = allProtocols()
		return nil
	}
	list, err := parseProtocols(o.Ports.Value)
	if err != nil {
		return err
	}
	p.Protocols = list
	return nil
}

// allProtocols lists every IP protocol number.
func allProtocols() []int {
	all := make([]int, ipproto.Count)
	for i := range all {
		all[i] = i
	}
	return all
}

// parseProtocols reads a list of IP protocol numbers: numbers and ranges
// from 0 to 255, separated by commas, or "-" for every number.
func parseProtocols(expr string) ([]int, error) {
	seen := make(map[int]bool)
	for item := range strings.SplitSeq(expr, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		lo, hi, isRange := strings.Cut(item, "-")
		first, last := 0, ipproto.Count-1
		var err error
		if lo != "" {
			if first, err = protocolNumber(lo, item); err != nil {
				return nil, err
			}
		}
		if !isRange {
			last = first
		} else if hi != "" {
			if last, err = protocolNumber(hi, item); err != nil {
				return nil, err
			}
		}
		if last < first {
			return nil, usagef("the protocol range %s runs backwards", output.EchoQuoted(item))
		}
		for n := first; n <= last; n++ {
			seen[n] = true
		}
	}
	if len(seen) == 0 {
		return nil, usagef("-p names no protocol number")
	}
	list := make([]int, 0, len(seen))
	for n := range seen {
		list = append(list, n)
	}
	slices.Sort(list)
	return list, nil
}

// protocolNumber reads one IP protocol number of an item.
func protocolNumber(text, item string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(text))
	if err != nil || n < 0 || n >= ipproto.Count {
		return 0, usagef("%s is not an IP protocol number: -sO alone takes numbers and ranges from 0 to %d in -p", output.EchoQuoted(item), ipproto.Count-1)
	}
	return n, nil
}

// namesTCPScan reports whether a way of scanning TCP ports was named.
func namesTCPScan(o *Options) bool {
	return o.Connect || o.SYN || o.ACK || o.Window || o.Maimon
}

// scansTCP reports whether the run scans TCP ports: when a way of scanning
// them is named, and when no other kind of port scan (-sU, -sY, -sO) is.
func scansTCP(o *Options) bool {
	return namesTCPScan(o) || !o.UDP && !o.SCTP && !o.Protocols
}

// checkTransports refuses a port named for a transport the run does not
// scan. Scanning such a port without being asked to, or dropping it without
// a word, would each leave the operator believing something else happened.
func checkTransports(o *Options, named ports.Selection) error {
	if item := named.Names(ports.UDP); item != "" && !o.UDP {
		return usagef("%s names a UDP port, and this run scans no UDP port: add -sU to scan UDP ports", output.EchoQuoted(item))
	}
	if item := named.Names(ports.SCTP); item != "" && !o.SCTP {
		return usagef("%s names an SCTP port, and this run scans no SCTP port: add -sY to scan SCTP ports", output.EchoQuoted(item))
	}
	if item := named.Names(ports.TCP); item != "" && !scansTCP(o) {
		return usagef("%s names a TCP port, and this run scans no TCP port: add -sT or -sS to scan TCP ports as well", output.EchoQuoted(item))
	}
	return nil
}

// chosenPorts returns the ports of one transport the options ask for,
// before exclusions: the ones named with -p, or the transport's N most
// common, or its default set.
func chosenPorts(o *Options, named ports.Selection, t ports.Transport) []int {
	switch {
	case o.Ports.Set:
		return named.For(t)
	case o.TopPorts.Set:
		return ports.TopOf(t, o.TopPorts.Value)
	case o.Fast:
		return ports.TopOf(t, ports.FastCount)
	case t == ports.UDP:
		return ports.TopUDP(ports.DefaultUDPCount)
	case t == ports.SCTP:
		return ports.SCTPRegistered()
	default:
		return ports.Top1000()
	}
}

// excludedPorts returns the ports never to send to, by transport.
func excludedPorts(o *Options) (ports.Selection, error) {
	if o.ExcludePorts == "" {
		return ports.Selection{}, nil
	}
	return ports.ParseSelection(o.ExcludePorts)
}
