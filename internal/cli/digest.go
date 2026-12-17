package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
)

// digestBytes is how much of the hash a digest keeps: enough that two
// different scans never share one by chance, and short enough to read.
const digestBytes = 16

// Digest identifies what the plan asks a scan to do: its targets, its TCP
// and UDP ports, how the TCP ports are scanned and every setting that
// shapes a result. Two plans with the same
// digest scan the same addresses and ports in the same way, so the results
// of one may stand in for the results of the other. A run that continues an
// earlier scan (--resume) compares the two.
//
// What only changes how quickly a scan goes, what it prints while it runs or
// where its results are written is left out: the rate and its floor, the
// number of connections in flight, the size of a host group, the verbosity
// and the output files. A scan may therefore be continued at another pace,
// or into other files.
func (p *Plan) Digest() string {
	return p.digest
}

// computeDigest works out the digest of a finished plan.
func (p *Plan) computeDigest() string {
	h := sha256.New()
	for _, t := range p.Targets {
		field(h, "target", t.Addr.String(), t.Name)
	}
	field(h, "ports", p.Ports)
	field(h, "udp-ports", p.UDPPorts)
	cfg := p.Scan
	field(h, "technique", cfg.Technique)
	field(h, "wait", cfg.ConnectTimeout, cfg.InitialRTTTimeout, cfg.MinRTTTimeout)
	field(h, "retries", cfg.MaxRetries, cfg.RetrySample, cfg.HostTimeout)
	field(h, "identify", cfg.Identify, cfg.Exhaustive, p.Depth, cfg.SkipCapabilityQuestions, cfg.ProbeFragilePorts, cfg.UserAgent, p.DBDir)
	field(h, "identify-times", cfg.ProbeTimeout, cfg.GreetingWait, cfg.PortBudget)
	field(h, "discovery", cfg.Discover, cfg.DiscoveryOnly, cfg.DiscoveryPorts)
	local := cfg.Local
	field(h, "local", local.Passes, local.Echo, local.Datagram, local.ConnectionPasses, local.Names, local.SkipConnections, p.Local.Sweep, p.Local.Interface)
	field(h, "names", cfg.Reverse, p.family)
	if p.DNS != nil {
		for _, server := range p.DNS.Servers {
			field(h, "dns", server.Addr().String())
		}
	}
	field(h, "report", cfg.ReportClosed, cfg.ReportFiltered, cfg.OpenOnly, p.MatchVulnerabilities, p.VulnLimit)
	// The fields of the scans and methods added later are written only
	// when used, so a plan that uses none keeps the digest it had before
	// they existed and a run can continue a file an earlier release wrote.
	if len(p.SCTPPorts) > 0 {
		field(h, "sctp-ports", p.SCTPPorts)
	}
	if len(p.Protocols) > 0 {
		field(h, "protocols", p.Protocols)
	}
	if len(cfg.Probes) > 0 || cfg.SkipPortDiscovery {
		field(h, "probes", fmt.Sprintf("%+v", cfg.Probes), cfg.SkipPortDiscovery)
	}
	if cfg.Traceroute {
		field(h, "traceroute", cfg.Traceroute)
	}
	return hex.EncodeToString(h.Sum(nil)[:digestBytes])
}

// field adds one named group of values to a digest. Each value is written
// in Go's own notation, which keeps a text apart from the text beside it.
// The values are numbers, texts, switches and lists of those; an address is
// given as text, because its own notation holds a place in memory that
// differs from one run to the next.
func field(h hash.Hash, name string, values ...any) {
	fmt.Fprintf(h, "%s", name)
	for _, v := range values {
		fmt.Fprintf(h, "\x00%#v", v)
	}
	fmt.Fprint(h, "\n")
}
