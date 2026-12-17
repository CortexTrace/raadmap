package cli

import (
	"fmt"
	"strings"
)

// sprintf is fmt.Sprintf, named once so the functions that word the
// package's messages read alike.
func sprintf(format string, args ...any) string {
	return fmt.Sprintf(format, args...)
}

// conflict is a set of options of which at most one may be given.
type conflict struct {
	// given lists, for each option of the set, its name and whether the
	// operator gave it.
	given []choice
	// why says what is wrong with giving more than one.
	why string
}

// choice is one option of a conflict.
type choice struct {
	name  string
	given bool
}

// checkConflicts refuses command lines that ask for two things at once
// that cannot both be done. Each is a mistake worth a message: quietly
// picking one would leave the operator believing the other took effect.
func checkConflicts(o *Options) error {
	showing := o.ShowClosed || o.ShowFiltered
	deeper := o.Depth.Set || o.Everything
	sets := []conflict{
		{[]choice{{"-p", o.Ports.Set}, {"--top-ports", o.TopPorts.Set}, {"-F", o.Fast}},
			"each chooses the ports to scan"},
		{[]choice{{"-4", o.OnlyIPv4}, {"-6", o.OnlyIPv6}},
			"each restricts the scan to one address family; leave both out to use both families"},
		{[]choice{{"-Pn", o.SkipDiscovery}, {"-sn", o.DiscoveryOnly}},
			"one skips host discovery and the other does nothing else"},
		{[]choice{{"-Pn", o.SkipDiscovery}, {"--local-network", o.LocalNetwork}},
			"one skips host discovery and the other is host discovery, on the networks this machine is attached to"},
		{[]choice{{"-sn", o.DiscoveryOnly}, {"a choice of ports (-p, --top-ports, -F)", o.Ports.Set || o.TopPorts.Set || o.Fast}},
			"-sn scans no port; --discovery-ports chooses the ports host discovery connects to"},
		{[]choice{{"--local-network", o.LocalNetwork}, {"a choice of ports (-p, --top-ports, -F)", o.Ports.Set || o.TopPorts.Set || o.Fast}},
			"--local-network scans no port; to scan the devices it finds, name the network as a target without it"},
		{[]choice{{"-sT", o.Connect}, {"-sS", o.SYN}, {"-sA", o.ACK}, {"-sW", o.Window}, {"-sM", o.Maimon}},
			"each is a way of scanning the TCP ports, and a port is scanned one way in a run; -sU, -sY and -sO may be given beside any one of them"},
		{[]choice{{"--unprivileged", o.Unprivileged}, {strings.Join(packetOptions(o), ", "), len(packetOptions(o)) > 0}},
			"what follows --unprivileged sends packets of RaadMap's own making, which needs special privileges"},
		{[]choice{{"-sn", o.DiscoveryOnly}, {"a kind of port scan (-sU, -sY, -sO, -sA, -sW, -sM)", o.UDP || o.SCTP || o.Protocols || o.ACK || o.Window || o.Maimon}},
			"-sn scans no port"},
		{[]choice{{"--local-network", o.LocalNetwork}, {"a kind of port scan (-sU, -sY, -sO, -sA, -sW, -sM)", o.UDP || o.SCTP || o.Protocols || o.ACK || o.Window || o.Maimon}},
			"--local-network scans no port; to scan the devices it finds, name the network as a target without it"},
		{[]choice{{"--local-network", o.LocalNetwork}, {"--traceroute", o.Traceroute}},
			"every device --local-network finds is on a network this machine is attached to, one hop away, so there is no route to trace"},
		{[]choice{{"--open", o.OpenOnly}, {"--show-closed, --show-filtered or --show-all", showing}},
			"one reports open ports only and the other adds ports that are not open"},
		{[]choice{{"--system-dns", o.SystemDNS}, {"--dns-servers", len(o.DNSServers) > 0}},
			"one asks the operating system's resolver and the other the DNS servers named"},
		{[]choice{{"--stylesheet", o.Stylesheet.Set}, {"--webxml", o.WebStylesheet}, {"--no-stylesheet", o.NoStylesheet}},
			"the XML report names one stylesheet or none"},
		{[]choice{{"--identify=false", o.Identify.Set && !o.Identify.Value}, {"--version-trace", o.VersionTrace}},
			"there is no request to show when identification is off"},
		{[]choice{{"--identify=false", o.Identify.Set && !o.Identify.Value}, {"a depth of identification (--depth, --version-light, --version-all, --version-intensity, -A)", deeper}},
			"a depth has nothing to apply to when identification is off"},
	}
	// -q rules out each of the options that print on standard error, which
	// may be combined freely with one another. --reason is not one of them:
	// it shapes the readable report, which -q leaves alone.
	for _, talker := range []choice{{"-v or -d", o.Verbosity > 0}, {"--stats-every", o.StatsEvery > 0}, {"--packet-trace", o.PacketTrace}, {"--version-trace", o.VersionTrace}} {
		sets = append(sets, conflict{[]choice{{"-q", o.Quiet}, talker}, "-q prints nothing on standard error but errors"})
	}
	for _, c := range sets {
		if err := c.check(); err != nil {
			return err
		}
	}
	if o.Rate.Set && o.MinRate.Set && o.MinRate.Value > o.Rate.Value {
		return usagef("--min-rate %d is above --rate %d: the scan cannot keep to both", o.MinRate.Value, o.Rate.Value)
	}
	return nil
}

// check returns a usage error when more than one option of the set was
// given.
func (c conflict) check() error {
	var names []string
	for _, ch := range c.given {
		if ch.given {
			names = append(names, ch.name)
		}
	}
	if len(names) <= 1 {
		return nil
	}
	return usagef("%s cannot be combined: %s", strings.Join(names, " and "), c.why)
}
