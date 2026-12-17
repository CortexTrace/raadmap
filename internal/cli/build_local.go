package cli

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/cortextrace/raadmap/internal/discover"
	"github.com/cortextrace/raadmap/internal/scan"
	"github.com/cortextrace/raadmap/internal/targets"
)

// This file plans discovery on the networks this machine is directly
// attached to: which networks it may use, which addresses a sweep with no
// target covers, and which of the methods the run uses.

// Passes of local network discovery when the operator names none.
const (
	// defaultPasses is for a run that named no method: the connection
	// attempts of host discovery come first, so one look is enough.
	defaultPasses = 1
	// namedPasses is for a run that named a neighbour method or asked for a
	// local network discovery: a device that missed the first datagram
	// gets a second.
	namedPasses = 2
)

// LocalPlan says how a run uses the networks this machine is directly
// attached to.
type LocalPlan struct {
	// Networks are the attached networks discovery may use: those of the
	// interface the operator named, or of every interface. Empty when host
	// discovery is skipped (-Pn). A run that only lists its targets (-sL)
	// fills them too, and uses them for nothing but the list.
	Networks []discover.Network
	// Interface is the interface the operator named, or "".
	Interface string
	// Sweep reports a local network discovery (--local-network).
	Sweep bool
	// TargetsNamed reports that the operator named the targets of the run,
	// on the command line or in a list file. It is false only in a local
	// network discovery that named none and took its targets from the
	// attached networks. The rules that protect an address nobody typed
	// read this field, and never Enumerate.
	TargetsNamed bool
	// Enumerate reports that the run looks for the IPv6 devices on the
	// attached networks and adds those it finds to its targets. Only a run
	// that named no target does so, and not one kept to IPv4 (-4): such a
	// run sends nothing over IPv6, the request that finds those devices
	// included. It therefore says nothing about whether targets were
	// named (see TargetsNamed).
	Enumerate bool
	// AttachedOnly reports that the run named the neighbour table (-PR) or
	// --local-network and no method that reaches beyond the attached
	// networks, so every target must be on an attached network.
	AttachedOnly bool
	// Loopback reports that the addresses of the loopback interface count
	// as attached: in a run that named the neighbour methods (-PR, -PE) and
	// no method by connection or packet, which would reach them as well.
	Loopback bool
	// RequireEcho reports that the operator asked for echo requests (-PE),
	// so the run stops when the system does not allow them to the targets
	// on attached networks, and sends one of RaadMap's own making to every
	// other target.
	RequireEcho bool
	// RequireTable reports that the operator asked for the neighbour table
	// (-PR, --local-network), so the run stops on a system RaadMap cannot
	// read it on.
	RequireTable bool
}

// namesLocalMethod reports whether the operator named a method of local
// network discovery.
func namesLocalMethod(o *Options) bool {
	return o.LocalNetwork || o.NeighbourDiscovery || o.EchoDiscovery
}

// planNetworks finds the attached networks discovery may use. It reads the
// machine's interfaces and sends nothing. A run that skips host discovery
// uses none; naming an interface that carries no network is a mistake.
func (p *Plan) planNetworks(o *Options, env Env) error {
	p.Local.Interface = o.Interface
	if o.SkipDiscovery {
		return nil
	}
	all, err := env.networks()
	if err != nil {
		if namesLocalMethod(o) || o.Interface != "" {
			return err
		}
		// Without them discovery is by connection alone, as it would be
		// on a machine attached to nothing.
		p.Notef(networksUnlistedNote, err)
		return nil
	}
	chosen, err := discover.Select(all, o.Interface)
	if err != nil {
		return usagef("--interface: %v", err)
	}
	p.Local.Networks = chosen
	return nil
}

// localTargets returns the target expressions of a local network discovery
// that named none: the IPv4 addresses of every attached network in a
// private or link-local range. A network of public addresses is left out
// and said so. IPv6 devices are found when the run starts, through the
// all-nodes group, so a machine with an IPv6 network may have no
// expression at all. A run kept to IPv4 looks for none of them.
func (p *Plan) localTargets(o *Options) ([]string, error) {
	p.Local.Enumerate = !o.OnlyIPv4
	var exprs []string
	if !o.OnlyIPv6 {
		var public []discover.Network
		exprs, public = discover.SweepRanges(p.Local.Networks)
		for _, network := range public {
			p.Notef(publicNetworkNote, network, network.Prefix)
		}
	}
	if len(exprs) > 0 || (!o.OnlyIPv4 && hasIPv6(p.Local.Networks)) {
		return exprs, nil
	}
	where := "this machine is attached to no network"
	if o.Interface != "" {
		where = "the interface " + o.Interface + " carries no network"
	}
	return nil, usagef("--local-network found nothing to sweep: %s in a private or link-local range%s. Name the range to sweep as a target",
		where, familyNote(o))
}

// sweepTooLarge is the refusal of a local network discovery that named no
// target and whose attached networks hold more addresses together than a
// run may cover. The operator typed none of those ranges, so the message
// names the networks they come from and the three ways out. It is still
// the limit's own refusal (targets.ErrTooMany).
func (p *Plan) sweepTooLarge(o *Options, limit int) error {
	swept, _ := discover.SweptNetworks(p.Local.Networks)
	described := make([]string, len(swept))
	for i, network := range swept {
		described[i] = sprintf("%s (a block of %d addresses)", network, blockSize(network.Prefix))
	}
	narrow := "keep the discovery to one interface with -e NAME, "
	if o.Interface != "" {
		narrow = ""
	}
	return fmt.Errorf("%w: --local-network with no target sweeps every private network this machine is attached to, "+
		"and together they hold more addresses than the %d a run may cover: %s. "+
		"To go on, %sname the range to sweep as a target, or raise --max-targets",
		targets.ErrTooMany, limit, strings.Join(described, "; "), narrow)
}

// blockSize returns how many addresses an IPv4 block holds.
func blockSize(block netip.Prefix) int {
	return 1 << (block.Addr().BitLen() - block.Bits())
}

// familyNote names the address family a run was restricted to, for a
// message.
func familyNote(o *Options) string {
	switch {
	case o.OnlyIPv4:
		return " (IPv4 only was asked for)"
	case o.OnlyIPv6:
		return " (IPv6 only was asked for)"
	}
	return ""
}

// hasIPv6 reports whether any network is an IPv6 one outside the loopback
// interface.
func hasIPv6(networks []discover.Network) bool {
	for _, n := range networks {
		if !n.Loopback && n.Prefix.Addr().Is6() {
			return true
		}
	}
	return false
}

// planLocal settles the methods of discovery on attached networks.
//
// A run that names no method connects to the discovery ports and then, for
// the targets on an attached network, reads the neighbour table and sends
// an echo request where the system allows it. A run that names the
// neighbour table (-PR) or the echo request (-PE) uses those and, unless
// it names connections as well (-PS, --discovery-ports), nothing else. A
// local network discovery (--local-network) uses them all, a datagram and
// a connection attempt on alternate passes.
//
// Devices are asked what they call themselves only in a run that scans no
// port (--local-network, -sn): finding the devices is then the whole of the
// result. A scan of ports reports the hardware address and its maker, which
// cost the network nothing, and sends a device nothing more for its name.
func (p *Plan) planLocal(o *Options) {
	named := namesLocalMethod(o)
	if o.SkipDiscovery {
		if named || o.Interface != "" || o.DiscoveryPasses.Set {
			given := localOptionsGiven(o)
			p.Notef(localOptionsIdleNote, strings.Join(given, ", "), hasOrHave(len(given)))
		}
		return
	}
	packets := len(probeOptions(o)) > 0
	reaches := o.ConnectionDiscovery || packets
	p.Local.Sweep = o.LocalNetwork
	p.Local.RequireEcho = o.EchoDiscovery
	p.Local.RequireTable = o.LocalNetwork || o.NeighbourDiscovery
	p.Local.Loopback = named && (o.LocalNetwork || !reaches)
	p.Local.AttachedOnly = p.Local.Loopback && (o.LocalNetwork || !o.EchoDiscovery)
	if named && !o.LocalNetwork && !o.ConnectionDiscovery {
		p.Scan.SkipPortDiscovery = true
	}
	p.Scan.Local = scan.LocalDiscovery{
		Passes:           o.DiscoveryPasses.or(defaultPasses),
		Echo:             !named || o.LocalNetwork || o.EchoDiscovery,
		Datagram:         o.LocalNetwork || o.NeighbourDiscovery,
		ConnectionPasses: o.LocalNetwork,
		Names:            o.LocalNetwork || o.DiscoveryOnly,
		SkipConnections:  p.Local.Loopback,
	}
	if named {
		p.Scan.Local.Passes = o.DiscoveryPasses.or(namedPasses)
	}
}

// localOptionsGiven lists the options of local network discovery the
// operator gave, for a message.
func localOptionsGiven(o *Options) []string {
	var given []string
	for _, option := range []struct {
		name  string
		given bool
	}{
		{"--local-network", o.LocalNetwork}, {"-PR", o.NeighbourDiscovery}, {"-PE", o.EchoDiscovery},
		{"--interface", o.Interface != ""}, {"--discovery-passes", o.DiscoveryPasses.Set},
	} {
		if option.given {
			given = append(given, option.name)
		}
	}
	return given
}

// hasOrHave returns the verb that agrees with a count of things named.
func hasOrHave(count int) string {
	if count == 1 {
		return "has"
	}
	return "have"
}

// AddTargets adds addresses a run found for itself (the IPv6 devices of a
// local network discovery) to the targets, under the rules the operator's
// own targets were chosen by: the address family asked for, the
// exclusions, and the limit on how many addresses a run may cover. It
// returns how many were added and how many the limit left out.
func (p *Plan) AddTargets(addrs []netip.Addr) (added, overLimit int) {
	seen := make(map[netip.Addr]bool, len(p.Targets))
	for _, t := range p.Targets {
		seen[t.Addr] = true
	}
	for _, addr := range addrs {
		switch {
		case seen[addr], !allows(p.family, addr):
			continue
		case p.exclude.Contains(addr):
			p.Excluded++
			continue
		case len(p.Targets) >= p.limit:
			overLimit++
			continue
		}
		seen[addr] = true
		p.Targets = append(p.Targets, targets.Target{Addr: addr})
		added++
	}
	return added, overLimit
}

// allows reports whether an address belongs to the family a run was
// restricted to.
func allows(family targets.Family, addr netip.Addr) bool {
	switch family {
	case targets.FamilyIPv4:
		return addr.Is4()
	case targets.FamilyIPv6:
		return addr.Is6()
	}
	return true
}
