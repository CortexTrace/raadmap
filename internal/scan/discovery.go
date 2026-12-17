package scan

import (
	"iter"
	"slices"
	"strconv"
	"strings"

	"github.com/cortextrace/raadmap/internal/ports"
)

// Ports host discovery connects to by default: the services a host is most
// likely to let through its own filter. Each is the IANA registration for
// the service named (RFC 6335 registry).
const (
	discoverySSH   = 22
	discoveryHTTP  = 80
	discoveryHTTPS = 443
	discoverySMB   = 445
)

// DefaultDiscoveryPorts returns the ports host discovery connects to when
// the operator names none.
func DefaultDiscoveryPorts() []int {
	return []int{discoverySSH, discoveryHTTP, discoveryHTTPS, discoverySMB}
}

// UsePacketDefault gives host discovery the methods a run that may send
// packets of its own making uses when the operator named none: a SYN to
// each default discovery port (22, 80, 443 and 445, the ports a connection
// run tries), an echo request, an ACK to port 80 and a timestamp request. A
// host that answers any one of them is found, so one behind a filter that
// drops pings, or one that drops a SYN and passes an ACK, is not taken to
// be down, and no host a connection run would find is lost. A method
// already set (the datagram a scan of UDP ports alone adds) is kept. The
// timestamp request goes to IPv4 hosts alone, since IPv6 has none.
//
// These methods are RaadMap's choice, not the operator's, so a scan of
// fewer ports than they send probes still goes straight to its ports, as a
// connection run does (see Discovers): a host that answers on a scanned
// port alone is scanned, never taken to be down.
//
// A port the run excludes (Config.Excluded) is left out of the SYNs, and
// the ACK is left out when its port is excluded.
func (c *Config) UsePacketDefault() {
	c.DiscoveryPorts = c.Excluded.Filter(ports.TCP, DefaultDiscoveryPorts())
	c.SkipPortDiscovery = false
	c.packetDefault = true
	chosen := []Probe{{Kind: ProbeEcho}}
	if !c.Excluded.Has(ports.TCP, discoveryHTTP) {
		chosen = append(chosen, Probe{Kind: ProbeACK, Ports: []int{discoveryHTTP}})
	}
	chosen = append(chosen, Probe{Kind: ProbeTimestamp})
	c.Probes = append(chosen, c.Probes...)
}

// Discovers reports whether a scan of portCount ports under this
// configuration runs a host discovery pass. Discovery is skipped, even when
// asked for, if the scan itself sends no more probes per host than
// discovery would (a connection to each discovery port and each probe by
// packet): scanning directly then costs the same and cannot miss a
// host whose only answering port is on the list. Discovery that makes no
// connection of its own (see LocalDiscovery.SkipConnections and
// Config.SkipPortDiscovery) always runs:
// it is the only way such a run learns which hosts are there. So does
// discovery with an ICMP request the operator named among its methods,
// which asks what no port of the scan asks. The ICMP requests of the
// packet default (UsePacketDefault) do not count: the operator asked for
// none, and a small scan must not lose a host that answers on its ports
// alone.
func (c Config) Discovers(portCount int) bool {
	if !c.Discover {
		return false
	}
	if c.Local.on() && c.Local.SkipConnections || c.SkipPortDiscovery {
		return true
	}
	if !c.packetDefault && slices.ContainsFunc(c.Probes, func(p Probe) bool { return !p.Kind.hasPorts() }) {
		return true
	}
	attempts := len(c.DiscoveryPorts)
	if c.DiscoveryPorts == nil {
		attempts = len(DefaultDiscoveryPorts())
	}
	for _, p := range c.Probes {
		attempts += len(p.ports())
	}
	if attempts == 0 {
		return false
	}
	return c.DiscoveryOnly || portCount > attempts
}

// discovering reports whether this scan runs a discovery pass.
func (r *run) discovering() bool {
	return r.s.cfg.Discovers(len(r.ports))
}

// discoveryJobs yields one attempt per discovery port and host, ports in
// the outer loop so consecutive connections go to different hosts.
func (r *run) discoveryJobs(group []*hostState) iter.Seq[job] {
	return func(yield func(job) bool) {
		for _, port := range r.s.cfg.DiscoveryPorts {
			index, listed := r.indexOf[port]
			if !listed {
				index = notListed
			}
			for _, h := range group {
				if !yield(job{target: h.target, port: port, host: h, index: index, discovery: true}) {
					return
				}
			}
		}
	}
}

// discover runs the discovery pass for a group and returns the hosts that
// answered. The others are marked down and their ports leave the total. The
// pass is a connection attempt to every discovery port and then, for the
// hosts on a network this machine is attached to, local discovery; a run
// that named the neighbour methods alone leaves the connections out.
func (r *run) discover(group []*hostState) []*hostState {
	if r.s.cfg.DiscoveryConnects() {
		r.pass(r.discoveryJobs(group))
	}
	if len(r.s.cfg.Probes) > 0 {
		r.pass(r.probeJobs(group))
	}
	r.sweepLocal(group)
	var live []*hostState
	for _, h := range group {
		if h.isUp() {
			live = append(live, h)
			continue
		}
		if r.ctx.Err() != nil {
			continue
		}
		h.markDown()
		r.s.total.Add(-int64(len(r.ports)))
		if h.sweptWithoutTable() {
			r.s.downWithoutTable.Add(1)
		}
		r.s.logf(LogInfo, "Host %s is down: no answer to %s", h.ip, r.methodsTried(h))
	}
	return live
}

// DiscoveryMethods says in words what host discovery tries under this
// configuration, for a message: for example "a connection to port(s) 22,
// 80, 443, 445" or "the neighbour table and an echo request, on attached
// networks". It names only what the run does: a discovery of one pass
// makes no connection attempt of its own, so none is mentioned for it.
//
// It is what a run sets out to try, and what a host gave no answer to when
// the sweep that looked for it read the neighbour table. For a host whose
// sweep could not, ask DiscoveryMethodsWithoutTable. On a build that has no
// reader for the neighbour table the two say the same: the table is never
// named (LocalFinder.TableSupported).
func (c Config) DiscoveryMethods() string {
	return c.discoveryMethods(true)
}

// DiscoveryMethodsWithoutTable says what DiscoveryMethods says with the
// neighbour table left out. It is what a host gave no answer to when the
// sweep that looked for it could not read the table
// (discover.Finding.TableUnread): the host was judged by its answers alone.
// Which hosts those are is a fact of each sweep, not of the run: a sweep
// that read the table judged its hosts with it, whatever befell another.
//
// A discovery that relied on the neighbour table alone has nothing left to
// name without it; the answer is then discoveryUnnamed, so a message that
// uses it stays a sentence.
func (c Config) DiscoveryMethodsWithoutTable() string {
	return c.discoveryMethods(false)
}

// DiscoveryConnects reports whether host discovery opens with a connection
// attempt to every discovery port, the step DiscoveryMethods names first as
// "a connection to port(s) ...". It is the step a host escapes by filtering
// those ports, so only a run that takes it may go on to say how to scan
// such a host all the same.
//
// A run that named the neighbour methods and no other leaves the step out
// (LocalDiscovery.SkipConnections), as does one that named methods by
// packet without -PS (Config.SkipPortDiscovery). Its sweeps may still try one port on a
// later pass (LocalDiscovery.ConnectionPasses); that is a method of a sweep
// on an attached network, where a filter on a port hides no device, and
// does not count here.
func (c Config) DiscoveryConnects() bool {
	return !c.Local.SkipConnections && !c.SkipPortDiscovery
}

// discoveryMethods says what host discovery tries, with the neighbour
// table among the methods of local discovery or without it.
func (c Config) discoveryMethods(table bool) string {
	ports := c.DiscoveryPorts
	if ports == nil {
		ports = DefaultDiscoveryPorts()
	}
	var methods []string
	if c.DiscoveryConnects() {
		methods = append(methods, c.portAttempt()+" to port(s) "+joinPorts(ports))
	}
	local := c.Local.methodsSaid(ports, table)
	echoElsewhere := false
	for _, p := range c.Probes {
		if p.Kind == ProbeEcho && local != "" {
			// The echo request of RaadMap's own making goes only where
			// local discovery sends none, so it is named after it.
			echoElsewhere = true
			continue
		}
		methods = append(methods, p.said())
	}
	if local != "" {
		methods = append(methods, local+", on attached networks")
	}
	if echoElsewhere {
		methods = append(methods, Probe{Kind: ProbeEcho}.said()+", elsewhere")
	}
	if len(methods) == 0 {
		return discoveryUnnamed
	}
	return strings.Join(methods, "; ")
}

// portAttempt names what host discovery sends to a TCP port: a bare SYN
// when the run opens the packet transport, a connection otherwise.
func (c Config) portAttempt() string {
	if len(c.PacketNeeds()) > 0 {
		return "a SYN"
	}
	return "a connection"
}

// discoveryUnnamed stands for the methods of host discovery in a message
// when none is left to name.
const discoveryUnnamed = "host discovery"

// joinPorts lists ports for a message.
func joinPorts(ports []int) string {
	sorted := slices.Clone(ports)
	slices.Sort(sorted)
	text := make([]string, len(sorted))
	for i, p := range sorted {
		text[i] = strconv.Itoa(p)
	}
	return strings.Join(text, ", ")
}
