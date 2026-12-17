package cli

import (
	"slices"
	"strings"
	"time"

	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/ports"
	"github.com/cortextrace/raadmap/internal/scan"
	"github.com/cortextrace/raadmap/internal/targets"
)

// planScan fills the engine's configuration: the timing template first,
// then every option the operator gave in its place.
func (p *Plan) planScan(o *Options, env Env) error {
	t := templates[o.Timing.or(DefaultTemplate)]
	p.Template = t
	p.Scan = scan.Config{
		ConnectTimeout:      o.ConnectTimeout.or(t.ConnectTimeout),
		ProbeTimeout:        o.ProbeTimeout.or(t.ProbeTimeout),
		GreetingWait:        o.GreetingWait.or(t.GreetingWait),
		IdentifyConcurrency: o.IdentifyConcurrency.or(t.IdentifyConcurrency),
		MaxRetries:          o.MaxRetries.or(t.MaxRetries),
		RetrySample:         o.RetrySample.or(t.RetrySample),
		HostTimeout:         o.HostTimeout.or(0),
		HostGroup:           max(o.HostGroup.or(scan.DefaultHostGroup), o.MinHostGroup.or(0)),
		Reverse:             o.Reverse.or(scan.ReverseUp),
		ReverseTimeout:      o.ReverseTimeout.or(scan.DefaultReverseTimeout),
		ReportClosed:        o.ShowClosed,
		ReportFiltered:      o.ShowFiltered,
		OpenOnly:            o.OpenOnly,
		LogLevel:            o.Verbosity,
	}
	// Host discovery, local network discovery and name lookup choose ports
	// of their own, so the exclusions go with the scan whatever it is.
	excluded, err := excludedPorts(o)
	if err != nil {
		return err
	}
	p.Scan.Excluded = excluded.Excluded()
	if o.UserAgent.Set {
		p.Scan.UserAgent = o.UserAgent.Value
	}
	if p.DNS != nil {
		p.Scan.Resolver = p.DNS
	}
	if err := p.planTechnique(o, env); err != nil {
		return err
	}
	if err := p.planWait(o); err != nil {
		return err
	}
	p.planPace(o, t)
	p.planIdentification(o, t)
	if err := p.planDiscovery(o); err != nil {
		return err
	}
	p.planConcurrency(o, t, env)
	p.noteFixedPorts()
	return nil
}

// noteFixedPorts tells the operator when the IP protocol scan or the route
// trace sends to other ports than its usual ones because --exclude-ports
// excludes those (scan.Config.ProtocolPorts).
func (p *Plan) noteFixedPorts() {
	if !p.Scan.ProtocolScan && !p.Scan.Traceroute {
		return
	}
	usualTCP, usualUDP := scan.DefaultProbePort(scan.ProbeACK), scan.DefaultProbePort(scan.ProbeUDP)
	tcp, udp, sctp := p.Scan.ProtocolPorts()
	if tcp != usualTCP || udp != usualUDP || sctp != usualTCP {
		p.Notef(fixedPortsMovedNote, tcp, udp, sctp)
	}
}

// systemWindows is how runtime.GOOS spells Windows.
const systemWindows = "windows"

// planTechnique sets how ports are scanned: TCP ports by ordinary
// connection unless another TCP scan was asked for, and the SCTP and IP
// protocol scans and the tracing of routes when asked for.
//
// On Windows everything that sends packets of RaadMap's own making is
// refused here, before anything else is prepared: a program there cannot
// read the answers to such packets without a capture driver, and RaadMap
// ships none.
func (p *Plan) planTechnique(o *Options, env Env) error {
	if env.system() == systemWindows {
		if named := packetOptions(o); len(named) > 0 {
			return &RefusedError{Option: named[0], Msg: strings.Join(named, ", ") + " " + isOrAre(len(named)) +
				" not available on Windows: each sends packets of RaadMap's own making, and reading the answers to those there needs a capture driver, " +
				"which RaadMap does not ship." + windowsInstead(named)}
		}
	}
	for _, t := range []struct {
		given     bool
		technique scan.Technique
	}{{o.SYN, scan.TechniqueSYN}, {o.ACK, scan.TechniqueACK}, {o.Window, scan.TechniqueWindow}, {o.Maimon, scan.TechniqueMaimon}} {
		if t.given {
			p.Scan.Technique = t.technique
		}
	}
	p.Scan.SCTPScan, p.Scan.ProtocolScan, p.Scan.Traceroute = o.SCTP, o.Protocols, o.Traceroute
	return nil
}

// packetOptions lists the options given that send packets of RaadMap's own
// making whatever their targets, in the order the reference lists them.
// -PE is not among them: to a host on an attached network it needs no
// special privileges.
func packetOptions(o *Options) []string {
	var named []string
	for _, option := range []choice{
		{"-sS", o.SYN}, {"-sA", o.ACK}, {"-sW", o.Window}, {"-sM", o.Maimon}, {"-sY", o.SCTP}, {"-sO", o.Protocols},
		{"-PA", o.ACKDiscovery.Set}, {"-PY", o.SCTPDiscovery.Set}, {"-PP", o.TimestampDiscovery}, {"-PM", o.MaskDiscovery},
		{"--traceroute", o.Traceroute},
	} {
		if option.given {
			named = append(named, option.name)
		}
	}
	return named
}

// windowsInstead names what Windows offers in place of the options named,
// for those that something offered there stands in for: the scan by
// connection for the half-open scan, and discovery by connection and by
// datagram for the methods of discovery by packet. The other scans of
// packets and the tracing of routes ask what nothing else asks, and are
// offered nothing in their place.
func windowsInstead(named []string) string {
	var instead []string
	if slices.Contains(named, "-sS") {
		instead = append(instead, "scan by ordinary TCP connection (-sT), which finds the same open and closed ports")
	}
	if slices.ContainsFunc(named, func(option string) bool { return strings.HasPrefix(option, "-P") }) {
		instead = append(instead, "find hosts by connection and by datagram (-PS, -PU)")
	}
	if len(instead) == 0 {
		return ""
	}
	return " In their place you may " + strings.Join(instead, ", and ") + "."
}

// isOrAre returns the verb that agrees with a count of things named.
func isOrAre(count int) string {
	if count == 1 {
		return "is"
	}
	return "are"
}

// planWait sets the bounds of the adaptive wait for a port that were asked
// for, leaving the rest to the engine's defaults, and refuses bounds that
// contradict one another: the least wait may not be above the first, and
// neither above the ceiling.
func (p *Plan) planWait(o *Options) error {
	ceiling := p.Scan.ConnectTimeout
	first, least := o.InitialRTTTimeout, o.MinRTTTimeout
	switch {
	case first.Set && first.Value > ceiling:
		return usagef("--initial-rtt-timeout %s is above the longest wait for a port, %s; raise --timeout or lower it", first.Value, ceiling)
	case least.Set && least.Value > ceiling:
		return usagef("--min-rtt-timeout %s is above the longest wait for a port, %s; raise --timeout or lower it", least.Value, ceiling)
	case first.Set && least.Set && least.Value > first.Value:
		return usagef("--min-rtt-timeout %s is above --initial-rtt-timeout %s: the first wait cannot be shorter than the least", least.Value, first.Value)
	}
	p.Scan.InitialRTTTimeout, p.Scan.MinRTTTimeout = first.or(0), least.or(0)
	return nil
}

// planPace sets the rate and the floor the pacer may slow to. A floor
// above the template's rate raises the rate to it, which fixes the pace.
// The longest delay between two connections is a floor as well, written as
// a gap; it holds the pace up and never raises the rate.
func (p *Plan) planPace(o *Options, t Template) {
	rate, floor := o.Rate.or(t.Rate), o.MinRate.or(0)
	if floor > rate {
		p.Notef(rateRaisedNote, rate, t.Number, floor)
		rate = floor
	}
	if o.MaxScanDelay.Set {
		fromDelay := paceOf(o.MaxScanDelay.Value)
		if fromDelay > rate {
			p.Notef(scanDelayCappedNote, o.MaxScanDelay.Value, fromDelay, rate)
			fromDelay = rate
		}
		floor = max(floor, fromDelay)
	}
	p.Scan.Rate, p.Scan.MinRate = rate, floor
}

// paceOf returns the pace, in connections a second, at which two
// connections start a delay apart: the whole number at or above it, so
// that the gap is never longer than the delay.
func paceOf(delay time.Duration) int {
	pace := int((time.Second + delay - 1) / delay)
	return min(scan.MaxRate, max(1, pace))
}

// planIdentification sets whether services are identified and how far
// identification goes.
func (p *Plan) planIdentification(o *Options, t Template) {
	p.Depth = o.Depth.or(DepthStandard)
	if o.Everything && !o.Depth.Set {
		p.Depth = DepthFull
	}
	if o.DiscoveryOnly || o.LocalNetwork {
		if o.Identify.Set && o.Identify.Value || o.Depth.Set || o.Everything || o.NoCapabilityQuestions || o.ProbeFragilePorts {
			p.Notef(nothingToIdentifyNote, discoveryOnlyOption(o))
		}
		if o.VersionTrace {
			p.Notef(versionTraceIdleNote, discoveryOnlyOption(o))
		}
		return
	}
	p.VersionTrace = o.VersionTrace
	p.Scan.Identify = o.Identify.or(true)
	p.Scan.SkipCapabilityQuestions = o.NoCapabilityQuestions
	p.Scan.ProbeFragilePorts = o.ProbeFragilePorts
	if o.ProbeFragilePorts && !p.Scan.Identify {
		p.Notef(fragilePortsIdleNote)
	}
	if o.NoCapabilityQuestions && !p.Scan.Identify {
		p.Notef(capabilityQuestionsIdleNote)
	}
	if o.Everything {
		p.Notef(everythingNote)
	}
	budget := t.PortBudget
	switch p.Depth {
	case DepthLight:
		budget = min(budget, lightPortBudget)
	case DepthFull:
		budget = max(budget, fullPortBudget)
		p.Scan.Exhaustive = true
	}
	p.Scan.PortBudget = o.PortBudget.or(budget)
}

// discoveryOnlyOption names the option that made the run scan no port.
func discoveryOnlyOption(o *Options) string {
	if o.LocalNetwork {
		return "--local-network"
	}
	return "-sn"
}

// planMatching settles whether product identifiers and vulnerabilities are
// added to the results after the scan, and how many vulnerabilities one
// port lists at most. Matching is on unless --no-vuln was given or the scan
// identifies no service, in which case there is no product to look up.
func (p *Plan) planMatching(o *Options) {
	p.MatchVulnerabilities = p.Scan.Identify && !o.NoVuln
	p.VulnLimit = o.VulnLimit.or(output.DefaultVulnerabilityLimit)
	if o.NoVuln && !p.Scan.Identify {
		p.Notef(noVulnIdleNote)
	}
	if o.VulnLimit.Set && !p.MatchVulnerabilities {
		p.Notef(vulnLimitIdleNote)
	}
}

// planDiscovery sets host discovery: on unless skipped, on the ports asked
// for less the excluded ones, with every method by packet the operator
// named.
func (p *Plan) planDiscovery(o *Options) error {
	p.Scan.Discover = !o.SkipDiscovery
	p.Scan.DiscoveryOnly = o.DiscoveryOnly || o.LocalNetwork
	p.planLocal(o)
	if o.SkipDiscovery {
		if o.DiscoveryPorts.Set {
			p.Notef(discoveryPortsIdleNote)
		}
		if given := probeOptions(o); len(given) > 0 {
			p.Notef(probesIdleNote, strings.Join(given, ", "), hasOrHave(len(given)))
		}
		return nil
	}
	list := scan.DefaultDiscoveryPorts()
	if o.DiscoveryPorts.Set {
		var err error
		if list, err = ports.Parse(o.DiscoveryPorts.Value); err != nil {
			return err
		}
	}
	excluded, err := excludedPorts(o)
	if err != nil {
		return err
	}
	if list = ports.Exclude(sorted(list), excluded.For(ports.TCP)); len(list) == 0 {
		return usagef("every host discovery port is excluded by --exclude-ports; name others with --discovery-ports, or skip discovery with -Pn")
	}
	p.Scan.DiscoveryPorts = list
	p.DefaultDiscovery = !namesDiscoveryMethod(o) && !o.DiscoveryPorts.Set && !o.Unprivileged
	return p.planProbes(o)
}

// probeOptions lists the methods of host discovery by packet the operator
// named, as typed.
func probeOptions(o *Options) []string {
	var given []string
	for _, option := range []choice{
		{"-PA", o.ACKDiscovery.Set}, {"-PU", o.UDPDiscovery.Set}, {"-PY", o.SCTPDiscovery.Set},
		{"-PP", o.TimestampDiscovery}, {"-PM", o.MaskDiscovery},
	} {
		if option.given {
			given = append(given, option.name)
		}
	}
	return given
}

// planProbes sets the methods of host discovery by packet. Naming any of
// them, like naming a method of local network discovery, leaves out the
// attempts to the discovery ports unless -PS or --discovery-ports is named
// too. A run that scans UDP ports alone and names no method at all is given
// a UDP datagram among them, since a host that serves UDP behind a filter
// that drops TCP would otherwise look down.
//
// The ports --exclude-ports names for a method's transport are left out of
// its ports, its default port included, and a method left with none is
// refused; the datagram a UDP scan adds is not added when its port is
// excluded.
func (p *Plan) planProbes(o *Options) error {
	for _, named := range []struct {
		option    string
		given     setting[string]
		kind      scan.ProbeKind
		transport ports.Transport
	}{
		{"-PA", o.ACKDiscovery, scan.ProbeACK, ports.TCP},
		{"-PU", o.UDPDiscovery, scan.ProbeUDP, ports.UDP},
		{"-PY", o.SCTPDiscovery, scan.ProbeSCTP, ports.SCTP},
	} {
		if !named.given.Set {
			continue
		}
		probe := scan.Probe{Kind: named.kind}
		list := []int{scan.DefaultProbePort(named.kind)}
		if named.given.Value != "" {
			var err error
			if list, err = ports.Parse(named.given.Value); err != nil {
				return err
			}
			probe.Ports = list
		}
		kept := p.Scan.Excluded.Filter(named.transport, list)
		switch {
		case len(kept) == 0:
			return usagef("every port %s would be sent to is excluded by --exclude-ports; name others after %s, or leave it out", named.option, named.option)
		case len(kept) < len(list):
			probe.Ports = kept
		}
		p.Scan.Probes = append(p.Scan.Probes, probe)
	}
	var ipv4Only []string
	if o.TimestampDiscovery {
		p.Scan.Probes = append(p.Scan.Probes, scan.Probe{Kind: scan.ProbeTimestamp})
		ipv4Only = append(ipv4Only, "-PP")
	}
	if o.MaskDiscovery {
		p.Scan.Probes = append(p.Scan.Probes, scan.Probe{Kind: scan.ProbeMask})
		ipv4Only = append(ipv4Only, "-PM")
	}
	if len(ipv4Only) > 0 && slices.ContainsFunc(p.Targets, func(t targets.Target) bool { return !t.Addr.Unmap().Is4() }) {
		p.Notef(ipv4OnlyProbesNote, strings.Join(ipv4Only, " and "), map[bool]string{true: "asks", false: "ask"}[len(ipv4Only) == 1])
	}
	if len(p.Scan.Probes) > 0 && !o.ConnectionDiscovery {
		p.Scan.SkipPortDiscovery = true
	}
	if namesDiscoveryMethod(o) || p.Scan.DiscoveryOnly || !o.UDP || scansTCP(o) || o.SCTP || o.Protocols ||
		p.Scan.Excluded.Has(ports.UDP, scan.DefaultProbePort(scan.ProbeUDP)) {
		return nil
	}
	p.Scan.Probes = append(p.Scan.Probes, scan.Probe{Kind: scan.ProbeUDP})
	p.Notef(udpDiscoveryAddedNote)
	return nil
}

// namesDiscoveryMethod reports whether the operator named any method of
// host discovery.
func namesDiscoveryMethod(o *Options) bool {
	return o.ConnectionDiscovery || namesLocalMethod(o) || len(probeOptions(o)) > 0
}

// planConcurrency sizes the number of connection attempts in flight: what
// the operator asked for, else the template's, else enough to keep the
// rate up against ports that never answer; never more than this machine's
// limit on open files leaves room for.
func (p *Plan) planConcurrency(o *Options, t Template, env Env) {
	want := t.Concurrency
	if want == 0 {
		want = scan.AutoConcurrency(p.Scan.Rate, p.Scan.ConnectTimeout)
	}
	want = max(o.Concurrency.or(want), o.MinConcurrency.or(0))
	room := env.socketBudget()
	if p.Scan.Identify {
		room -= p.Scan.IdentifyConcurrency
	}
	room = max(room, 1)
	if want > room {
		p.Notef(concurrencyLimitedNote, room, want, env.socketBudget())
		want = room
	}
	p.Scan.Concurrency = want
}
