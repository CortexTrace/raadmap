package cli

import (
	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/ports"
	"github.com/cortextrace/raadmap/internal/scan"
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
		LogLevel:            o.Verbosity,
	}
	if o.UserAgent.Set {
		p.Scan.UserAgent = o.UserAgent.Value
	}
	p.planPace(o, t)
	p.planIdentification(o, t)
	if err := p.planDiscovery(o); err != nil {
		return err
	}
	p.planConcurrency(o, t, env)
	return nil
}

// planPace sets the rate and the floor the pacer may slow to. A floor
// above the template's rate raises the rate to it, which fixes the pace.
func (p *Plan) planPace(o *Options, t Template) {
	rate, floor := o.Rate.or(t.Rate), o.MinRate.or(0)
	if floor > rate {
		p.Notef(rateRaisedNote, rate, t.Number, floor)
		rate = floor
	}
	p.Scan.Rate, p.Scan.MinRate = rate, floor
}

// planIdentification sets whether services are identified and how far
// identification goes.
func (p *Plan) planIdentification(o *Options, t Template) {
	p.Depth = o.Depth.or(DepthStandard)
	if o.Everything && !o.Depth.Set {
		p.Depth = DepthFull
	}
	if o.DiscoveryOnly || o.LocalNetwork {
		if o.Identify.Set && o.Identify.Value || o.Depth.Set || o.Everything || o.NoCapabilityQuestions {
			p.Notef(nothingToIdentifyNote, discoveryOnlyOption(o))
		}
		return
	}
	p.Scan.Identify = o.Identify.or(true)
	p.Scan.SkipCapabilityQuestions = o.NoCapabilityQuestions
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
// for less the excluded ones.
func (p *Plan) planDiscovery(o *Options) error {
	p.Scan.Discover = !o.SkipDiscovery
	p.Scan.DiscoveryOnly = o.DiscoveryOnly || o.LocalNetwork
	p.planLocal(o)
	if o.SkipDiscovery {
		if o.DiscoveryPorts.Set {
			p.Notef(discoveryPortsIdleNote)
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
	if list = ports.Exclude(sorted(list), excluded); len(list) == 0 {
		return usagef("every host discovery port is excluded by --exclude-ports; name others with --discovery-ports, or skip discovery with -Pn")
	}
	p.Scan.DiscoveryPorts = list
	return nil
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
