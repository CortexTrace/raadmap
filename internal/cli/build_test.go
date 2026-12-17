package cli

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/internal/discover"
	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/ports"
	"github.com/cortextrace/raadmap/internal/scan"
)

// testBudget is a socket budget roomy enough that it shapes nothing.
const testBudget = 100000

// fakeResolver resolves the one name the tests use.
type fakeResolver struct{}

func (fakeResolver) LookupNetIP(_ context.Context, network, host string) ([]netip.Addr, error) {
	if host != "localhost" {
		return nil, errors.New("no such host")
	}
	v4, v6 := netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")
	switch network {
	case "ip4":
		return []netip.Addr{v4}, nil
	case "ip6":
		return []netip.Addr{v6}, nil
	}
	return []netip.Addr{v4, v6}, nil
}

// testNetworks is the machine every test plans on: a loopback interface, a
// wireless network of private addresses with IPv6, and a wired network of
// public addresses. No test reads the real machine's interfaces.
func testNetworks() ([]discover.Network, error) {
	return []discover.Network{
		{Interface: "lo0", Prefix: netip.MustParsePrefix("127.0.0.0/8"), Local: netip.MustParseAddr("127.0.0.1"), Loopback: true},
		{Interface: "en0", Prefix: netip.MustParsePrefix("192.168.1.0/29"), Local: netip.MustParseAddr("192.168.1.2")},
		{Interface: "en0", Prefix: netip.MustParsePrefix("fe80::/64"), Local: netip.MustParseAddr("fe80::2%en0")},
		{Interface: "en1", Prefix: netip.MustParsePrefix("203.0.113.0/28"), Local: netip.MustParseAddr("203.0.113.9")},
	}, nil
}

// testEnv is a machine with the given list files and standard input.
func testEnv(files map[string]string, stdin string) Env {
	return Env{
		Stdin:        strings.NewReader(stdin),
		Resolver:     fakeResolver{},
		SocketBudget: testBudget,
		Networks:     testNetworks,
		Open: func(path string) (io.ReadCloser, error) {
			text, ok := files[path]
			if !ok {
				return nil, errors.New("open " + path + ": no such file")
			}
			return io.NopCloser(strings.NewReader(text)), nil
		},
	}
}

// build parses and builds a command line that is expected to be accepted.
func build(t *testing.T, env Env, args ...string) *Plan {
	t.Helper()
	p, err := Build(context.Background(), mustParse(t, args...), env)
	if err != nil {
		t.Fatalf("Build(%q): %v", args, err)
	}
	return p
}

// buildError parses and builds a command line that is expected to fail at
// Build, and returns the error.
func buildError(t *testing.T, env Env, args ...string) error {
	t.Helper()
	_, err := Build(context.Background(), mustParse(t, args...), env)
	if err == nil {
		t.Fatalf("Build(%q) should fail", args)
	}
	return err
}

// addresses lists a plan's target addresses.
func addresses(p *Plan) []string {
	out := make([]string, len(p.Targets))
	for i, t := range p.Targets {
		out[i] = t.Addr.String()
	}
	return out
}

func TestDefaultsAreTheNormalTemplate(t *testing.T) {
	p := build(t, testEnv(nil, ""), "127.0.0.1")
	cfg := p.Scan
	switch {
	case p.Template.Number != DefaultTemplate:
		t.Errorf("template = %d", p.Template.Number)
	case cfg.Rate != scan.DefaultRate, cfg.MinRate != 0, cfg.ConnectTimeout != scan.DefaultConnectTimeout:
		t.Errorf("pace = %d, %d, %v; the default rate must stay the gentle %d", cfg.Rate, cfg.MinRate, cfg.ConnectTimeout, scan.DefaultRate)
	case cfg.Concurrency != scan.AutoConcurrency(cfg.Rate, cfg.ConnectTimeout):
		t.Errorf("concurrency = %d", cfg.Concurrency)
	case !cfg.Identify, cfg.Exhaustive, cfg.PortBudget != scan.DefaultPortBudget:
		t.Errorf("identification = %v, %v, %v", cfg.Identify, cfg.Exhaustive, cfg.PortBudget)
	case !cfg.Discover, cfg.DiscoveryOnly, !slices.Equal(cfg.DiscoveryPorts, scan.DefaultDiscoveryPorts()):
		t.Errorf("discovery = %v, %v, %v", cfg.Discover, cfg.DiscoveryOnly, cfg.DiscoveryPorts)
	case cfg.MaxRetries != 1, cfg.HostTimeout != 0, cfg.Reverse != scan.ReverseUp:
		t.Errorf("retries, host limit, reverse = %d, %v, %v", cfg.MaxRetries, cfg.HostTimeout, cfg.Reverse)
	case cfg.ReportClosed, cfg.ReportFiltered, cfg.LogLevel != 0:
		t.Errorf("reporting = %v, %v, %d", cfg.ReportClosed, cfg.ReportFiltered, cfg.LogLevel)
	}
	if !slices.Equal(p.Ports, ports.Top1000()) {
		t.Errorf("default ports = %d of them, want the 1000 most common", len(p.Ports))
	}
	if want := []Output{{output.FormatText, StdoutPath}}; !slices.Equal(p.Outputs, want) {
		t.Errorf("default outputs = %+v, want the readable report on standard output", p.Outputs)
	}
	if want := (output.TextOptions{MaxSilentHosts: output.DefaultMaxSilentHosts}); p.Text != want {
		t.Errorf("default text options = %+v, want the standard report", p.Text)
	}
	if !p.MatchVulnerabilities || p.Scan.SkipCapabilityQuestions {
		t.Errorf("matching = %v, capability questions skipped = %v; both features are on by default", p.MatchVulnerabilities, p.Scan.SkipCapabilityQuestions)
	}
	if len(p.Notes) != 0 {
		t.Errorf("a plain scan needs no notes, got %q", p.Notes)
	}
}

func TestEveryTemplateSetsEveryKnob(t *testing.T) {
	for _, tpl := range Templates() {
		p := build(t, testEnv(nil, ""), "-T", tpl.Name, "127.0.0.1")
		cfg := p.Scan
		wantConcurrency := tpl.Concurrency
		if wantConcurrency == 0 {
			wantConcurrency = scan.AutoConcurrency(tpl.Rate, tpl.ConnectTimeout)
		}
		got := Template{
			Number: p.Template.Number, Name: tpl.Name, Alias: tpl.Alias, Summary: tpl.Summary,
			Rate: cfg.Rate, Concurrency: tpl.Concurrency, IdentifyConcurrency: cfg.IdentifyConcurrency,
			ConnectTimeout: cfg.ConnectTimeout, MaxRetries: cfg.MaxRetries, RetrySample: cfg.RetrySample,
			ProbeTimeout: cfg.ProbeTimeout, GreetingWait: cfg.GreetingWait, PortBudget: cfg.PortBudget,
		}
		if got != tpl {
			t.Errorf("-T%d configured %+v, want %+v", tpl.Number, got, tpl)
		}
		if cfg.Concurrency != wantConcurrency {
			t.Errorf("-T%d concurrency = %d, want %d", tpl.Number, cfg.Concurrency, wantConcurrency)
		}
		if err := validate(cfg); err != nil {
			t.Errorf("-T%d gives a configuration the engine refuses: %v", tpl.Number, err)
		}
	}
}

// validate checks a planned configuration as the engine will, standing in
// for the database the caller loads.
func validate(cfg scan.Config) error {
	cfg.Identify = false
	return cfg.Validate()
}

func TestOptionsOverrideTheirPartOfTheTemplate(t *testing.T) {
	p := build(t, testEnv(nil, ""), "-T4", "--rate", "300", "--max-retries", "5", "--timeout", "4s", "--port-budget", "0", "127.0.0.1")
	cfg := p.Scan
	if cfg.Rate != 300 || cfg.MaxRetries != 5 || cfg.ConnectTimeout != 4*time.Second || cfg.PortBudget != 0 {
		t.Errorf("overrides not applied: %+v", cfg)
	}
	if cfg.ProbeTimeout != Templates()[4].ProbeTimeout || cfg.RetrySample != Templates()[4].RetrySample {
		t.Errorf("the rest of the template was lost: %+v", cfg)
	}
	if want := scan.AutoConcurrency(300, 4*time.Second); cfg.Concurrency != want {
		t.Errorf("concurrency = %d, want %d: sized from the rate and timeout in force", cfg.Concurrency, want)
	}
}

func TestMinRateRaisesTheTemplateRateWithANote(t *testing.T) {
	p := build(t, testEnv(nil, ""), "--min-rate", "400", "127.0.0.1")
	if p.Scan.Rate != 400 || p.Scan.MinRate != 400 {
		t.Errorf("rate, floor = %d, %d, want both 400", p.Scan.Rate, p.Scan.MinRate)
	}
	if len(p.Notes) != 1 || !strings.Contains(p.Notes[0], "400") {
		t.Errorf("notes = %q, want one that says the rate was raised", p.Notes)
	}
	err := buildError(t, testEnv(nil, ""), "--min-rate", "400", "--rate", "50", "127.0.0.1")
	var usage *UsageError
	if !errors.As(err, &usage) {
		t.Errorf("a floor above an explicit rate gave %v, want a usage error", err)
	}
}

func TestConcurrencyIsBoundedByTheSocketBudget(t *testing.T) {
	env := testEnv(nil, "")
	env.SocketBudget = 300
	p := build(t, env, "-T5", "127.0.0.1")
	want := 300 - Templates()[5].IdentifyConcurrency
	if p.Scan.Concurrency != want {
		t.Errorf("concurrency = %d, want %d: the budget less the identifications", p.Scan.Concurrency, want)
	}
	if len(p.Notes) != 1 || !strings.Contains(p.Notes[0], "ulimit") {
		t.Errorf("notes = %q, want one that says the limit on open files held the scan back", p.Notes)
	}
	p = build(t, env, "--concurrency", "20", "--min-parallelism", "64", "127.0.0.1")
	if p.Scan.Concurrency != 64 || len(p.Notes) != 0 {
		t.Errorf("concurrency = %d with notes %q, want the minimum 64 and no note", p.Scan.Concurrency, p.Notes)
	}
	p = build(t, env, "--min-hostgroup", "1000", "127.0.0.1")
	if p.Scan.HostGroup != 1000 {
		t.Errorf("host group = %d, want the minimum 1000", p.Scan.HostGroup)
	}
}

func TestDepths(t *testing.T) {
	env := testEnv(nil, "")
	light := build(t, env, "--version-light", "127.0.0.1")
	if light.Depth != DepthLight || light.Scan.PortBudget != lightPortBudget || light.Scan.Exhaustive {
		t.Errorf("light = %v, %v, %v", light.Depth, light.Scan.PortBudget, light.Scan.Exhaustive)
	}
	full := build(t, env, "--version-all", "-T5", "127.0.0.1")
	if full.Depth != DepthFull || full.Scan.PortBudget != fullPortBudget || !full.Scan.Exhaustive {
		t.Errorf("full = %v, %v, %v", full.Depth, full.Scan.PortBudget, full.Scan.Exhaustive)
	}
	everything := build(t, env, "-A", "127.0.0.1")
	if everything.Depth != DepthFull || !everything.Scan.Exhaustive || !everything.Text.Reasons {
		t.Errorf("-A = %v, %v, %v", everything.Depth, everything.Scan.Exhaustive, everything.Text.Reasons)
	}
	if len(everything.Notes) != 1 || !strings.Contains(everything.Notes[0], "does not bring") {
		t.Errorf("-A notes = %q, want one that says what -A does not bring here", everything.Notes)
	}
	chosen := build(t, env, "-A", "--depth", "light", "--port-budget", "9s", "127.0.0.1")
	if chosen.Depth != DepthLight || chosen.Scan.PortBudget != 9*time.Second {
		t.Errorf("an explicit depth and budget must win over -A: %v, %v", chosen.Depth, chosen.Scan.PortBudget)
	}
	off := build(t, env, "--identify=false", "127.0.0.1")
	if off.Scan.Identify {
		t.Error("identification stayed on")
	}
}

func TestPortChoices(t *testing.T) {
	env := testEnv(nil, "")
	if p := build(t, env, "-F", "127.0.0.1"); !slices.Equal(p.Ports, ports.Top100()) {
		t.Errorf("-F gave %d ports", len(p.Ports))
	}
	if p := build(t, env, "--top-ports", "10", "127.0.0.1"); !slices.Equal(p.Ports, ports.Top(10)) {
		t.Errorf("--top-ports 10 gave %v", p.Ports)
	}
	if p := build(t, env, "-p-", "127.0.0.1"); len(p.Ports) != ports.MaxPort {
		t.Errorf("-p- gave %d ports, want every port", len(p.Ports))
	}
	p := build(t, env, "-p", "20-25,80,443", "--exclude-ports", "22-23,443", "127.0.0.1")
	if !slices.Equal(p.Ports, []int{20, 21, 24, 25, 80}) {
		t.Errorf("ports after exclusion = %v", p.Ports)
	}
	if !slices.Equal(p.Scan.DiscoveryPorts, []int{80, 445}) {
		t.Errorf("discovery ports = %v; an excluded port must never be connected to, by discovery either", p.Scan.DiscoveryPorts)
	}
	buildError(t, env, "-p", "22", "--exclude-ports", "1-100", "127.0.0.1")
	buildError(t, env, "--exclude-ports", "22,80,443,445", "127.0.0.1")
	if p := build(t, env, "--exclude-ports", "22,80,443,445", "-Pn", "127.0.0.1"); p.Scan.Discover {
		t.Error("-Pn did not switch discovery off")
	}
}

func TestDiscoveryChoices(t *testing.T) {
	env := testEnv(nil, "")
	only := build(t, env, "-sn", "-PS8443,22", "127.0.0.1")
	if !only.Scan.DiscoveryOnly || len(only.Ports) != 0 || only.Scan.Identify || !slices.Equal(only.Scan.DiscoveryPorts, []int{22, 8443}) {
		t.Errorf("-sn plan = %+v with ports %v", only.Scan, only.Ports)
	}
	noted := build(t, env, "-sn", "-sV", "127.0.0.1")
	if len(noted.Notes) != 1 || !strings.Contains(noted.Notes[0], "-sn") {
		t.Errorf("notes = %q, want one saying identification has nothing to work on", noted.Notes)
	}
	skipped := build(t, env, "-Pn", "--discovery-ports", "22", "127.0.0.1")
	if skipped.Scan.Discover || len(skipped.Notes) != 1 {
		t.Errorf("-Pn with discovery ports: discover %v, notes %q", skipped.Scan.Discover, skipped.Notes)
	}
	for mode, args := range map[scan.ReverseMode][]string{scan.ReverseOff: {"-n"}, scan.ReverseAll: {"-R"}, scan.ReverseUp: {}} {
		if p := build(t, env, append(args, "127.0.0.1")...); p.Scan.Reverse != mode {
			t.Errorf("%v gave reverse mode %v, want %v", args, p.Scan.Reverse, mode)
		}
	}
}

func TestConflictsAreUsageErrors(t *testing.T) {
	env := testEnv(nil, "")
	cases := [][]string{
		{"-p", "80", "-F"}, {"--top-ports", "10", "-p", "80"}, {"-4", "-6"}, {"-Pn", "-sn"}, {"-sn", "-p", "80"},
		{"--open", "--show-closed"}, {"--open", "--show-all"}, {"-q", "-v"}, {"-q", "--stats-every", "1s"},
		{"--identify=false", "--version-all"}, {"--identify=false", "-A"},
		{"-oX", "-", "-oG", "-"}, {"-oX", "same", "-oG", "./same"}, {"-iL", "-", "--exclude-file", "-"},
	}
	for _, args := range cases {
		err := buildError(t, env, append(args, "127.0.0.1")...)
		var usage *UsageError
		if !errors.As(err, &usage) {
			t.Errorf("%q gave %v, want a usage error", args, err)
		}
	}
	if msg := buildError(t, env, "-Pn", "-sn", "127.0.0.1").Error(); !strings.Contains(msg, "-Pn") || !strings.Contains(msg, "-sn") {
		t.Errorf("the message must name both options: %q", msg)
	}
}

func TestTargetsFromFilesArgumentsAndStandardInput(t *testing.T) {
	env := testEnv(map[string]string{
		"hosts.txt": "# the lab\n127.0.0.2 127.0.0.3\nlocalhost\n",
		"skip.txt":  "127.0.0.3\n",
	}, "127.0.0.8/31\n")
	p := build(t, env, "127.0.0.1", "-iL", "hosts.txt", "-iL", "-", "--exclude", "127.0.0.9", "--excludefile", "skip.txt", "-4")
	want := []string{"127.0.0.1", "127.0.0.2", "127.0.0.8"}
	if !slices.Equal(addresses(p), want) {
		t.Errorf("targets = %v, want %v", addresses(p), want)
	}
	if p.Excluded != 2 {
		t.Errorf("excluded = %d, want 2", p.Excluded)
	}
	six := build(t, env, "-6", "localhost")
	if !slices.Equal(addresses(six), []string{"::1"}) {
		t.Errorf("-6 localhost = %v", addresses(six))
	}
	for _, args := range [][]string{
		{}, {"-iL", "missing.txt"}, {"--exclude", "nosuchhost.invalid", "127.0.0.1"}, {"-6", "127.0.0.1"},
		{"--max-targets", "2", "127.0.0.0/24"}, {"--exclude", "127.0.0.0/8", "127.0.0.1"}, {"nosuchhost.invalid"},
	} {
		buildError(t, env, args...)
	}
	var usage *UsageError
	if err := buildError(t, env); !errors.As(err, &usage) || !strings.Contains(usage.Msg, "no targets") {
		t.Errorf("no targets gave %v, want a usage error that says so", err)
	}
}

func TestListOnlyNeedsNothingButTargets(t *testing.T) {
	p := build(t, testEnv(nil, ""), "-sL", "127.0.0.0/30", "-p", "80")
	if !p.ListOnly || len(p.Targets) != 4 || len(p.Ports) != 0 || len(p.Outputs) != 0 {
		t.Errorf("plan = %+v", p)
	}
}

func TestScreenSettingsReachThePlan(t *testing.T) {
	p := build(t, testEnv(nil, ""), "-vv", "--reason", "--stats-every", "2s", "--show-all", "--db", "fp", "--user-agent", "lab", "127.0.0.1")
	if p.Verbosity != 2 || p.Scan.LogLevel != scan.LogDetail || p.StatsEvery != 2*time.Second {
		t.Errorf("screen settings = %+v", p)
	}
	if want := (output.TextOptions{Reasons: true, Detail: output.DetailFull, MaxSilentHosts: output.DefaultMaxSilentHosts}); p.Text != want {
		t.Errorf("text options = %+v, want %+v: reasons from --reason, full detail from -v, silent hosts at the default", p.Text, want)
	}
	if !p.Scan.ReportClosed || !p.Scan.ReportFiltered || p.DBDir != "fp" || p.Scan.UserAgent != "lab" {
		t.Errorf("scan settings = %+v", p.Scan)
	}
}

// TestUDPScanIsAccepted checks the spellings of the UDP scan and what each
// combination with the TCP scan plans: UDP alone scans no TCP port, the two
// together scan both, and a scan with neither named scans TCP ports as it
// always has.
func TestUDPScanIsAccepted(t *testing.T) {
	cases := []struct {
		args     []string
		tcp, udp int
	}{
		{[]string{"127.0.0.1"}, 1000, 0},
		{[]string{"-sT", "127.0.0.1"}, 1000, 0},
		{[]string{"-sU", "127.0.0.1"}, 0, ports.DefaultUDPCount},
		{[]string{"--udp", "127.0.0.1"}, 0, ports.DefaultUDPCount},
		{[]string{"-sU", "-sT", "127.0.0.1"}, 1000, ports.DefaultUDPCount},
		{[]string{"-sUT", "127.0.0.1"}, 1000, ports.DefaultUDPCount},
		{[]string{"-sUV", "-p", "53,161", "127.0.0.1"}, 0, 2},
		{[]string{"-sU", "-sT", "-p", "53", "127.0.0.1"}, 1, 1},
		{[]string{"-sU", "-sT", "-p", "U:53,161,T:22", "127.0.0.1"}, 1, 2},
		{[]string{"-sU", "-p", "U:53", "127.0.0.1"}, 0, 1},
		{[]string{"-sU", "-F", "127.0.0.1"}, 0, 100},
		{[]string{"-sU", "-sT", "--top-ports", "10", "127.0.0.1"}, 10, 10},
		{[]string{"-sU", "-sT", "-p", "53,80", "--exclude-ports", "U:53", "127.0.0.1"}, 2, 1},
		{[]string{"-sU", "-sT", "-p", "53,80", "--exclude-ports", "53", "127.0.0.1"}, 1, 1},
	}
	for _, c := range cases {
		p := build(t, testEnv(nil, ""), c.args...)
		if len(p.Ports) != c.tcp || len(p.UDPPorts) != c.udp {
			t.Errorf("%v: %d TCP and %d UDP port(s), want %d and %d", c.args, len(p.Ports), len(p.UDPPorts), c.tcp, c.udp)
		}
	}
	if p := build(t, testEnv(nil, ""), "-sU", "127.0.0.1"); !slices.Equal(p.UDPPorts, ports.TopUDP(ports.DefaultUDPCount)) {
		t.Error("a UDP scan with no port named does not scan RaadMap's hundred most common UDP ports")
	}
	if p := build(t, testEnv(nil, ""), "-sU", "--open", "127.0.0.1"); !p.Scan.OpenOnly {
		t.Error("--open did not reach the scan, which would list silent UDP ports all the same")
	}
	if p := build(t, testEnv(nil, ""), "-sU", "127.0.0.1"); p.Scan.OpenOnly {
		t.Error("a scan not given --open leaves out the silent UDP ports worth listing")
	}
}

// TestAPortOfATransportNotScannedIsRefused checks that a port marked for a
// transport the run does not scan stops the run with a message that names
// the item and the option that would scan it. Neither scanning it unasked
// nor dropping it silently would do.
func TestAPortOfATransportNotScannedIsRefused(t *testing.T) {
	cases := []struct {
		args []string
		want []string
	}{
		{[]string{"-p", "U:53", "127.0.0.1"}, []string{`"U:53"`, "-sU"}},
		{[]string{"-p", "22,U:53", "127.0.0.1"}, []string{`"U:53"`, "-sU"}},
		{[]string{"-sU", "-p", "T:22,U:53", "127.0.0.1"}, []string{`"T:22"`, "-sT"}},
		{[]string{"-sU", "-sn", "127.0.0.1"}, []string{"-sn", "-sU", "scans no port"}},
		{[]string{"-sU", "--local-network"}, []string{"--local-network", "-sU"}},
		{[]string{"-sU", "-p", "53", "--exclude-ports", "53", "127.0.0.1"}, []string{"--exclude-ports leaves no port"}},
	}
	for _, c := range cases {
		o, err := Parse(c.args)
		if err == nil {
			_, err = Build(context.Background(), o, testEnv(nil, ""))
		}
		var usage *UsageError
		if !errors.As(err, &usage) {
			t.Errorf("%v gave %v, want a usage error", c.args, err)
			continue
		}
		for _, word := range c.want {
			if !strings.Contains(usage.Msg, word) {
				t.Errorf("%v was refused with %q, which does not say %q", c.args, usage.Msg, word)
			}
		}
	}
}

// TestTheSCTPCookieScanStaysRefused checks that the SCTP INIT scan and the
// mark for SCTP ports are accepted, while the other SCTP scan (-sZ), which
// RaadMap does not do, is still refused with a reason that names SCTP.
func TestTheSCTPCookieScanStaysRefused(t *testing.T) {
	if _, err := Parse([]string{"-sZ"}); err == nil || !strings.Contains(err.Error(), "SCTP") {
		t.Errorf("-sZ gave %v, want a refusal that names SCTP", err)
	}
	for _, args := range [][]string{{"-sY", "127.0.0.1"}, {"-sY", "-p", "S:9", "127.0.0.1"}, {"-sU", "-sY", "-p", "U:53,S:9", "127.0.0.1"}} {
		o, err := Parse(args)
		if err == nil {
			_, err = Build(context.Background(), o, testEnv(nil, ""))
		}
		if err != nil {
			t.Errorf("%v: %v, want it accepted", args, err)
		}
	}
}
