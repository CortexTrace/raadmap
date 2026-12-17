package cli

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/internal/dnsclient/dnstest"
	"github.com/cortextrace/raadmap/internal/scan"
)

// This file holds the options that need no hand-made packet to what each
// asks for: a choice of DNS servers, a wait that adapts to each host, a
// ceiling on how far the pace may be slowed, continuing a scan, adding to
// results files, a stylesheet for the XML report, the trace of
// identification, the list of interfaces, and the option that states that
// no key is read.

// usageOf parses and builds a command line and returns the usage error it
// must be refused with.
func usageOf(t *testing.T, args ...string) string {
	t.Helper()
	opts, err := Parse(args)
	if err == nil {
		_, err = Build(context.Background(), opts, testEnv(nil, ""))
	}
	var usage *UsageError
	if !errors.As(err, &usage) {
		t.Fatalf("%q: got %v, want a usage error", args, err)
	}
	return usage.Msg
}

func TestDNSServersAreAskedInPlaceOfTheSystemsResolver(t *testing.T) {
	server, err := dnstest.Start(dnstest.Zone{Addresses: map[string][]netip.Addr{
		"web.lab.test.": {netip.MustParseAddr("127.0.0.2")},
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	// No resolver of the test's own: the plan must ask the server named.
	env := Env{SocketBudget: testBudget, Networks: testNetworks, DNSPort: server.Addr().Port()}
	p := build(t, env, "--dns-servers", "127.0.0.1", "-4", "web.lab.test")
	if got := addresses(p); !slices.Equal(got, []string{"127.0.0.2"}) {
		t.Errorf("targets = %v, want the address the named server gave", got)
	}
	if !slices.Contains(server.Asked(), "web.lab.test. TypeA") {
		t.Errorf("the named server was asked %v, not for the target", server.Asked())
	}
	if p.DNS == nil || p.Scan.Resolver == nil {
		t.Error("the plan does not hand the named servers to the reverse lookups of the scan")
	}
	if _, err := Build(context.Background(), mustParse(t, "--dns-servers", "127.0.0.1", "nowhere.lab.test"), env); err == nil {
		t.Error("a name the named server does not know was resolved all the same")
	}
}

func TestDNSServersMustBeAddresses(t *testing.T) {
	opts := mustParse(t, "--dns-servers", "127.0.0.1,::1", "127.0.0.1")
	if want := []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")}; !slices.Equal(opts.DNSServers, want) {
		t.Errorf("servers = %v, want %v", opts.DNSServers, want)
	}
	for _, list := range []string{"dns.example.test", "127.0.0.1,resolver", "127.0.0.1:53", ","} {
		if msg := usageOf(t, "--dns-servers", list, "127.0.0.1"); !strings.Contains(msg, "--dns-servers") {
			t.Errorf("--dns-servers %s: refused with %q, which does not name the option", list, msg)
		}
	}
	if msg := usageOf(t, "--dns-servers", "resolver.example.test", "127.0.0.1"); !strings.Contains(msg, "is not an IP address") {
		t.Errorf("a server given by name was refused with %q", msg)
	}
	if msg := usageOf(t, "--system-dns", "--dns-servers", "127.0.0.1", "127.0.0.1"); !strings.Contains(msg, "cannot be combined") {
		t.Errorf("--system-dns with --dns-servers: %q", msg)
	}
	if p := build(t, testEnv(nil, ""), "--system-dns", "127.0.0.1"); p.DNS != nil {
		t.Error("--system-dns planned a resolver of its own")
	}
}

func TestTheBoundsOfTheWaitForAPortReachThePlan(t *testing.T) {
	env := testEnv(nil, "")
	if p := build(t, env, "127.0.0.1"); p.Scan.InitialRTTTimeout != 0 || p.Scan.MinRTTTimeout != 0 {
		t.Errorf("a plain scan sets bounds of its own rather than leaving the engine's defaults: %+v", p.Scan)
	}
	p := build(t, env, "--initial-rtt-timeout", "500ms", "--min-rtt-timeout", "50ms", "--timeout", "3s", "127.0.0.1")
	if p.Scan.InitialRTTTimeout != 500*time.Millisecond || p.Scan.MinRTTTimeout != 50*time.Millisecond || p.Scan.ConnectTimeout != 3*time.Second {
		t.Errorf("first %s, least %s, ceiling %s", p.Scan.InitialRTTTimeout, p.Scan.MinRTTTimeout, p.Scan.ConnectTimeout)
	}
	if err := p.Scan.Validate(); err == nil || !strings.Contains(err.Error(), "database") {
		// Only the database is missing from a plan; the waits are sound.
		t.Errorf("the engine refuses the planned waits: %v", err)
	}
	// The older spelling of the ceiling still sets it.
	if p := build(t, env, "--max-rtt-timeout", "900ms", "--min-rtt-timeout", "100ms", "127.0.0.1"); p.Scan.ConnectTimeout != 900*time.Millisecond {
		t.Errorf("--max-rtt-timeout set the ceiling to %s", p.Scan.ConnectTimeout)
	}
	for _, args := range [][]string{
		{"--initial-rtt-timeout", "5s", "127.0.0.1"},
		{"--min-rtt-timeout", "5s", "127.0.0.1"},
		{"--initial-rtt-timeout", "100ms", "--min-rtt-timeout", "200ms", "127.0.0.1"},
		{"--min-rtt-timeout", "0", "127.0.0.1"},
	} {
		usageOf(t, args...)
	}
}

func TestMaxScanDelayIsAFloorUnderThePace(t *testing.T) {
	env := testEnv(nil, "")
	p := build(t, env, "--max-scan-delay", "100ms", "127.0.0.1")
	if p.Scan.MinRate != 10 || p.Scan.Rate != scan.DefaultRate {
		t.Errorf("--max-scan-delay 100ms: floor %d, rate %d; want 10 and the default rate", p.Scan.MinRate, p.Scan.Rate)
	}
	// A gap that does not divide a second is never exceeded: 300ms is at
	// least 4 a second.
	if p := build(t, env, "--max-scan-delay", "300ms", "127.0.0.1"); p.Scan.MinRate != 4 {
		t.Errorf("--max-scan-delay 300ms: floor %d, want 4", p.Scan.MinRate)
	}
	// The higher of the two floors holds.
	if p := build(t, env, "--max-scan-delay", "100ms", "--min-rate", "50", "127.0.0.1"); p.Scan.MinRate != 50 {
		t.Errorf("with --min-rate 50: floor %d, want 50", p.Scan.MinRate)
	}
	// It never makes a scan faster than its rate.
	p = build(t, env, "-T0", "--max-scan-delay", "10ms", "127.0.0.1")
	if p.Scan.Rate != 1 || p.Scan.MinRate != 1 {
		t.Errorf("-T0 --max-scan-delay 10ms: rate %d, floor %d; want 1 and 1", p.Scan.Rate, p.Scan.MinRate)
	}
	if !slices.ContainsFunc(p.Notes, func(n string) bool { return strings.Contains(n, "--max-scan-delay") }) {
		t.Errorf("no note says the delay was above the rate: %q", p.Notes)
	}
	usageOf(t, "--max-scan-delay", "2s", "127.0.0.1")
	usageOf(t, "--max-scan-delay", "0", "127.0.0.1")
}

func TestResumeKeepsTheRestOfTheCommandLine(t *testing.T) {
	cases := []struct {
		args []string
		rest []string
	}{
		{[]string{"--resume", "scan.jsonl"}, nil},
		{[]string{"--resume=scan.jsonl", "-v"}, []string{"-v"}},
		{[]string{"-p", "22", "-resume", "scan.jsonl", "127.0.0.1"}, []string{"-p", "22", "127.0.0.1"}},
		{[]string{"--resume", "scan.jsonl", "--", "127.0.0.1"}, []string{"--", "127.0.0.1"}},
	}
	for _, c := range cases {
		opts := mustParse(t, c.args...)
		if opts.Resume != "scan.jsonl" || !slices.Equal(opts.Rest, c.rest) {
			t.Errorf("%q: resume %q, rest %q; want scan.jsonl and %q", c.args, opts.Resume, opts.Rest, c.rest)
		}
	}
	if opts := mustParse(t, "-p", "22", "127.0.0.1"); !slices.Equal(opts.Rest, []string{"-p", "22", "127.0.0.1"}) {
		t.Errorf("a command line without --resume: rest %q", opts.Rest)
	}
	usageOf(t, "--resume", "a.jsonl", "--resume", "b.jsonl")
	usageOf(t, "--resume", "-")
}

func TestOutputOptionsReachThePlan(t *testing.T) {
	env := testEnv(nil, "")
	p := build(t, env, "--append-output", "-oN", "scan.txt", "--stylesheet", "raadmap.xsl", "-oX", "scan.xml", "127.0.0.1")
	if !p.AppendOutput || p.Stylesheet != "raadmap.xsl" || len(p.Notes) != 0 {
		t.Errorf("append %t, stylesheet %q, notes %q", p.AppendOutput, p.Stylesheet, p.Notes)
	}
	if p := build(t, env, "--webxml", "-oX", "scan.xml", "127.0.0.1"); p.Stylesheet != WebStylesheet {
		t.Errorf("--webxml names %q", p.Stylesheet)
	}
	if p := build(t, env, "--no-stylesheet", "-oX", "scan.xml", "127.0.0.1"); p.Stylesheet != "" {
		t.Errorf("--no-stylesheet names %q", p.Stylesheet)
	}
	if p := build(t, env, "-oX", "scan.xml", "127.0.0.1"); p.Stylesheet != "" || p.AppendOutput {
		t.Errorf("a plain run names the stylesheet %q or adds to its files", p.Stylesheet)
	}
	// An option with nothing to act on says so.
	for option, args := range map[string][]string{
		"--stylesheet":    {"--stylesheet", "raadmap.xsl", "127.0.0.1"},
		"--webxml":        {"--webxml", "-oN", "scan.txt", "127.0.0.1"},
		"--append-output": {"--append-output", "127.0.0.1"},
	} {
		p := build(t, env, args...)
		if !slices.ContainsFunc(p.Notes, func(n string) bool { return strings.Contains(n, option) && strings.Contains(n, "no effect") }) {
			t.Errorf("%q: no note says %s has no effect: %q", args, option, p.Notes)
		}
	}
	for _, args := range [][]string{
		{"--stylesheet", "a.xsl", "--webxml", "127.0.0.1"},
		{"--webxml", "--no-stylesheet", "127.0.0.1"},
		{"--stylesheet", "a.xsl", "--no-stylesheet", "127.0.0.1"},
	} {
		if msg := usageOf(t, args...); !strings.Contains(msg, "cannot be combined") {
			t.Errorf("%q: %q", args, msg)
		}
	}
}

func TestVersionTraceReachesThePlan(t *testing.T) {
	env := testEnv(nil, "")
	if p := build(t, env, "--version-trace", "127.0.0.1"); !p.VersionTrace {
		t.Error("--version-trace did not reach the plan")
	}
	if p := build(t, env, "127.0.0.1"); p.VersionTrace {
		t.Error("a plain run traces identification")
	}
	p := build(t, env, "--version-trace", "-sn", "127.0.0.1")
	if p.VersionTrace || !slices.ContainsFunc(p.Notes, func(n string) bool { return strings.Contains(n, "--version-trace") }) {
		t.Errorf("-sn with --version-trace: trace %t, notes %q", p.VersionTrace, p.Notes)
	}
	usageOf(t, "--version-trace", "-q", "127.0.0.1")
	usageOf(t, "--version-trace", "--identify=false", "127.0.0.1")
}

func TestOptionsThatStateWhatRaadMapDoesAnyway(t *testing.T) {
	build(t, testEnv(nil, ""), "--noninteractive", "127.0.0.1")
	if msg := usageOf(t, "--noninteractive=false", "127.0.0.1"); !strings.Contains(msg, "cannot be switched off") {
		t.Errorf("--noninteractive=false: %q", msg)
	}
	if opts := mustParse(t, "--iflist"); !opts.InterfaceList {
		t.Error("--iflist was not read")
	}
}

// TestWhatStaysRefusedBesideTheNewOptions holds the neighbours of the
// options above to their refusals: a spelling is accepted only when RaadMap
// does what it asks.
func TestWhatStaysRefusedBesideTheNewOptions(t *testing.T) {
	stays := map[string]string{
		"-iR":                     "picked at random",
		"-oS":                     "this output format",
		"-oM":                     "this output format",
		"-O":                      "not implemented yet",
		"--privileged":            "not available",
		"--defeat-rst-ratelimit":  "this pacing control",
		"-D":                      "out of scope",
		"-S":                      "out of scope",
		"--spoof-mac":             "out of scope",
		"--source-port":           "out of scope",
		"-f":                      "out of scope",
		"--data-length":           "out of scope",
		"--proxies":               "out of scope",
		"--randomize-hosts":       "out of scope",
		"-sI":                     "out of scope",
		"--ttl":                   "out of scope",
		"--badsum":                "out of scope",
		"--scanflags":             "out of scope",
		"--defeat-icmp-ratelimit": "this pacing control",
	}
	for option, want := range stays {
		_, err := Parse([]string{option, "127.0.0.1"})
		var refused *RefusedError
		if !errors.As(err, &refused) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want a refusal that says %q", option, err, want)
		}
	}
	for _, name := range []string{
		"dns-servers", "initial-rtt-timeout", "min-rtt-timeout", "max-scan-delay", "resume", "append-output",
		"iflist", "stylesheet", "no-stylesheet", "webxml", "version-trace", "noninteractive",
		"syn", "udp", "packet-trace", "ack", "window", "fin-ack", "sctp", "ip-protocols", "traceroute",
	} {
		if lookup.long[name] == nil || lookup.refuseLong[name] != nil {
			t.Errorf("--%s should be an option and no longer a refusal", name)
		}
	}
}

func TestTheDigestTellsScansApart(t *testing.T) {
	env := testEnv(nil, "")
	digest := func(args ...string) string {
		t.Helper()
		d := build(t, env, args...).Digest()
		if d == "" {
			t.Fatalf("%q: the plan has no digest", args)
		}
		return d
	}
	base := digest("-p", "1-100", "127.0.0.1")
	// The same scan, planned again, at another pace, said louder and
	// written elsewhere, is the same scan.
	for _, same := range [][]string{
		{"-p", "1-100", "127.0.0.1"},
		{"-p", "1-100", "--rate", "500", "--min-rate", "20", "--host-group", "4", "--concurrency", "10", "127.0.0.1"},
		{"-p", "1-100", "-vv", "--stats-every", "5s", "-oJ", "elsewhere.jsonl", "--append-output", "127.0.0.1"},
		{"-p", "1-50,51-100", "127.0.0.1"},
		{"-sT", "-p", "1-100", "127.0.0.1"},
	} {
		if got := digest(same...); got != base {
			t.Errorf("%q: digest %s, want that of the same scan, %s", same, got, base)
		}
	}
	// Other targets, other ports, or another option that shapes a result,
	// is another scan.
	for _, other := range [][]string{
		{"-p", "1-101", "127.0.0.1"},
		{"-p", "1-100", "127.0.0.2"},
		{"-p", "1-100", "127.0.0.1", "127.0.0.2"},
		{"-p", "1-100", "--identify=false", "127.0.0.1"},
		{"-p", "1-100", "--depth", "full", "127.0.0.1"},
		{"-p", "1-100", "--show-closed", "127.0.0.1"},
		{"-p", "1-100", "--timeout", "5s", "127.0.0.1"},
		{"-p", "1-100", "--retries", "3", "127.0.0.1"},
		{"-p", "1-100", "-Pn", "127.0.0.1"},
		{"-p", "1-100", "--no-vuln", "127.0.0.1"},
		{"-p", "1-100", "--min-rtt-timeout", "100ms", "127.0.0.1"},
		{"-p", "1-100", "--dns-servers", "127.0.0.1", "127.0.0.1"},
		{"-sS", "-p", "1-100", "127.0.0.1"},
		{"-sT", "-sU", "-p", "T:1-100,U:53", "127.0.0.1"},
		{"-sT", "-sU", "-p", "T:1-100,U:161", "127.0.0.1"},
		{"-p", "1-100", "--open", "127.0.0.1"},
	} {
		if got := digest(other...); got == base {
			t.Errorf("%q: the digest of another scan equals that of the first", other)
		}
	}
	// The UDP ports and the kind of TCP scan tell two scans of the same TCP
	// ports apart.
	if digest("-sT", "-sU", "-p", "T:1-100,U:53", "127.0.0.1") == digest("-sT", "-sU", "-p", "T:1-100,U:161", "127.0.0.1") {
		t.Error("two scans of other UDP ports share a digest")
	}
	if digest("-sS", "-sU", "-p", "T:1-100,U:53", "127.0.0.1") == digest("-sT", "-sU", "-p", "T:1-100,U:53", "127.0.0.1") {
		t.Error("a half-open scan and a scan by connection of the same ports share a digest")
	}
}
