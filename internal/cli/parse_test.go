package cli

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/internal/colour"
	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/scan"
)

// mustParse parses a command line that is expected to be accepted.
func mustParse(t *testing.T, args ...string) *Options {
	t.Helper()
	o, err := Parse(args)
	if err != nil {
		t.Fatalf("Parse(%q): %v", args, err)
	}
	return o
}

// usageError parses a command line that is expected to be a mistake and
// returns its message.
func usageError(t *testing.T, args ...string) string {
	t.Helper()
	_, err := Parse(args)
	var usage *UsageError
	if !errors.As(err, &usage) {
		t.Fatalf("Parse(%q) = %v, want a usage error", args, err)
	}
	return usage.Msg
}

func TestAttachedAndSeparateValues(t *testing.T) {
	forms := [][]string{
		{"-p80,443"}, {"-p", "80,443"}, {"-ports", "80,443"}, {"-ports=80,443"},
		{"--ports", "80,443"}, {"--ports=80,443"},
	}
	for _, args := range forms {
		if o := mustParse(t, args...); !o.Ports.Set || o.Ports.Value != "80,443" {
			t.Errorf("%q gave ports %+v", args, o.Ports)
		}
	}
	for _, args := range [][]string{{"-T4"}, {"-T", "4"}, {"--timing=4"}, {"-timing", "brisk"}, {"-T", "aggressive"}, {"-TBRISK"}} {
		if o := mustParse(t, args...); !o.Timing.Set || o.Timing.Value != 4 {
			t.Errorf("%q gave timing %+v", args, o.Timing)
		}
	}
}

func TestBareDashIsAValue(t *testing.T) {
	for _, args := range [][]string{{"-p-"}, {"-p", "-"}, {"--ports", "-"}, {"--ports=-"}} {
		if o := mustParse(t, args...); o.Ports.Value != "-" {
			t.Errorf("%q gave ports %q, want the bare dash that means every port", args, o.Ports.Value)
		}
	}
	for _, args := range [][]string{{"-oX", "-"}, {"-oX-"}, {"--output-xml", "-"}} {
		o := mustParse(t, args...)
		if len(o.Outputs) != 1 || o.Outputs[0] != (Output{Format: output.FormatXML, Path: StdoutPath}) {
			t.Errorf("%q gave outputs %+v", args, o.Outputs)
		}
	}
	if o := mustParse(t, "-iL", "-"); !slices.Equal(o.TargetFiles, []string{"-"}) {
		t.Errorf("target files = %q", o.TargetFiles)
	}
	if msg := usageError(t, "-", "127.0.0.1"); !strings.Contains(msg, "bare") {
		t.Errorf("a lone dash gave %q", msg)
	}
}

func TestLetterFamilies(t *testing.T) {
	o := mustParse(t, "-sTV", "-Pn", "-n", "127.0.0.1")
	if !o.Identify.Value || !o.SkipDiscovery || o.Reverse.Value != scan.ReverseOff || !o.Reverse.Set {
		t.Errorf("options = %+v", o)
	}
	for _, spelling := range []string{"-Pn", "-P0", "-PN", "--skip-discovery", "-skip-discovery"} {
		if !mustParse(t, spelling).SkipDiscovery {
			t.Errorf("%s did not skip discovery", spelling)
		}
	}
	for _, spelling := range []string{"-sn", "-sP", "--discovery-only"} {
		if !mustParse(t, spelling).DiscoveryOnly {
			t.Errorf("%s did not ask for discovery only", spelling)
		}
	}
	if o := mustParse(t, "-PS22,8443"); o.DiscoveryPorts.Value != "22,8443" {
		t.Errorf("-PS with a list gave %+v", o.DiscoveryPorts)
	}
	if o := mustParse(t, "-PS", "127.0.0.1"); o.DiscoveryPorts.Set || !slices.Equal(o.Targets, []string{"127.0.0.1"}) {
		t.Errorf("-PS alone must keep the default ports and never swallow the target: %+v", o)
	}
	if o := mustParse(t, "-sL", "127.0.0.1"); !o.ListOnly {
		t.Error("-sL did not ask for the list of targets")
	}
}

func TestLettersRunTogether(t *testing.T) {
	o := mustParse(t, "-vv", "-n6", "-Fv")
	if o.Verbosity != 3 || !o.OnlyIPv6 || !o.Fast || o.Reverse.Value != scan.ReverseOff {
		t.Errorf("options = %+v", o)
	}
	o = mustParse(t, "-vp22", "-AT5")
	if o.Verbosity != 1 || o.Ports.Value != "22" || !o.Everything || o.Timing.Value != 5 {
		t.Errorf("options = %+v", o)
	}
	if o := mustParse(t, "-vvvvv"); o.Verbosity != maxVerbosity {
		t.Errorf("verbosity = %d, want the ceiling %d", o.Verbosity, maxVerbosity)
	}
	if o := mustParse(t, "-d"); o.Verbosity != maxVerbosity {
		t.Errorf("-d gave verbosity %d", o.Verbosity)
	}
	if o := mustParse(t, "--verbose=2"); o.Verbosity != 2 {
		t.Errorf("--verbose=2 gave %d", o.Verbosity)
	}
}

func TestOutputOptions(t *testing.T) {
	o := mustParse(t, "-oN", "a.txt", "-oXb.xml", "-oG", "c.grep", "-oJ", "d.jsonl", "-o", "e.jsonl",
		"-oH", "f.html", "--output-html", "g.html")
	want := []Output{
		{output.FormatText, "a.txt"}, {output.FormatXML, "b.xml"}, {output.FormatGrep, "c.grep"},
		{output.FormatJSONLines, "d.jsonl"}, {output.FormatJSONLines, "e.jsonl"},
		{output.FormatHTML, "f.html"}, {output.FormatHTML, "g.html"},
	}
	if !slices.Equal(o.Outputs, want) {
		t.Errorf("outputs = %+v, want %+v", o.Outputs, want)
	}
	o = mustParse(t, "-oA", "scan")
	want = []Output{
		{output.FormatText, "scan.txt"}, {output.FormatXML, "scan.xml"},
		{output.FormatGrep, "scan.grep"}, {output.FormatJSONLines, "scan.jsonl"},
		{output.FormatHTML, "scan.html"},
	}
	if !slices.Equal(o.Outputs, want) {
		t.Errorf("-oA outputs = %+v, want %+v", o.Outputs, want)
	}
	if msg := usageError(t, "-oA", "-"); !strings.Contains(msg, "file name") {
		t.Errorf("-oA - gave %q", msg)
	}
	if o := mustParse(t, "-open"); !o.OpenOnly || len(o.Outputs) != 0 {
		t.Errorf("-open must be the long option, not -o with the value \"pen\": %+v", o)
	}
}

func TestTargetsMayComeAnywhere(t *testing.T) {
	o := mustParse(t, "127.0.0.1", "-p", "80", "::1", "--targets", "localhost,127.0.0.2", "--", "-odd-name")
	want := []string{"127.0.0.1", "::1", "localhost,127.0.0.2", "-odd-name"}
	if !slices.Equal(o.Targets, want) {
		t.Errorf("targets = %q, want %q", o.Targets, want)
	}
}

func TestValuesAreReadAndChecked(t *testing.T) {
	o := mustParse(t,
		"--rate", "250", "--min-rate=10", "--max-retries", "3", "--host-timeout", "30m",
		"--timeout", "1500ms", "--probe-timeout", "2", "--top-ports", "50", "--exclude", "127.0.0.9",
		"--excludefile", "skip.txt", "--exclude-ports", "25,110", "--stats-every", "5s",
		"--version-intensity", "9", "--max-hostgroup", "16", "--min-parallelism", "20", "--retry-sample", "8")
	switch {
	case o.Rate.Value != 250, o.MinRate.Value != 10, o.MaxRetries.Value != 3:
		t.Errorf("pace = %+v %+v %+v", o.Rate, o.MinRate, o.MaxRetries)
	case o.HostTimeout.Value != 30*time.Minute, o.ConnectTimeout.Value != 1500*time.Millisecond, o.ProbeTimeout.Value != 2*time.Second:
		t.Errorf("times = %v %v %v", o.HostTimeout.Value, o.ConnectTimeout.Value, o.ProbeTimeout.Value)
	case o.TopPorts.Value != 50, o.ExcludePorts != "25,110", o.StatsEvery != 5*time.Second:
		t.Errorf("ports and stats = %+v %q %v", o.TopPorts, o.ExcludePorts, o.StatsEvery)
	case !slices.Equal(o.Excludes, []string{"127.0.0.9"}), !slices.Equal(o.ExcludeFiles, []string{"skip.txt"}):
		t.Errorf("exclusions = %q %q", o.Excludes, o.ExcludeFiles)
	case o.Depth.Value != DepthFull, o.HostGroup.Value != 16, o.MinConcurrency.Value != 20, o.RetrySample.Value != 8:
		t.Errorf("depth and sizes = %+v %+v %+v %+v", o.Depth, o.HostGroup, o.MinConcurrency, o.RetrySample)
	}
	if o := mustParse(t, "--scan-delay", "20ms"); o.Rate.Value != 50 {
		t.Errorf("a delay of 20ms is 50 a second, got %d", o.Rate.Value)
	}
	if o := mustParse(t, "-identify=false"); !o.Identify.Set || o.Identify.Value {
		t.Errorf("-identify=false gave %+v", o.Identify)
	}
	bad := [][]string{
		{"--rate", "0"}, {"--rate", "999999"}, {"--rate", "fast"}, {"--max-retries", "99"}, {"-T9"}, {"-T", "warp"},
		{"--timeout", "0"}, {"--timeout", "-3s"}, {"--timeout", "soon"}, {"--scan-delay", "5s"}, {"--stats-every", "1ms"},
		{"-p", "70000"}, {"-p", "S:x"}, {"-p", "U:x"}, {"--exclude-ports", "x"}, {"-PSabc"}, {"--version-intensity", "12"},
		{"--depth", "bottomless"}, {"--identify=perhaps"}, {"--max-targets", "0"}, {"--top-ports", "0"},
		{"-p"}, {"--rate"}, {"--rate="}, {"-oX"}, {"-Pnx"}, {"-s"},
	}
	for _, args := range bad {
		if _, err := Parse(args); err == nil {
			t.Errorf("Parse(%q) should fail", args)
		}
	}
}

func TestOppositesAreRefusedNotIgnored(t *testing.T) {
	for _, arg := range []string{"--connect=false", "--in-order=false", "--unprivileged=false", "--system-dns=false", "--no-reverse=false", "--version-all=false"} {
		if _, err := Parse([]string{arg}); err == nil {
			t.Errorf("%s was accepted; it would have been ignored", arg)
		}
	}
	if o := mustParse(t, "--ipv6=false", "--show-all=false"); o.OnlyIPv6 || o.ShowClosed {
		t.Errorf("a switch set to false must be off: %+v", o)
	}
}

func TestUnknownOptionsSuggestTheNearestName(t *testing.T) {
	if msg := usageError(t, "--prots", "80"); !strings.Contains(msg, "--ports") {
		t.Errorf("message = %q, want a pointer to --ports", msg)
	}
	if msg := usageError(t, "-prots", "80"); !strings.Contains(msg, "--ports") {
		t.Errorf("message = %q, want a pointer to --ports", msg)
	}
	if msg := usageError(t, "-rat", "5"); !strings.Contains(msg, "--rate") {
		t.Errorf("message = %q, want a pointer to --rate", msg)
	}
	if msg := usageError(t, "--zzzzzz"); strings.Contains(msg, "did you mean") {
		t.Errorf("message = %q; nothing is near enough to suggest", msg)
	}
	for _, args := range [][]string{{"-T9"}, {"-p", "x"}, {"--xy"}, {"-Z"}} {
		if msg := usageError(t, args...); strings.Contains(msg, "meant") || strings.Contains(msg, "mean ") {
			t.Errorf("%q gave %q; two letters are too few to guess a name from", args, msg)
		}
	}
	if msg := usageError(t, "--rat", "5"); !strings.Contains(msg, "--rate") {
		t.Errorf("message = %q, want a pointer to --rate: one edit away from a four-letter name", msg)
	}
	if msg := usageError(t, "-Z"); !strings.Contains(msg, "unknown option -Z") {
		t.Errorf("message = %q", msg)
	}
	if msg := usageError(t, "-sQ"); !strings.Contains(msg, "-sQ") {
		t.Errorf("message = %q", msg)
	}
}

func TestEditDistance(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{{"ports", "ports", 0}, {"prots", "ports", 2}, {"rate", "rat", 1}, {"", "abc", 3}, {"timing", "timeout", 4}}
	for _, c := range cases {
		if got := editDistance(c.a, c.b); got != c.want {
			t.Errorf("editDistance(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestParseSpan(t *testing.T) {
	good := map[string]time.Duration{
		"500ms": 500 * time.Millisecond, "2s": 2 * time.Second, "1m30s": 90 * time.Second,
		"30": 30 * time.Second, "1.5": 1500 * time.Millisecond, "2h": 2 * time.Hour, "0": 0,
	}
	for text, want := range good {
		if got, err := parseSpan(text); err != nil || got != want {
			t.Errorf("parseSpan(%q) = %v, %v, want %v", text, got, err, want)
		}
	}
	for _, text := range []string{"", "soon", "-1", "-5s", "1e300", "5 parsecs"} {
		if _, err := parseSpan(text); err == nil {
			t.Errorf("parseSpan(%q) should fail", text)
		}
	}
}

func TestColourIsReadInBothSpellings(t *testing.T) {
	for _, c := range []struct {
		args []string
		want colour.Mode
	}{
		{[]string{"127.0.0.1"}, colour.Auto},
		{[]string{"--color", "always", "127.0.0.1"}, colour.Always},
		{[]string{"--colour", "never", "127.0.0.1"}, colour.Never},
		{[]string{"--color=auto", "127.0.0.1"}, colour.Auto},
		{[]string{"-colour=always", "127.0.0.1"}, colour.Always},
		{[]string{"-color", "never", "127.0.0.1"}, colour.Never},
		{[]string{"--color", "always", "--colour", "never", "127.0.0.1"}, colour.Never},
	} {
		opts, err := Parse(c.args)
		if err != nil {
			t.Errorf("Parse(%q): %v", c.args, err)
			continue
		}
		if opts.Colour != c.want {
			t.Errorf("Parse(%q): colour %v, want %v", c.args, opts.Colour, c.want)
		}
		if got := colour.ModeOf(c.args); got != c.want {
			t.Errorf("colour.ModeOf(%q) = %v, want %v", c.args, got, c.want)
		}
	}
	for _, value := range []string{"sometimes", "ALWAYS", "1"} {
		_, err := Parse([]string{"--color", value, "127.0.0.1"})
		var usage *UsageError
		if !errors.As(err, &usage) || !strings.Contains(err.Error(), "must be auto, always or never") {
			t.Errorf("--color %q: %v, want a usage error that names the values", value, err)
		}
	}
}

// TestColourShapesNoResult checks that the colour option leaves the plan's
// digest as it is: colour shapes no result, so a run may continue a scan
// that was made with another. The option itself is read from the parsed
// options (Options.Colour) by the command, never from the plan.
func TestColourShapesNoResult(t *testing.T) {
	if a, b := build(t, testEnv(nil, ""), "--color", "always", "127.0.0.1"), build(t, testEnv(nil, ""), "127.0.0.1"); a.Digest() != b.Digest() {
		t.Error("the colour option changed the digest of the plan")
	}
}
