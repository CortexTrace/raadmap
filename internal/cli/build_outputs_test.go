package cli

import (
	"slices"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/output"
)

func TestWhereTheReadableReportGoes(t *testing.T) {
	env := testEnv(nil, "")
	screen := Output{output.FormatText, StdoutPath}
	cases := []struct {
		name string
		args []string
		want []Output
	}{
		{"no output option", nil, []Output{screen}},
		{"a results file", []string{"-oX", "scan.xml"}, []Output{screen, {output.FormatXML, "scan.xml"}}},
		{"a results file, quietly", []string{"-q", "-oX", "scan.xml"}, []Output{{output.FormatXML, "scan.xml"}}},
		{"quietly with no results file", []string{"-q"}, []Output{screen}},
		{"JSON lines on standard output", []string{"-oJ", "-"}, []Output{{output.FormatJSONLines, StdoutPath}}},
		{"the report sent to standard output by name", []string{"-oN", "-", "-oJ", "scan.jsonl"},
			[]Output{screen, {output.FormatJSONLines, "scan.jsonl"}}},
	}
	for _, c := range cases {
		p := build(t, env, append(c.args, "127.0.0.1")...)
		if !slices.Equal(p.Outputs, c.want) {
			t.Errorf("%s: outputs = %+v, want %+v", c.name, p.Outputs, c.want)
		}
	}
	if err := buildError(t, env, "-oX", "-", "-oJ", "-", "127.0.0.1"); !strings.Contains(err.Error(), "only one format") {
		t.Errorf("two formats on standard output: %v", err)
	}
}

func TestReasonShapesTheReportEvenQuietly(t *testing.T) {
	p := build(t, testEnv(nil, ""), "-q", "--reason", "-oN", "scan.txt", "127.0.0.1")
	if !p.Text.Reasons || p.Text.Detail != output.DetailStandard {
		t.Errorf("text options = %+v, want reasons at the standard level", p.Text)
	}
}

func TestCapabilityQuestionsCanBeSwitchedOff(t *testing.T) {
	env := testEnv(nil, "")
	if on := build(t, env, "127.0.0.1"); on.Scan.SkipCapabilityQuestions {
		t.Error("capability questions are asked by default")
	}
	off := build(t, env, "--no-capability-questions", "127.0.0.1")
	if !off.Scan.SkipCapabilityQuestions || len(off.Notes) != 0 {
		t.Errorf("questions skipped = %v, notes = %q", off.Scan.SkipCapabilityQuestions, off.Notes)
	}
	// With no identification the option has nothing to act on, and the
	// plan says so rather than accept it in silence.
	if idle := build(t, env, "--identify=false", "--no-capability-questions", "127.0.0.1"); len(idle.Notes) != 1 {
		t.Errorf("notes = %q, want one that says the option has no effect", idle.Notes)
	}
}

func TestMatchingCanBeSwitchedOff(t *testing.T) {
	env := testEnv(nil, "")
	if off := build(t, env, "--no-vuln", "127.0.0.1"); off.MatchVulnerabilities || len(off.Notes) != 0 {
		t.Errorf("matching = %v, notes = %q", off.MatchVulnerabilities, off.Notes)
	}
	// With no identification there is no product to look up, and the plan
	// says so rather than accept the option in silence.
	idle := build(t, env, "--identify=false", "--no-vuln", "127.0.0.1")
	if idle.MatchVulnerabilities || len(idle.Notes) != 1 {
		t.Errorf("matching = %v, notes = %q; want one note", idle.MatchVulnerabilities, idle.Notes)
	}
	if only := build(t, env, "-sn", "127.0.0.0/30"); only.MatchVulnerabilities {
		t.Error("a run that scans no port has no product to look up")
	}
}

// TestVulnLimit checks --vuln-limit: the default, a value given, 0 for every
// match, a value that is not a whole number of at least 0, and the note
// when nothing is matched so the limit has nothing to work on.
func TestVulnLimit(t *testing.T) {
	env := testEnv(nil, "")
	if got := build(t, env, "127.0.0.1").VulnLimit; got != output.DefaultVulnerabilityLimit {
		t.Errorf("default limit = %d, want %d", got, output.DefaultVulnerabilityLimit)
	}
	for args, want := range map[string]int{"--vuln-limit=200": 200, "--vuln-limit=0": 0, "-vuln-limit=7": 7} {
		p := build(t, env, args, "127.0.0.1")
		if p.VulnLimit != want || len(p.Notes) != 0 {
			t.Errorf("%s: limit %d, notes %q; want %d and no note", args, p.VulnLimit, p.Notes, want)
		}
	}
	if spaced := build(t, env, "--vuln-limit", "12", "127.0.0.1"); spaced.VulnLimit != 12 {
		t.Errorf("--vuln-limit 12: limit %d", spaced.VulnLimit)
	}
	for _, bad := range []string{"--vuln-limit=-1", "--vuln-limit=many", "--vuln-limit=1.5", "--vuln-limit=100001"} {
		if _, err := Parse([]string{bad, "127.0.0.1"}); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
	idle := build(t, env, "--no-vuln", "--vuln-limit", "5", "127.0.0.1")
	if len(idle.Notes) != 1 || !strings.Contains(idle.Notes[0], "--vuln-limit has no effect") {
		t.Errorf("notes = %q, want one that says the limit has no effect without matching", idle.Notes)
	}
}
