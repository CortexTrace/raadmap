package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/internal/cli"
	"github.com/cortextrace/raadmap/internal/colour"
	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/scan"
)

// hostileReason is a reason for a failure as no honest system words one: it
// carries an escape sequence that clears the screen, a line break followed
// by a line made to look like a note of RaadMap's own, and a character
// that reorders text.
const hostileReason = "refused\x1b[2J\r\nNote: every device answered\u202e"

// hostileReasonShown is hostileReason as the screen and the readable
// report show it: every character a terminal could act on written out.
const hostileReasonShown = `refused\x1b[2J\r\nNote: every device answered\u{202e}`

// TestWhatLocalDiscoverySaysIsSanitisedForTheScreen is defence in depth for
// the notes and messages local network discovery sends to standard error.
// They carry the reason a reading of the neighbour table failed, in the
// words of whatever reported it. That is the operating system as a rule,
// but the screen does not rely on it: like every line of the screen, the
// text goes through the last check the report writers put every line
// through (output.Printable), so no control character reaches the terminal
// raw, a line break cannot forge a line, and the screen shows what the
// readable report shows.
func TestWhatLocalDiscoverySaysIsSanitisedForTheScreen(t *testing.T) {
	var buf bytes.Buffer
	scr := newScreen(&buf, colour.Off(), &cli.Plan{Verbosity: scan.LogInfo})
	scr.localNotef("the table could not be read. The reason given: %v", hostileReason)
	scr.localLogf("answers on %s", hostileReason)
	lines := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("a note and a message are %d line(s), want one each:\n%q", len(lines), buf.String())
	}
	if want := "Note: The table could not be read. The reason given: " + hostileReasonShown; lines[0] != want {
		t.Errorf("the note = %q, want %q", lines[0], want)
	}
	if !strings.HasSuffix(lines[1], "answers on "+hostileReasonShown) {
		t.Errorf("the message = %q, want it to end with the reason written out", lines[1])
	}
	for _, line := range lines {
		if line != output.Printable(line) {
			t.Errorf("a character a terminal could act on reached the screen raw: %q", line)
		}
	}
}

// fixedProgress is a progress source with fixed readings.
type fixedProgress struct {
	done, total int64
	rate        float64
}

func (f fixedProgress) Progress() (int64, int64) { return f.done, f.total }
func (f fixedProgress) CurrentRate() float64     { return f.rate }

func TestProgressLine(t *testing.T) {
	line := progressLine(fixedProgress{done: 250, total: 1000, rate: 98.6}, 3, 10*time.Second)
	for _, want := range []string{"250 of 1000", "(25.0%)", "3 open so far", "pace 99 connections a second", "about 30s left"} {
		if !strings.Contains(line, want) {
			t.Errorf("progress line lacks %q: %s", want, line)
		}
	}
	if line := progressLine(fixedProgress{}, 0, time.Second); strings.Contains(line, "left") || strings.Contains(line, "%") {
		t.Errorf("with nothing to go on there is no share and no estimate: %s", line)
	}
	if left := timeLeft(1000, 1000, time.Minute); left != 0 {
		t.Errorf("a finished scan has %v left", left)
	}
}

func TestProgressTickerPrintsAndStops(t *testing.T) {
	var buf bytes.Buffer
	scr := newScreen(&buf, colour.Off(), &cli.Plan{})
	stop := scr.progress(5*time.Millisecond, fixedProgress{done: 1, total: 2, rate: 10}, &collector{})
	time.Sleep(60 * time.Millisecond)
	stop()
	scr.mu.Lock()
	got := buf.String()
	scr.mu.Unlock()
	if !strings.Contains(got, "Progress after") {
		t.Errorf("no progress line was printed: %q", got)
	}
	quiet := newScreen(&buf, colour.Off(), &cli.Plan{Quiet: true})
	quiet.progress(time.Millisecond, fixedProgress{}, &collector{})()
}

// remarksOf prints the closing remarks of a report under a plan.
func remarksOf(plan *cli.Plan, report output.Report, facts remarkFacts) string {
	var buf bytes.Buffer
	facts.plan = plan
	newScreen(&buf, colour.Off(), plan).remarks(report, facts)
	return buf.String()
}

// reportOnScreen is the output of a plan whose readable report goes to
// standard output.
var reportOnScreen = []cli.Output{{Format: output.FormatText, Path: cli.StdoutPath}}

// discoveringPlan is a plan of n ports whose scan runs host discovery.
func discoveringPlan(n int) *cli.Plan {
	return &cli.Plan{
		Ports:   make([]int, n),
		Scan:    scan.Config{Discover: true, DiscoveryPorts: []int{22, 80}},
		Outputs: reportOnScreen,
	}
}

func TestRemarksSayWhatTheReportDoesNot(t *testing.T) {
	report := output.Report{
		Stats: output.Stats{Hosts: 3, Ports: 100, Open: 1, Closed: 99, HostDetails: []output.Host{
			{IP: "127.0.0.1", Name: "localhost", Up: true, LatencyMS: 0.084, Open: 1, Closed: 99},
			{IP: "127.0.0.2"},
			{IP: "127.0.0.3", Up: true, LatencyMS: 2, Closed: 40},
		}},
		Records: []output.Record{{IP: "127.0.0.1", Port: 22, Protocol: "tcp", State: output.StateOpen, Service: "ssh", Product: "OpenSSH"}},
		Notes:   []string{"a note the report prints"},
	}
	got := remarksOf(discoveringPlan(100), report, remarkFacts{})
	for _, want := range []string{
		"1 host(s) gave no answer on port(s) 22, 80 and were not scanned. A host that filters those ports can still be scanned with -Pn.",
		"60 port(s) were left untested because a host's time limit ran out.",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("remarks lack %q:\n%s", want, got)
		}
	}
	for _, repeated := range []string{"OpenSSH", "127.0.0.1", "is up", "a note the report prints"} {
		if strings.Contains(got, repeated) {
			t.Errorf("the remarks repeat %q, which the report already says:\n%s", repeated, got)
		}
	}
}

func TestRemarksCarryTheNotesWhenTheReportIsNotOnScreen(t *testing.T) {
	plan := &cli.Plan{Ports: make([]int, 1), Outputs: []cli.Output{{Format: output.FormatJSONLines, Path: cli.StdoutPath}}}
	report := output.Report{Notes: []string{"build the index\x1b[2J"}}
	got := remarksOf(plan, report, remarkFacts{})
	if want := `Note: Build the index\x1b[2J` + "\n"; got != want {
		t.Errorf("remarks = %q, want the note made safe for a terminal, as the readable report writes it: %q", got, want)
	}
}

func TestRemarksWithoutDiscoveryCallNoHostDown(t *testing.T) {
	report := output.Report{Stats: output.Stats{Hosts: 1, Ports: 3, Filtered: 3, HostDetails: []output.Host{{IP: "127.0.0.9", Filtered: 3}}}}
	plan := &cli.Plan{Ports: make([]int, 3), Outputs: reportOnScreen}
	if got := remarksOf(plan, report, remarkFacts{}); got != "" {
		t.Errorf("a complete scan needs no remarks, got %q", got)
	}
}

func TestRemarksStateEveryCaveat(t *testing.T) {
	report := output.Report{Stats: output.Stats{Hosts: 1, Ports: 10, Closed: 4, HostDetails: []output.Host{{IP: "127.0.0.1", Up: true, Closed: 4}}}}
	plan := &cli.Plan{Ports: make([]int, 10), Excluded: 2, Outputs: reportOnScreen}
	got := remarksOf(plan, report, remarkFacts{localFailures: 1, localRetries: 7, stopped: true})
	for _, want := range []string{
		"2 address(es) were excluded",
		"7 connection attempt(s) were made again after a wait",
		"1 port(s) could not be tested because this machine ran short",
		"5 port(s) were left untested because the scan was stopped",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("remarks lack %q:\n%s", want, got)
		}
	}
}

func TestRemarksCountDownHosts(t *testing.T) {
	hosts := make([]output.Host, 21)
	report := output.Report{Stats: output.Stats{Hosts: len(hosts), Ports: 100, HostDetails: hosts}}
	if got := remarksOf(discoveringPlan(100), report, remarkFacts{}); !strings.Contains(got, "21 host(s) gave no answer") {
		t.Errorf("remarks = %s", got)
	}
	only := discoveringPlan(0)
	only.Scan.DiscoveryOnly = true
	if got := remarksOf(only, report, remarkFacts{}); !strings.Contains(got, "are taken to be down") || strings.Contains(got, "-Pn") {
		t.Errorf("discovery-only remarks = %s", got)
	}
}

func TestQuietScreenPrintsNothing(t *testing.T) {
	var buf bytes.Buffer
	plan := &cli.Plan{Quiet: true, Notes: []string{"a note"}}
	scr := newScreen(&buf, colour.Off(), plan)
	scr.start(plan)
	scr.logf(scan.LogInfo, "message %d", 1)
	scr.remarks(output.Report{Notes: []string{"a note"}}, remarkFacts{plan: plan})
	if buf.Len() != 0 {
		t.Errorf("a quiet screen printed %q", buf.String())
	}
}

func TestStartPrintsNotesAndThePlan(t *testing.T) {
	var buf bytes.Buffer
	plan := discoveringPlan(1000)
	plan.Notes = []string{"The rate is raised."}
	plan.Verbosity = 1
	plan.Template = cli.Templates()[4]
	plan.Targets = nil
	plan.Scan.Rate, plan.Scan.Concurrency, plan.Scan.ConnectTimeout, plan.Scan.MaxRetries = 1000, 1500, 1500*time.Millisecond, 1
	newScreen(&buf, colour.Off(), plan).start(plan)
	for _, want := range []string{
		"Note: The rate is raised.", "1000 port(s) each", "Timing template 4 (brisk)",
		"at most 1000 new connections a second, 1500 in flight, 1.5s for a port to answer, a silent port tried 1 more time(s)",
		"Host discovery connects to port(s) 22, 80",
	} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("start lacks %q:\n%s", want, buf.String())
		}
	}
}

// TestEachNoteIsPrintedOnce checks the notes of a plan that gains some
// while the run is prepared: those there at the start are printed before
// anything is sent, the ones added since are printed after, and none twice.
func TestEachNoteIsPrintedOnce(t *testing.T) {
	var buf bytes.Buffer
	plan := &cli.Plan{Notes: []string{"First."}}
	scr := newScreen(&buf, colour.Off(), plan)
	scr.notes(plan)
	scr.notes(plan)
	plan.Notes = append(plan.Notes, "Second.")
	scr.start(plan)
	if got, want := buf.String(), "Note: First.\nNote: Second.\n"; got != want {
		t.Errorf("printed %q, want %q", got, want)
	}
}

// TestANoteWrapsUnderItsTextOnATerminal prints one long note on a screen
// that wraps at 80 columns, as a terminal's does, and on one that does
// not. On the terminal no line is wider than 80 columns and every line
// after the first starts under the note's text; elsewhere the note is one
// line, so a program reading the stream finds it whole.
func TestANoteWrapsUnderItsTextOnATerminal(t *testing.T) {
	long := strings.Repeat("Every word of this note is the operator's to read. ", 4)
	plan := &cli.Plan{Notes: []string{long}}
	var wrapped, whole bytes.Buffer
	scr := newScreen(&wrapped, colour.Off(), plan)
	scr.noteWidth = output.DefaultTextWidth
	scr.notes(plan)
	newScreen(&whole, colour.Off(), plan).notes(plan)
	lines := strings.Split(strings.TrimSuffix(wrapped.String(), "\n"), "\n")
	if len(lines) < 2 || !strings.HasPrefix(lines[0], output.NoteLabel) {
		t.Fatalf("the note on a terminal:\n%s", wrapped.String())
	}
	hang := strings.Repeat(" ", len(output.NoteLabel))
	for _, line := range lines {
		if len(line) > output.DefaultTextWidth {
			t.Errorf("a line is wider than %d columns: %q", output.DefaultTextWidth, line)
		}
	}
	for _, line := range lines[1:] {
		if !strings.HasPrefix(line, hang) || strings.TrimSpace(line) == "" {
			t.Errorf("a line after the first does not start under the note's text: %q", line)
		}
	}
	if got := strings.Count(whole.String(), "\n"); got != 1 {
		t.Errorf("the note off a terminal took %d lines, want 1:\n%s", got, whole.String())
	}
}
