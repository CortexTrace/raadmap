package main

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/discover"
	"github.com/cortextrace/raadmap/internal/output"
)

// The tests in this file hold a whole run to one rule: a note on standard
// error and the report never say two different things of one fact. Each
// caveat the report carries was said on the screen once, in the caveat's own
// sentence, and the screen says of the neighbour table nothing the report
// does not.

// noteLabelOnScreen opens every note on standard error.
const noteLabelOnScreen = "Note: "

// What a note says when it is about a reading of the neighbour table: that
// RaadMap could not read rows of it, or that it could not be read at all.
// Other notes name the table too (an address left out because the table
// holds no device beyond the attached networks, say) and are no caveat.
const (
	saidOfRows  = "could not read"
	saidOfTable = "could not be read"
)

// tableNotes returns the notes on standard error that say how a reading of
// the neighbour table went, each without its label.
func tableNotes(stderr string) []string {
	var notes []string
	for _, line := range strings.Split(stderr, "\n") {
		note, isNote := strings.CutPrefix(line, noteLabelOnScreen)
		if !isNote || !strings.Contains(note, "neighbour table") {
			continue
		}
		if strings.Contains(note, saidOfRows) || strings.Contains(note, saidOfTable) {
			notes = append(notes, note)
		}
	}
	return notes
}

// wantNotesToBeTheCaveats fails the test unless the notes about the
// neighbour table on standard error are the sentences of the caveats, each
// said once. The order is not compared: a note is printed when it arises,
// and the report lists its caveats by kind.
func wantNotesToBeTheCaveats(t *testing.T, what, stderr string, caveats []output.Caveat) {
	t.Helper()
	said := make([]string, 0, len(caveats))
	for _, caveat := range caveats {
		said = append(said, output.Sanitise(caveat.Text))
	}
	slices.Sort(said)
	noted := tableNotes(stderr)
	slices.Sort(noted)
	if !slices.Equal(noted, said) {
		t.Errorf("%s: the notes on standard error and the caveats of the report differ:\n notes   %q\n caveats %q", what, noted, said)
	}
}

// searchReading is the number of the reading of the neighbour table that
// the search for IPv6 devices makes in a local network discovery: the
// second, after the question whether the table can be read at all.
const searchReading = 2

// TestASearchThatCouldNotReadTheTableHasACaveatOfItsOwn runs the whole
// command where the one reading of the neighbour table that fails is the
// search's for IPv6 devices. The sweeps that follow read the table for
// themselves, and read it.
//
// The note says what the search went without: the devices the system
// already knew of. The report must say that, in that sentence, and nothing
// else. It must not say that devices were found by their answers alone,
// which is the caveat of a sweep that could not read the table and is
// untrue of this run.
func TestASearchThatCouldNotReadTheTableHasACaveatOfItsOwn(t *testing.T) {
	script := answering()
	script.TableError, script.FailedReadings = errNoTable, []int{searchReading}
	files := newReportFiles(t)
	got := wholeRun(context.Background(), t, siteNetworks(), script, append([]string{"--local-network"}, files.options()...)...)
	if got.err != nil {
		t.Fatalf("%v\n%s", got.err, got.stderr)
	}
	if readings := got.run.wire.Readings(); readings <= searchReading {
		t.Fatalf("the table was read %d time(s); this test needs a sweep to read it after the search", readings)
	}
	if found := hostLines(t, readFile(t, files.jsonLines)); slices.ContainsFunc(found, func(h output.Host) bool { return h.IP == "fe80::7%en0" }) {
		t.Fatal("the device only the table knows of was looked for, so the search read the table and this test shows nothing")
	}

	want := output.IPv6SearchTableUnread(errNoTable.Error())
	caveats := caveatLines(t, readFile(t, files.jsonLines))
	if len(caveats) != 1 || caveats[0] != want {
		t.Errorf("the caveats of the JSON lines = %+v, want only %+v", caveats, want)
	}
	wantNotesToBeTheCaveats(t, "a search that could not read the table", got.stderr, caveats)

	text, xml := readFile(t, files.text), readFile(t, files.xml)
	if notes := strings.Count(flat(text), "Note: The neighbour table could not be read, so the IPv6 devices this system already knew of"); notes != 1 {
		t.Errorf("the readable report holds the search's closing note %d time(s), want once:\n%s", notes, text)
	}
	if elements := strings.Count(xml, `<raad:caveat kind="ipv6-search-table-unread" reason="no table on this scripted machine" `); elements != 1 || strings.Count(xml, "<raad:caveat ") != 1 {
		t.Errorf("the XML should hold the search's caveat and no other:\n%s", xml)
	}
	for form, written := range map[string]string{"standard error": got.stderr, "the readable report": text, "the JSON lines": readFile(t, files.jsonLines), "the XML": xml} {
		if strings.Contains(written, "answers alone") {
			t.Errorf("%s says devices were found by their answers alone, and every sweep of this run read the table:\n%s", form, written)
		}
	}
}

// TestNotesAndCaveatsAgreeOnEveryMachine runs the whole command on each
// kind of machine a caveat can come from and compares the two things a run
// says of the neighbour table: its notes on standard error, and the caveats
// of its report. They must be the same sentences, each said once.
func TestNotesAndCaveatsAgreeOnEveryMachine(t *testing.T) {
	faulty := answering()
	faulty.UnreadRows = 2
	flaky := answering()
	flaky.TableError, flaky.FailedReadings = errNoTable, []int{searchReading}
	sweep := []string{"--local-network"}
	for _, c := range []struct {
		what   string
		script discover.Script
		args   []string
		// caveats is how many caveats the report must carry.
		caveats int
	}{
		{"a table read whole", answering(), sweep, 0},
		{"rows passed over", faulty, sweep, 1},
		{"a sweep that could not read the table", unreadable(), echoOnly, 1},
		{"a search that could not read the table", flaky, sweep, 1},
	} {
		files := newReportFiles(t)
		got := wholeRun(context.Background(), t, siteNetworks(), c.script, append(slices.Clone(c.args), files.options()...)...)
		if got.err != nil {
			t.Errorf("%s: %v\n%s", c.what, got.err, got.stderr)
			continue
		}
		caveats := caveatLines(t, readFile(t, files.jsonLines))
		if len(caveats) != c.caveats {
			t.Errorf("%s: the report carries %d caveat(s), want %d: %+v", c.what, len(caveats), c.caveats, caveats)
		}
		wantNotesToBeTheCaveats(t, c.what, got.stderr, caveats)
	}
}

// TestAReasonWithControlCharactersDoesNotReachTheTerminalRaw runs the whole
// command on a machine whose neighbour table fails with a reason that
// carries an escape sequence and a forged line (hostileReason). The note
// on standard error shows it as the readable report does, written out by
// the sanitiser of the report writers: no control character reaches the
// terminal, and the reason stays on the one line of its note. The JSON
// lines keep the exact reason, in their own escapes, for a program.
func TestAReasonWithControlCharactersDoesNotReachTheTerminalRaw(t *testing.T) {
	files := newReportFiles(t)
	script := discover.Script{TableError: errors.New(hostileReason)}
	got := wholeRun(context.Background(), t, siteNetworks(), script, append(slices.Clone(echoOnly), files.options()...)...)
	if got.err != nil {
		t.Fatalf("%v\n%s", got.err, got.stderr)
	}
	want := output.NeighbourTableUnread(hostileReason)
	caveats := caveatLines(t, readFile(t, files.jsonLines))
	if len(caveats) != 1 || caveats[0] != want {
		t.Fatalf("the caveats of the JSON lines = %+v, want the exact reason kept: %+v", caveats, want)
	}
	note := noteLabelOnScreen + output.Sanitise(want.Text)
	if !strings.HasSuffix(note, hostileReasonShown) {
		t.Fatalf("this test expects the note %q to end with the reason written out", note)
	}
	if said := strings.Count(got.stderr, note+"\n"); said != 1 {
		t.Errorf("standard error holds the note with its reason written out %d time(s), want once:\n%q", said, got.stderr)
	}
	for _, line := range strings.Split(got.stderr, "\n") {
		if line != output.Printable(line) {
			t.Errorf("a character a terminal could act on reached standard error raw: %q", line)
		}
		if strings.HasPrefix(line, "Note: every device answered") {
			t.Errorf("the reason forged a note of its own: %q", line)
		}
	}
	wantNotesToBeTheCaveats(t, "a reason with control characters", got.stderr, caveats)
	if text := readFile(t, files.text); !strings.Contains(strings.Join(strings.Fields(text), " "), strings.Join(strings.Fields(note), " ")) {
		t.Errorf("the readable report should show the reason as the screen does, %q:\n%s", note, text)
	}
}

// TestALongNoteIsCutAtTheSamePlaceOnTheScreenAndInTheReport runs the whole
// command on a machine whose neighbour table fails with a reason far longer
// than any note should be. The note on standard error and the closing note
// of the readable report are one text: both are cut by the one function
// that makes a note ready for a line (output.PrintedNote), at the same
// character, with the same mark, so the screen never prints whole what the
// report cuts. The JSON lines keep the whole reason, for a program.
func TestALongNoteIsCutAtTheSamePlaceOnTheScreenAndInTheReport(t *testing.T) {
	files := newReportFiles(t)
	reason := strings.TrimSpace(strings.Repeat("the table is busy ", 100))
	script := discover.Script{TableError: errors.New(reason)}
	got := wholeRun(context.Background(), t, siteNetworks(), script, append(slices.Clone(echoOnly), files.options()...)...)
	if got.err != nil {
		t.Fatalf("%v\n%s", got.err, got.stderr)
	}
	want := output.NeighbourTableUnread(reason)
	if caveats := caveatLines(t, readFile(t, files.jsonLines)); len(caveats) != 1 || caveats[0] != want {
		t.Fatalf("the caveats of the JSON lines = %+v, want the reason kept whole: %+v", caveats, want)
	}
	printed := output.PrintedNote(want.Text)
	if len(printed) >= len(want.Text) || !strings.HasSuffix(printed, "[...]") {
		t.Fatalf("this test expects a note that is cut and marked, and has %q", printed)
	}
	note := noteLabelOnScreen + printed
	if said := strings.Count(got.stderr, note+"\n"); said != 1 {
		t.Errorf("standard error holds the note, cut and marked, %d time(s), want once:\n%q", said, got.stderr)
	}
	if strings.Contains(got.stderr, want.Text) {
		t.Errorf("standard error holds the note whole, which the readable report does not:\n%q", got.stderr)
	}
	unwrapped := func(text string) string { return strings.Join(strings.Fields(text), " ") }
	for what, report := range map[string]string{"standard output": got.stdout, "the file named with -oN": readFile(t, files.text)} {
		if !strings.Contains(unwrapped(report), unwrapped(note)) {
			t.Errorf("the readable report on %s should give the note as the screen shows it, cut at the same character and marked:\n%s", what, report)
		}
	}
}
