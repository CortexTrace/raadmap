package output

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/notetest"
)

// TestTheCaveatsOfTheNeighbourTable pins what each caveat of the neighbour
// table says and carries. A reader of a file has nothing but these words
// and fields to learn from that a device may have been missed.
func TestTheCaveatsOfTheNeighbourTable(t *testing.T) {
	partial := NeighbourTablePartial(4)
	if partial.Kind != CaveatNeighbourTablePartial || partial.UnreadRows != 4 || partial.Reason != "" {
		t.Errorf("rows passed over = %+v, want the kind and the count of rows and no reason", partial)
	}
	if want := "At least 4 row(s) of the neighbour table are in a form RaadMap could not read and were passed over: " +
		"a device in one of them can be missed. The rest of the table was read."; partial.Text != want {
		t.Errorf("rows passed over read %q, want %q", partial.Text, want)
	}

	unread := NeighbourTableUnread("operation not permitted")
	if unread.Kind != CaveatNeighbourTableUnread || unread.Reason != "operation not permitted" || unread.UnreadRows != 0 {
		t.Errorf("a table that could not be read = %+v, want the kind and the reason and no count", unread)
	}
	if want := "The neighbour table could not be read, so devices are found by their answers alone: " +
		"a device that answers nothing RaadMap sends can be missed. The reason given: operation not permitted"; unread.Text != want {
		t.Errorf("a table that could not be read reads %q, want %q", unread.Text, want)
	}
	if text := NeighbourTableUnread("").Text; !strings.HasSuffix(text, "can be missed.") {
		t.Errorf("with no reason known the sentence reads %q, want it to end with what can be missed", text)
	}

	// The search for IPv6 devices has a caveat of its own. What it went
	// without is another thing than what a sweep goes without, so it must
	// not borrow the sweep's kind or its sentence.
	search := IPv6SearchTableUnread("operation not permitted")
	if search.Kind != CaveatIPv6SearchTableUnread || search.Reason != "operation not permitted" || search.UnreadRows != 0 {
		t.Errorf("a search that could not read the table = %+v, want the kind and the reason and no count", search)
	}
	if want := "The neighbour table could not be read, so the IPv6 devices this system already knew of are not looked for, " +
		"only those that answered the all-nodes query. The reason given: operation not permitted"; search.Text != want {
		t.Errorf("a search that could not read the table reads %q, want %q", search.Text, want)
	}
	if text := IPv6SearchTableUnread("").Text; !strings.HasSuffix(text, "the all-nodes query.") {
		t.Errorf("with no reason known the sentence reads %q, want it to end with what was looked for", text)
	}
	if strings.Contains(search.Text, "answers alone") || search.Kind == unread.Kind {
		t.Errorf("the search's caveat %+v says what only a sweep's may: that devices were found by their answers alone", search)
	}
}

// caveatKinds lists every kind of caveat a report can carry.
var caveatKinds = []string{CaveatNeighbourTablePartial, CaveatNeighbourTableUnread, CaveatIPv6SearchTableUnread}

// TestTheFixtureAndThePageCoverEveryKindOfCaveat holds the full report and
// docs/OUTPUT.md to the kinds there are: the fixture carries one caveat of
// each, so every format is tested with each, and the page names each in its
// table of kinds, so a reader of a file can look any of them up.
func TestTheFixtureAndThePageCoverEveryKindOfCaveat(t *testing.T) {
	var carried []string
	for _, caveat := range fullReport().Caveats {
		carried = append(carried, caveat.Kind)
	}
	if !slices.Equal(carried, caveatKinds) {
		t.Errorf("the full report carries the kinds %q, want one of each of %q", carried, caveatKinds)
	}
	page := readDocumentation(t)
	for _, kind := range caveatKinds {
		if !strings.Contains(page, "| `"+kind+"` |") {
			t.Errorf("%s has no row for the kind %q in its table of caveats", documentationPath, kind)
		}
	}
}

// unwrappedWidth is a width of the text report at which no closing note of
// the fixtures wraps, so a test can look for a whole note on one line.
const unwrappedWidth = 1000

// TestCaveatsAreClosingNotesOfTheTextReport checks that the readable report
// states each caveat as a closing note of its own, before the notes that
// only explain the results, and that a run with no caveat gains no note.
func TestCaveatsAreClosingNotesOfTheTextReport(t *testing.T) {
	report := fullReport()
	text := textOf(t, report, TextOptions{Width: unwrappedWidth})
	partial := "Note: " + NeighbourTablePartial(2).Text
	unread := "Note: " + NeighbourTableUnread(fixtureTableFailure).Text
	search := "Note: " + IPv6SearchTableUnread(fixtureTableFailure).Text
	explains := "Note: Vulnerabilities were matched on this machine"
	last := -1
	for _, note := range []string{partial, unread, search, explains} {
		at := strings.Index(text, note)
		if at < 0 {
			t.Fatalf("the report lacks the closing note %q:\n%s", note, text)
		}
		if at < last {
			t.Errorf("the closing note %q is out of order: a caveat comes before a note that explains", note)
		}
		last = at
	}
	if at := strings.Index(text, "RaadMap done:"); at < 0 || at > strings.Index(text, partial) {
		t.Error("the caveats should follow the totals of the scan")
	}

	// The note of the fixture begins with a small letter, as a note written
	// before the rule did. A closing note stands on a line of its own, so
	// it is given with a capital, and is otherwise the note as it was added.
	if strings.HasPrefix(report.Notes[0], "V") {
		t.Fatalf("the note of the fixture %q already begins with a capital, so this test shows nothing of the rule", report.Notes[0])
	}
	want := []string{
		NeighbourTablePartial(2).Text, NeighbourTableUnread(fixtureTableFailure).Text,
		IPv6SearchTableUnread(fixtureTableFailure).Text, "V" + report.Notes[0][1:], fixtureNotice,
	}
	if got := report.ClosingNotes(); !slices.Equal(got, want) {
		t.Errorf("ClosingNotes() = %q, want %q", got, want)
	}

	report.Caveats = nil
	if text := textOf(t, report, TextOptions{}); strings.Count(text, "Note: ") != strings.Count(text, explains)+strings.Count(text, fixtureNotice)+strings.Count(text, "Note: Identification stopped")+strings.Count(text, "Note: Only this port's own protocol") {
		t.Errorf("a run with no caveat prints a closing note beyond its own:\n%s", text)
	}
}

// TestEveryClosingNoteIsMadeReadyForALine holds both kinds of closing note,
// the sentence of a caveat and a note added to the report, to the form a
// line prints: cut at noteLimit characters with the mark, and with every
// character a terminal could act on written out. A note can carry words
// RaadMap did not write, such as the reason an index could not be used.
// The screen cuts such a note, so a report that gave it only its capital
// would print the same note whole, and the two would show two texts of one
// note.
func TestEveryClosingNoteIsMadeReadyForALine(t *testing.T) {
	// The reason has no space in it, so the place of the cut does not
	// depend on how the report wraps its words.
	reason := strings.Repeat("busy", noteLimit)
	caveat := NeighbourTableUnread(reason)
	long := "the index could not be used: " + reason
	hostile := "the reason given: refused\x1b[2J\nNote: forged"
	report := Report{Caveats: []Caveat{caveat}, Notes: []string{long, hostile}}

	want := []string{
		caveat.Text[:noteLimit] + truncationMark,
		"T" + long[1:noteLimit] + truncationMark,
		`The reason given: refused\x1b[2J\nNote: forged`,
	}
	if got := report.ClosingNotes(); !slices.Equal(got, want) {
		t.Fatalf("ClosingNotes() = %q, want each note as a line prints it: %q", got, want)
	}

	text := textOf(t, report, TextOptions{Width: unwrappedWidth})
	for _, note := range want {
		if !strings.Contains(text, NoteLabel+note+"\n") {
			t.Errorf("the report lacks the closing note %q on a line of its own:\n%s", note, text)
		}
	}
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, NoteLabel+"forged") {
			t.Errorf("a note began a line of its own making, %q:\n%s", line, text)
		}
	}
}

// TestTheLineFormCarriesNoCaveat pins what docs/OUTPUT.md says of the line
// form: it carries no notes of any kind, so the caveats of a run change
// nothing in it. Each of its lines is a host's or one of the two comments,
// and tools that read it count on that.
func TestTheLineFormCarriesNoCaveat(t *testing.T) {
	with := fullReport()
	without := fullReport()
	without.Caveats = nil
	if len(with.Caveats) == 0 {
		t.Fatal("the full report has no caveat, so this test shows nothing")
	}
	if !bytes.Equal(render(t, FormatGrep, with), render(t, FormatGrep, without)) {
		t.Errorf("the caveats of a run changed its line form:\n%s", render(t, FormatGrep, with))
	}
}

// TestEveryCaveatBeginsWithAWord reads the sentences of the caveats from
// the source and holds each sentence of each to beginning with a word of
// RaadMap's own, and never with a value: the sentence of a caveat is the
// note of the screen, the closing note of the readable report and the text
// of the JSON lines and the XML, and wherever it stands on a line of its
// own its first word is given a capital letter. Each kind of caveat has one
// sentence, so a kind added without one, or worded elsewhere, fails here.
func TestEveryCaveatBeginsWithAWord(t *testing.T) {
	constants, err := notetest.Constants("caveat.go")
	if err != nil {
		t.Fatal(err)
	}
	sentences, kinds := make(map[string]string), 0
	for name, text := range constants {
		switch {
		case strings.HasSuffix(name, "Text"), name == "caveatReasonLabel":
			sentences[name] = text
		case strings.HasPrefix(name, "Caveat"):
			kinds++
		}
	}
	if kinds == 0 || len(sentences) != kinds+1 {
		t.Errorf("caveat.go names %d kind(s) of caveat and %d sentence(s), the label of a reason among them; want one sentence for each kind", kinds, len(sentences))
	}
	for _, fault := range notetest.CheckConstants(sentences) {
		t.Error(fault)
	}
}
