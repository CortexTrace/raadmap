package output

import (
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"
)

// This file holds what every note shares, whoever words it: how one is
// added to a report, and how one is printed.

const (
	// NoteLabel opens every note that is printed on a line of its own: on
	// the screen while a run goes on, and among the closing notes of the
	// readable report. A note that wraps continues under its text, never
	// at the margin.
	NoteLabel = "Note: "
	// NoteOpening is NoteLabel without the space that ends it: the word
	// that is painted as the label of a note, in the report and on the
	// screen.
	NoteOpening = "Note:"
	// noteLimit is the most characters printed of one note, counted as
	// they are printed. A note is a sentence of RaadMap's own, but it can
	// carry words RaadMap did not write and cannot bound: the reason
	// something failed, in the words of whatever reported it. The limit is
	// the one of the command line at the head of the report.
	noteLimit = textCommandLimit
)

// AddNotef adds a closing note to the report. The format is a named
// constant of the package that words the note, kept in one known file of
// that package: its notes file, or, for the notices the sources of the
// vulnerability data ask for, the file of internal/vuln that holds them.
// There every note begins with a word and never with a value; the values go
// in args. A note is added here and nowhere else, so a test can read how
// every note begins (see internal/notetest).
func (r *Report) AddNotef(format string, args ...any) {
	r.Notes = append(r.Notes, fmt.Sprintf(format, args...))
}

// PrintedNote returns a note as it is printed after NoteLabel, on the
// screen and in the readable report alike: with a capital first letter
// (StartOfLine), with every character a terminal could act on written out
// and a backslash doubled (Sanitise), and cut to noteLimit characters with
// a mark where it was cut. Its result is sanitised text: the line it is put
// in goes through Printable, never through Sanitise again.
//
// It is the one place where a note is made ready for a line, so the screen
// and the report cannot show two different texts of one note: a note that
// is cut in one is cut at the same character in the other. The JSON lines
// and the XML document carry the sentence of a caveat whole, as they carry
// every exact value.
func PrintedNote(note string) string {
	return bounded(StartOfLine(note), noteLimit)
}

// NoteLines returns a note as the lines it is printed on at width columns:
// NoteLabel and the note (PrintedNote) on the first, and what does not fit
// on further lines under the note's text, as the closing notes of the
// readable report wrap. A width of zero or less keeps the note on one line,
// for a reader that is not a terminal and may search for a note whole.
func NoteLines(note string, width int) []string {
	text := PrintedNote(note)
	if width <= 0 {
		return []string{NoteLabel + text}
	}
	hang := utf8.RuneCountInString(NoteLabel)
	for slices.Contains(ownIndents, hang) {
		hang++
	}
	rows := wrapWords(text, max(width-hang, minValueWidth))
	lines := []string{strings.TrimRight(NoteLabel+rows[0], " ")}
	for _, row := range rows[1:] {
		lines = append(lines, strings.Repeat(" ", hang)+row)
	}
	return lines
}
