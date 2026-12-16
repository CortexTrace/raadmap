package output

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

// This file checks, through whole reports, the rule that a backslash a
// service sent is written as two (see Sanitise): that every value is
// sanitised once, neither skipped nor sanitised twice, and that no cut of a
// report splits a character after a backslash.

// Marks of the test that counts backslashes.
const (
	// backslashMark is a value with one backslash, followed by a letter no
	// escape uses, so it can be told from anything the report itself writes.
	backslashMark = `Zq\qZ`
	// backslashMarkWritten is how every sanitised format writes it.
	backslashMarkWritten = `Zq\\qZ`
	// backslashMarkResidue is what is left of the mark wherever its
	// backslash was written once (never sanitised) or four times (sanitised
	// twice), after every correct writing has been removed.
	backslashMarkResidue = `\q`
)

// quoteAnswers sets every quoted answer of a report to text as the scanner
// quotes it (Quote), which is how an answer always reaches a report.
func quoteAnswers(r *Report, text string) {
	quoted := Quote([]byte(text))
	for i := range r.Records {
		if r.Records[i].Evidence != nil {
			r.Records[i].Evidence.Data = quoted
		}
		for j := range r.Records[i].Answers {
			r.Records[i].Answers[j].Data = quoted
		}
	}
}

// reportsHolding returns the fixtures with every string set to text: the
// full report twice over (every string, and every string but those that
// steer the layout) and the report of local network discovery.
func reportsHolding(text string) map[string]Report {
	reports := map[string]Report{}
	for name, keep := range map[string]map[string]bool{"everything": nil, "steered": layoutFields} {
		r := fullReport()
		poison(reflect.ValueOf(&r).Elem(), text, keep)
		reports["full report, "+name] = r
	}
	devices := devicesReport()
	poison(reflect.ValueOf(&devices).Elem(), text, layoutFields)
	reports["devices"] = devices
	for name, r := range reports {
		quoteAnswers(&r, text)
		reports[name] = r
	}
	return reports
}

// sanitisedRenderings returns a report in every form that is sanitised: the
// text report under each set of options, the XML document and the line
// form. The JSON lines are left out, because JSON has its own exact
// encoding (TestJSONLinesAreSafeAndExact).
func sanitisedRenderings(t *testing.T, r Report) map[string][]byte {
	t.Helper()
	renderings := map[string][]byte{
		FormatXML:  render(t, FormatXML, r),
		FormatGrep: render(t, FormatGrep, r),
	}
	for i, options := range textOptionSets {
		var buf bytes.Buffer
		if err := WriteText(&buf, r, options); err != nil {
			t.Fatal(err)
		}
		renderings[FormatText+" with option set "+string(rune('1'+i))] = buf.Bytes()
	}
	return renderings
}

// TestEveryValueIsSanitisedOnce fills every string of a report with a value
// that holds one backslash and checks each sanitised format writes it with
// two, everywhere. A value that reaches a line without being sanitised
// would show one backslash, and a value sanitised twice would show four;
// either would mean a reader can no longer tell an escape from a service's
// own backslash.
func TestEveryValueIsSanitisedOnce(t *testing.T) {
	for name, r := range reportsHolding(backslashMark) {
		for format, out := range sanitisedRenderings(t, r) {
			text := string(out)
			if !strings.Contains(text, backslashMarkWritten) {
				t.Errorf("%s, %s: the value is nowhere written as %q", name, format, backslashMarkWritten)
			}
			residue := strings.ReplaceAll(text, backslashMarkWritten, "")
			if at := strings.Index(residue, backslashMarkResidue); at >= 0 {
				from := strings.LastIndex(residue[:at], "\n") + 1
				line, _, _ := strings.Cut(residue[from:], "\n")
				t.Errorf("%s, %s: a value was not sanitised exactly once; what is left of the line reads %q", name, format, line)
			}
		}
	}
}

// Positions the test of a cut moves a backslash through.
const (
	// cutMargin is how far either side of a limit the backslash is moved:
	// more than the longest escape.
	cutMargin = 12
)

// longCuts are the limits a report cuts a value at beyond textFieldLimit,
// up to which every position is tried: a condition or a summary, and the
// command line or a note.
var longCuts = []int{textFieldLimit * 2, textCommandLimit}

// cutLeads returns every number of letters to put before a backslash so
// that it meets each cut of a report: every position up to the limit of a
// long field, and those around each longer limit.
func cutLeads() []int {
	var leads []int
	for lead := 0; lead <= textFieldLimit+cutMargin; lead++ {
		leads = append(leads, lead)
	}
	for _, limit := range longCuts {
		for lead := limit - cutMargin; lead <= limit+cutMargin; lead++ {
			leads = append(leads, lead)
		}
	}
	return leads
}

// TestNoReportSplitsACharacterAfterABackslash is the cut of
// TestACutNeverSplitsACharacter seen from outside. A banner of letters, a
// backslash and a Cyrillic letter fills every string of a scan's report,
// and a name a device announced, with the same in it, every string of the
// report of local network discovery; the backslash stands at every distance
// from the start of the value that a cut can fall at. Every format must
// stay valid UTF-8 and printable: none may write half of the Cyrillic
// letter.
func TestNoReportSplitsACharacterAfterABackslash(t *testing.T) {
	cases := []struct {
		value  string
		report func() Report
	}{
		{"\\Ж", smallReport},
		{"\\Лаб._ipp._tcp.local", devicesReport},
	}
	tail := strings.Repeat("b", textCommandLimit)
	for _, lead := range cutLeads() {
		for _, c := range cases {
			r := c.report()
			poison(reflect.ValueOf(&r).Elem(), strings.Repeat("a", lead)+c.value+tail, layoutFields)
			for format, separators := range map[string]string{FormatText: "\n", FormatGrep: "\n\t", FormatXML: "\n"} {
				out := render(t, format, r)
				if !utf8.Valid(out) {
					t.Fatalf("with the backslash after %d letters, the %s report is not valid UTF-8: a cut split a character", lead, format)
				}
				assertPrintable(t, out, separators)
			}
		}
	}
}
