package output

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

// Bounds of the widths the fuzz target tries.
const (
	fuzzMinWidth = 1
	fuzzMaxWidth = 300
)

// fuzzSeeds are the texts the fuzz target starts from: plain and hostile
// text, every way an escape can be begun and left unfinished, product
// identifiers, and a backslash before a character of several bytes, which a
// cut must never split.
var fuzzSeeds = []string{
	"", "plain text", hostile, `\`, `\x`, `\x1`, `\u{`, `\u{9b`, `\u{110000}`, `a\`, `\\`, `\\\`, `\n`, `\x1b`, `\u{202e}`,
	"cpe:2.3:a:v:p:1:*:*:*:*:*:*:*", `cpe:2.3:a:\`, "cpe:2.3:::::::::::", strings.Repeat("\x1b", 300), "\xed\xa0\x80",
	"\x95\x95\xa6\xa6\xa6\xa6\xbe\x9c\\\ud4f9\x1a\x92\u0635\xfb\u0300\x00",
	"\\\u0416", "\\x\u0416\u0416", "\\u{\u0416}", "\\\U0001f600",
	"\\\u041b\u0430\u0431._ipp._tcp.local",
}

// fuzzSeedLeads are how many letters stand before a seed, so that it meets
// the cut of a short field, of a long one and of the width asked for.
var fuzzSeedLeads = []int{0, 1, textShortLimit - 2, textShortLimit - 1, textShortLimit, textFieldLimit - 2, textFieldLimit - 1, textFieldLimit}

// FuzzUntrustedText feeds arbitrary text to everything that handles what a
// service sent. As an ordinary test it runs the seeds above; to search for
// more, run
//
//	go test ./internal/output -run '^$' -fuzz FuzzUntrustedText -fuzztime 30s
func FuzzUntrustedText(f *testing.F) {
	for _, seed := range fuzzSeeds {
		for _, lead := range fuzzSeedLeads {
			f.Add(strings.Repeat("a", lead)+seed+strings.Repeat("b", textShortLimit), textShortLimit)
		}
	}
	f.Fuzz(func(t *testing.T, text string, width int) {
		width = min(max(width, fuzzMinWidth), fuzzMaxWidth)
		clean := Sanitise(text)
		assertPrintable(t, []byte(clean), "")
		if back, whole := readBack(clean); !whole || back != text {
			t.Errorf("Sanitise(%q) = %q, which reads back as %q", text, clean, back)
		}
		if again := Printable(clean); again != clean {
			t.Errorf("the last check changed sanitised text %q to %q", clean, again)
		}
		cut := strings.TrimSuffix(bounded(text, width), truncationMark)
		if utf8.RuneCountInString(cut) > width || !strings.HasPrefix(clean, cut) {
			t.Errorf("bounded(%q, %d) = %q", text, width, cut)
		}
		if _, whole := readBack(cut); !whole {
			t.Errorf("bounded(%q, %d) = %q, which ends inside an escape", text, width, cut)
		}
		assertRowsAreWhole(t, clean, width)
		assertLastCheckHolds(t, text, width)
		if uri, ok := cpeURI(text); ok && !strings.HasPrefix(uri, cpeURIPrefix) {
			t.Errorf("cpeURI(%q) = %q", text, uri)
		}
		assertFormatsHold(t, text, width)
	})
}

// assertRowsAreWhole checks that text which holds printable characters only
// wraps into rows that join back to it, none of them cut inside a
// character.
func assertRowsAreWhole(t *testing.T, printable string, width int) {
	t.Helper()
	rows := wrapQuoted(printable, width)
	if strings.Join(rows, "") != printable {
		t.Errorf("wrapQuoted lost text: %q became %q", printable, rows)
	}
	for _, row := range rows {
		if !utf8.ValidString(row) {
			t.Errorf("wrapQuoted(%q, %d) split a character: %q", printable, width, row)
		}
	}
}

// assertLastCheckHolds checks the path of text that was never sanitised,
// which a record filled by hand can put where a quoted answer belongs: it
// leaves the last check printable, the check applied again changes nothing,
// and it is cut and wrapped between characters like any other.
func assertLastCheckHolds(t *testing.T, text string, width int) {
	t.Helper()
	held := Printable(text)
	assertPrintable(t, []byte(held), "")
	if again := Printable(held); again != held {
		t.Errorf("Printable applied twice changed %q to %q", held, again)
	}
	cut := strings.TrimSuffix(boundedQuoted(text, width), truncationMark)
	if !utf8.ValidString(cut) || utf8.RuneCountInString(cut) > width || !strings.HasPrefix(held, cut) {
		t.Errorf("boundedQuoted(%q, %d) = %q", text, width, cut)
	}
	assertRowsAreWhole(t, held, width)
}

// assertFormatsHold renders a report whose every string is text in every
// format and checks each stays safe and parses.
func assertFormatsHold(t *testing.T, text string, width int) {
	t.Helper()
	r := smallReport()
	poison(reflect.ValueOf(&r).Elem(), text, nil)
	var buf bytes.Buffer
	if err := WriteText(&buf, r, TextOptions{Detail: DetailFull, Width: width, Reasons: true}); err != nil {
		t.Fatal(err)
	}
	assertPrintable(t, buf.Bytes(), "\n")
	assertPrintable(t, render(t, FormatGrep, r), "\n\t")
	document := render(t, FormatXML, r)
	assertPrintable(t, document, "\n")
	if err := xml.Unmarshal(document, new(readerRun)); err != nil {
		t.Errorf("the XML document does not parse with %q in every field: %v", text, err)
	}
	page := htmlOf(t, r, TextOptions{Reasons: true})
	assertPrintable(t, page, "\n")
	assertSelfContained(t, page)
	assertHTMLKeepsItsShape(t, text)
	lines := renderLines(t, r)
	assertPrintable(t, lines, "\n")
	for _, line := range bytes.Split(bytes.TrimSuffix(lines, []byte("\n")), []byte("\n")) {
		if !json.Valid(line) {
			t.Errorf("a JSON line is not valid with %q in every field", text)
		}
	}
}

// assertHTMLKeepsItsShape renders the small report twice, once with text
// and once with a harmless word in every field but those that steer the
// layout, and checks that the two pages have the same elements: text can
// change what a page says and nothing else about it. Two texts change the
// elements by design and are left out: none at all, which leaves the lines
// of empty fields out, and a well-formed CVE identifier, which is linked.
func assertHTMLKeepsItsShape(t *testing.T, text string) {
	t.Helper()
	if text == "" || cveIdentifier.MatchString(text) {
		return
	}
	filled, harmless := smallReport(), smallReport()
	poison(reflect.ValueOf(&filled).Elem(), text, layoutFields)
	poison(reflect.ValueOf(&harmless).Elem(), "harmless", layoutFields)
	options := TextOptions{Reasons: true}
	got, want := shape(parsePage(t, htmlOf(t, filled, options))), shape(parsePage(t, htmlOf(t, harmless, options)))
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the HTML report has other elements with %q in its fields: %d, want %d", text, len(got), len(want))
	}
}
