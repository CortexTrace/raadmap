package main

import (
	"html"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/cortextrace/raadmap/internal/doclab"
)

// This file finds what the prose of a page quotes, for the check of the
// quotations (docs_quotes_test.go). A page sets a quotation apart in one of
// three ways, and each is read:
//
//   - inline code, between backticks;
//   - an element of HTML that shows as inline code does, or that puts
//     quotation marks round its text (quotingElements);
//   - double quotation marks, in every style: the straight mark, the
//     curly marks, the low marks, the angle marks and the rest of
//     doubleQuotationMarks, typed as they are or as a character reference
//     of HTML ("&quot;", "&ldquo;", "&#171;").
//
// Two things are not read: single marks, which are apostrophes too, and
// emphasis.

// doubleQuotationMarks holds every character Unicode names as a double
// quotation mark, each with its name in the standard.
const doubleQuotationMarks = "\u0022" + // QUOTATION MARK, the straight one
	"\u00AB" + // LEFT-POINTING DOUBLE ANGLE QUOTATION MARK
	"\u00BB" + // RIGHT-POINTING DOUBLE ANGLE QUOTATION MARK
	"\u201C" + // LEFT DOUBLE QUOTATION MARK
	"\u201D" + // RIGHT DOUBLE QUOTATION MARK
	"\u201E" + // DOUBLE LOW-9 QUOTATION MARK
	"\u201F" + // DOUBLE HIGH-REVERSED-9 QUOTATION MARK
	"\u275D" + // HEAVY DOUBLE TURNED COMMA QUOTATION MARK ORNAMENT
	"\u275E" + // HEAVY DOUBLE COMMA QUOTATION MARK ORNAMENT
	"\u2E42" + // DOUBLE LOW-REVERSED-9 QUOTATION MARK
	"\u301D" + // REVERSED DOUBLE PRIME QUOTATION MARK
	"\u301E" + // DOUBLE PRIME QUOTATION MARK
	"\u301F" + // LOW DOUBLE PRIME QUOTATION MARK
	"\uFF02" + // FULLWIDTH QUOTATION MARK
	"\U0001F676" + // SANS-SERIF HEAVY DOUBLE TURNED COMMA QUOTATION MARK ORNAMENT
	"\U0001F677" + // SANS-SERIF HEAVY DOUBLE COMMA QUOTATION MARK ORNAMENT
	"\U0001F678" // SANS-SERIF HEAVY LOW DOUBLE COMMA QUOTATION MARK ORNAMENT

// betweenMarks returns every stretch of a text that stands between one
// double quotation mark and the next, whichever marks they are.
//
// No mark is taken for one that only opens or only closes, because the
// styles do not agree: the mark that opens a quotation in English closes
// one in German, and Swedish uses one mark for both. Nor are the marks
// paired off, two by two, because one stray mark would then turn every
// quotation after it in the paragraph into the gap between two. So the
// words between a closing mark and the next opening one are returned as
// well. That costs nothing: the check holds only what is a line of the
// examples, and words between two quotations seldom are.
func betweenMarks(text string) []string {
	var stretches []string
	// after is where the text after the last mark begins, or -1 before
	// the first mark.
	after := -1
	for at, char := range text {
		if !strings.ContainsRune(doubleQuotationMarks, char) {
			continue
		}
		if after >= 0 && at > after {
			stretches = append(stretches, text[after:at])
		}
		after = at + utf8.RuneLen(char)
	}
	return stretches
}

// quotingElements are the elements of HTML that set a quotation apart
// inside a line: four that show their text as inline code does, and "q",
// which a browser puts quotation marks round.
var quotingElements = []string{"code", "samp", "kbd", "tt", "q"}

// How the prose sets a quotation apart, and where one paragraph ends.
var (
	inlineCode = regexp.MustCompile("`([^`]+)`")
	// inElement matches one of quotingElements with its text, in any
	// capitals and with any attributes.
	inElement = regexp.MustCompile(`(?is)<(?:` + strings.Join(quotingElements, "|") +
		`)(?:\s[^>]*)?>(.*?)</(?:` + strings.Join(quotingElements, "|") + `)\s*>`)
	paragraphEnd = regexp.MustCompile(`\n[ \t]*\n`)
)

// quotations returns what the prose of a page quotes: the text of every
// piece of inline code and, outside inline code, the text of every one of
// quotingElements and every stretch between two double quotation marks.
// Each is given with its words joined by single spaces and the times a run
// measures replaced, as the examples are.
//
// Outside inline code a character reference of HTML is read as the
// character it stands for, as a browser shows it, so a mark written as a
// reference is a mark. A quotation does not go on past the end of its
// paragraph, so that a stray mark cannot unsettle the rest of the page.
func quotations(page string) []string {
	var quoted []string
	add := func(text string) {
		if text = flatExample(text); text != "" {
			quoted = append(quoted, text)
		}
	}
	for _, paragraph := range paragraphEnd.Split(doclab.Prose(page), -1) {
		for _, match := range inlineCode.FindAllStringSubmatch(paragraph, -1) {
			add(match[1])
		}
		shown := html.UnescapeString(inlineCode.ReplaceAllString(paragraph, " "))
		for _, match := range inElement.FindAllStringSubmatch(shown, -1) {
			add(match[1])
		}
		for _, stretch := range betweenMarks(shown) {
			add(stretch)
		}
	}
	return quoted
}

// quotedStyles are ways a page may set the same words apart as a
// quotation, by what each is called. Each has "%s" where the words go.
var quotedStyles = map[string]string{
	"inline code":                              "It reads `%s` there.",
	"straight marks":                           `It reads "%s" there.`,
	"curly marks, as English sets them":        "It reads \u201C%s\u201D there.",
	"low and high marks, as German sets them":  "It reads \u201E%s\u201C there.",
	"low and high marks, as Polish sets them":  "It reads \u201E%s\u201D there.",
	"one mark for both, as Swedish sets them":  "It reads \u201D%s\u201D there.",
	"reversed high marks":                      "It reads \u201F%s\u201D there.",
	"angle marks, as French sets them":         "It reads \u00AB\u00A0%s\u00A0\u00BB there.",
	"angle marks with narrow spaces":           "It reads \u00AB\u202F%s\u202F\u00BB there.",
	"angle marks, as Swiss printers set them":  "It reads \u00AB%s\u00BB there.",
	"angle marks pointing inwards":             "It reads \u00BB%s\u00AB there.",
	"low reversed marks":                       "It reads \u2E42%s\u201D there.",
	"prime marks":                              "It reads \u301D%s\u301E there.",
	"prime marks, the closing one low":         "It reads \u301D%s\u301F there.",
	"full-width marks":                         "It reads \uFF02%s\uFF02 there.",
	"heavy ornaments":                          "It reads \u275D%s\u275E there.",
	"heavy sans-serif ornaments":               "It reads \U0001F676%s\U0001F677 there.",
	"a low sans-serif ornament to open":        "It reads \U0001F678%s\U0001F677 there.",
	"a curly mark to open, a straight to end":  "It reads \u201C%s\" there.",
	"straight marks, written as references":    "It reads &quot;%s&quot; there.",
	"curly marks, written as references":       "It reads &ldquo;%s&rdquo; there.",
	"low marks, written as references":         "It reads &bdquo;%s&ldquo; there.",
	"angle marks, written as references":       "It reads &laquo;%s&raquo; there.",
	"marks written as numbered references":     "It reads &#8220;%s&#x201D; there.",
	"marks over a wrapped line":                "It reads \u201C%s\u201D\nthere.",
	"marks after a stray mark":                 "A 5\" disc. It reads \u201C%s\u201D there.",
	"marks after another quotation":            "The \u201Cfirst\u201D. It reads \u201C%s\u201D there.",
	"an element of code":                       "It reads <code>%s</code> there.",
	"an element of code in capitals":           "It reads <CODE>%s</CODE> there.",
	"an element of code with an attribute":     `It reads <code class="line">%s</code> there.`,
	"an element of sample output":              "It reads <samp>%s</samp> there.",
	"an element of typed keys":                 "It reads <kbd>%s</kbd> there.",
	"an element of typewriter text":            "It reads <tt>%s</tt> there.",
	"an element of quotation":                  "It reads <q>%s</q> there.",
	"an element of quotation with a reference": `It reads <q cite="x">%s</q> there.`,
}

// TestAQuotationIsFoundInEveryStyle sets the same words apart in each of
// quotedStyles and checks that quotations returns them, whole and without
// the marks or the spaces a style puts inside its marks.
func TestAQuotationIsFoundInEveryStyle(t *testing.T) {
	const words = "Note: The scan ruled out 3 record(s)"
	for style, page := range quotedStyles {
		page = strings.Replace(page, "%s", words, 1)
		if found := quotations("# A page\n\n" + page + "\n"); !slices.Contains(found, words) {
			t.Errorf("%s: the quotations found in %q are %q, want %q among them", style, page, found, words)
		}
	}
}

// TestEveryDoubleQuotationMarkOpensAndClosesAQuotation pairs every mark
// of doubleQuotationMarks with every other, and with itself, and checks
// that the words between the two are found.
func TestEveryDoubleQuotationMarkOpensAndClosesAQuotation(t *testing.T) {
	const words = "3 open, 7 closed"
	if marks := utf8.RuneCountInString(doubleQuotationMarks); marks != wantMarks {
		t.Fatalf("doubleQuotationMarks holds %d marks, want %d", marks, wantMarks)
	}
	for _, opening := range doubleQuotationMarks {
		for _, closing := range doubleQuotationMarks {
			page := "Before " + string(opening) + words + string(closing) + " after.\n"
			if found := quotations(page); !slices.Equal(found, []string{words}) {
				t.Errorf("the quotations found in %q are %q, want only %q", page, found, words)
			}
		}
	}
}

// wantMarks is how many double quotation marks Unicode names.
const wantMarks = 17

// TestWhatIsNotAQuotationIsNotFound checks what quotations leaves alone:
// words between single marks, which are apostrophes too, a mark with no
// second mark in its paragraph, marks with nothing between them, marks
// inside inline code, which are part of what the code quotes, and a block
// of output. It also checks that the words between two quotations are
// returned with them, as betweenMarks says.
func TestWhatIsNotAQuotationIsNotFound(t *testing.T) {
	for what, c := range map[string]struct {
		page string
		want []string
	}{
		"single marks":                  {"It's the scan's \u2018own\u2019 word.\n", nil},
		"a mark alone in its paragraph": {"A 5\" disc.\n\nAnother paragraph\" here.\n", nil},
		"marks with nothing between":    {"Empty \"\" marks, and \u201C \u201D too.\n", []string{"marks, and"}},
		"two quotations and the gap":    {"Both \"one\" and \u00ABtwo\u00BB.\n", []string{"one", "and", "two"}},
		"marks inside inline code":      {"The key `\"host\":\"127.0.0.1\"` is first.\n", []string{`"host":"127.0.0.1"`}},
		"a reference inside code":       {"Write `&quot;` for a mark.\n", []string{"&quot;"}},
		"a block of output":             {"Before.\n```text\n\"shown\"\n```\nAfter.\n", nil},
	} {
		if found := quotations(c.page); !slices.Equal(found, c.want) {
			t.Errorf("%s: the quotations found in %q are %q, want %q", what, c.page, found, c.want)
		}
	}
}
