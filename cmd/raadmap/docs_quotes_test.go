package main

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/doclab"
)

// The prose of the documentation quotes its examples: a heading of a report
// with its counts, a closing note, a condition, a field of the line form.
// A quotation is text written by hand, so it is held to the examples here,
// which a run holds in their turn (TestDocumentedExamplesAreRuns).
//
// Which quotations to hold is worked out from what the examples print, on
// every page alike, and never from a list of how a quoted line may begin.
// A quotation is taken for one of the examples' own lines when either
// holds:
//
//   - it opens with a label of the examples: the words a line of an
//     example, or a field of one where tabs part its fields, begins with,
//     up to its first colon or opening bracket ("Note: ", "Condition: ",
//     "Vulnerabilities (", "OS: "), or
//   - it carries a figure, and its words, with any number in place of each
//     figure, are words an example prints.
//
// A line or a count the program starts printing tomorrow is therefore held
// from the day an example shows it. Such a quotation must then be printed
// by an example word for word: "Condition: applies only on Alpine, which
// this scan did establish." opens with a label and is no example's line,
// so it is reported, on whichever page it stands. And when it carries a
// figure, no example may print the same words with just one figure
// changed: if one did, that figure could be wrong on the page and still be
// found, as "1 ruled out, known to be exploited" would be where the line it
// describes reads 2.
//
// A quotation that is held also begins and ends with a whole word of the
// example (docs_quote_words_test.go), so a line cut short in the middle of
// a word, or of a version, is reported.
//
// How a quotation is found in the prose, and what is not read, is in
// docs_quote_marks_test.go.

// printed is what the examples of the documentation print, gathered for
// the check of the quotations.
type printed struct {
	// text holds what every example shows, one example to a line, each
	// with its words joined by single spaces and the times a run measures
	// replaced.
	text string
	// labels holds the label of every line and field the examples print
	// that opens with one; see labelOf.
	labels map[string]bool
	// insideWord says, for each place between two bytes of text, whether
	// a word of the examples goes on across it; see wordInsides.
	insideWord []bool
}

// labelPattern matches the label a line opens with: words (letters, with
// spaces, hyphens and apostrophes among them) and then a colon and a space,
// or an opening bracket.
var labelPattern = regexp.MustCompile(`^[A-Za-z][A-Za-z '-]*?(?:: |\()`)

// fieldSeparator parts the fields of a line of the line form,
// each of which opens with a label of its own ("Ports: ", "OS: ").
const fieldSeparator = "\t"

// labelOf returns the label a line begins with: its words up to the first
// colon or opening bracket, as "Note: ", "Condition: " and
// "Vulnerabilities (" are. It returns "" for a line that opens with
// anything else: a figure, an identifier, a port, a sentence with a comma.
//
// A long sentence of a report wraps, and the line it wraps onto begins
// with whatever words the wrap left there. Most are no label ("port ",
// "and "), because no colon or bracket ends them, and taking those for
// one would hold every quotation that happens to begin with the same
// common word. A wrap that does leave words and a colon at the start of a
// line ("them is known to be exploited: ") is taken for a label, which
// costs nothing: a quotation that opens with those words quotes that
// sentence.
func labelOf(line string) string {
	return labelPattern.FindString(line)
}

// labelsOf returns the labels of one example: that of each of its lines
// and, where tabs part a line into fields, of each field.
func labelsOf(shown string) []string {
	var labels []string
	for _, line := range strings.Split(shown, "\n") {
		for _, field := range strings.Split(line, fieldSeparator) {
			if label := labelOf(flat(field)); label != "" {
				labels = append(labels, label)
			}
		}
	}
	return labels
}

// printedBy gathers what a set of examples print. Each is given as its page
// shows it.
func printedBy(examples []string) printed {
	found := printed{labels: map[string]bool{}}
	var texts []string
	for _, shown := range examples {
		shown = withoutMeasuredTimes(shown)
		texts = append(texts, flat(shown))
		for _, label := range labelsOf(shown) {
			found.labels[label] = true
		}
	}
	found.text = strings.Join(texts, "\n")
	found.insideWord = wordInsides(found.text)
	return found
}

// gatherPrinted reads every example of every page under root.
func gatherPrinted(t *testing.T, root string) printed {
	t.Helper()
	var shown []string
	for _, name := range documentationPages(t, root) {
		examples, err := doclab.Examples(readPage(t, root, name))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, example := range examples {
			shown = append(shown, example.Shown)
		}
	}
	return printedBy(shown)
}

// span is a stretch of a text, from the byte at start up to the byte
// before end.
type span struct{ start, end int }

// figuresOf returns where the figures of a text are. A figure is a whole
// number that counts something: it stands as a word of its own, at the
// start or after a space or an opening bracket, and a word follows it, as
// in "3 open", "(1 up)" and "2 ruled out". A version, an address, a date, a
// score and a port with its protocol are not figures.
func figuresOf(text string) []span {
	var figures []span
	for i := 0; i < len(text); i++ {
		if !isDigit(text[i]) {
			continue
		}
		start := i
		for i < len(text) && isDigit(text[i]) {
			i++
		}
		if opensWord(text, start) && wordFollows(text, i) {
			figures = append(figures, span{start, i})
		}
	}
	return figures
}

// isDigit reports whether a byte is a decimal digit.
func isDigit(b byte) bool { return b >= '0' && b <= '9' }

// opensWord reports whether a number that begins at start stands at the
// beginning of a word.
func opensWord(text string, start int) bool {
	return start == 0 || text[start-1] == ' ' || text[start-1] == '('
}

// wordFollows reports whether a space and then a word, or a bracket that
// opens one, follow the number that ends before end.
func wordFollows(text string, end int) bool {
	if end+1 >= len(text) || text[end] != ' ' {
		return false
	}
	next := text[end+1]
	return next == '(' || (next >= 'a' && next <= 'z') || (next >= 'A' && next <= 'Z')
}

// The parts of the pattern that finds a quotation's words with any figures.
const (
	// anyFigure stands where a figure of the quotation was.
	anyFigure = `[0-9]+`
	// beforeFigure is what may stand before a figure that opens the
	// quotation: the start of an example or what opensWord allows.
	beforeFigure = `(?:^|[ (\n])`
)

// printings returns every text the examples print that has the
// quotation's words, whatever numbers stand where its figures are. The
// quotation itself is among them when the examples print it.
func (p printed) printings(quote string, figures []span) []string {
	var pattern strings.Builder
	if figures[0].start == 0 {
		pattern.WriteString(beforeFigure)
	}
	pattern.WriteString("(")
	last := 0
	for _, figure := range figures {
		pattern.WriteString(regexp.QuoteMeta(quote[last:figure.start]) + anyFigure)
		last = figure.end
	}
	pattern.WriteString(regexp.QuoteMeta(quote[last:]) + ")")
	var found []string
	for _, match := range regexp.MustCompile(pattern.String()).FindAllStringSubmatch(p.text, -1) {
		if !slices.Contains(found, match[1]) {
			found = append(found, match[1])
		}
	}
	return found
}

// differingFigures returns how many of their figures two printings of the
// same words differ in.
func differingFigures(a, b string) int {
	figuresA, figuresB := figuresOf(a), figuresOf(b)
	differing := 0
	for i := range min(len(figuresA), len(figuresB)) {
		if a[figuresA[i].start:figuresA[i].end] != b[figuresB[i].start:figuresB[i].end] {
			differing++
		}
	}
	return differing
}

// What is wrong with a quotation that is held. Each takes the quotation
// first.
const (
	faultNotPrinted = "quotes %q, which no example prints; the examples give those words as %q"
	faultLabel      = "quotes %q, which opens with a label of the examples (%q) and then is not what any " +
		"example prints: quote the line as an example prints it or its label alone, and say in words " +
		"what no example shows"
	faultOneFigure = "quotes %q, and an example also prints %q, the same words with one figure changed, " +
		"so a wrong figure here could not be told from a right one: quote more of the line, until " +
		"no example prints the quoted words with just one figure changed, or write N for a figure " +
		"that stands for every such line"
	faultCutShort = "quotes %q, which the examples print only as part of %q: a quotation begins and " +
		"ends with a whole word of the example, so quote the word whole or stop before it"
)

// faultOf holds one quotation to the examples. It returns what is wrong
// with it, or "" when nothing is, and whether the quotation is held at all:
// one that neither opens with a label of the examples nor carries a figure
// with the words of an example is not taken for a line of theirs, and is
// left alone.
func (p printed) faultOf(quote string) (fault string, held bool) {
	figures := figuresOf(quote)
	if len(figures) == 0 {
		return p.labelFault(quote)
	}
	label := labelOf(quote)
	printings := p.printings(quote, figures)
	switch {
	case len(printings) == 0 && !p.labels[label]:
		return "", false
	case len(printings) == 0:
		return fmt.Sprintf(faultLabel, quote, label), true
	case !slices.Contains(printings, quote):
		return fmt.Sprintf(faultNotPrinted, quote, printings), true
	}
	if fault := p.cutFault(quote); fault != "" {
		return fault, true
	}
	for _, other := range printings {
		if differingFigures(quote, other) == 1 {
			return fmt.Sprintf(faultOneFigure, quote, other), true
		}
	}
	return "", true
}

// labelFault holds a quotation that carries no figure. It is held when it
// opens with a label of the examples, and must then be words an example
// prints, as they stand and whole.
func (p printed) labelFault(quote string) (fault string, held bool) {
	label := labelOf(quote)
	switch {
	case !p.labels[label]:
		return "", false
	case !strings.Contains(p.text, quote):
		return fmt.Sprintf(faultLabel, quote, label), true
	}
	return p.cutFault(quote), true
}

// heldQuotations is what the check of the quotations found on the pages
// under one root.
type heldQuotations struct {
	// faults has one message for each quotation that is wrong, which
	// begins with the name of its page.
	faults []string
	// counted are the quotations held that carry a figure, and labelled
	// are those held for their label alone.
	counted, labelled []string
}

// examineQuotations holds what the prose of every page under root quotes
// to the examples of those pages.
func examineQuotations(t *testing.T, root string) heldQuotations {
	t.Helper()
	examples := gatherPrinted(t, root)
	var found heldQuotations
	for _, name := range documentationPages(t, root) {
		for _, quote := range quotations(readPage(t, root, name)) {
			fault, held := examples.faultOf(quote)
			switch {
			case !held:
				continue
			case len(figuresOf(quote)) > 0:
				found.counted = append(found.counted, quote)
			default:
				found.labelled = append(found.labelled, quote)
			}
			if fault != "" {
				found.faults = append(found.faults, name+" "+fault)
			}
		}
	}
	return found
}

// The least the check of the quotations must find on the real pages. Fewer
// means the way quotations are found is broken, not that the pages stopped
// quoting.
const (
	leastCounted  = 8
	leastLabelled = 8
)

// TestDocumentationQuotesTheExamplesWordForWord keeps what the prose of
// every page quotes from the examples equal to the examples. It reads the
// examples off the pages; TestDocumentedExamplesAreRuns holds those to a
// run.
func TestDocumentationQuotesTheExamplesWordForWord(t *testing.T) {
	found := examineQuotations(t, repositoryRoot)
	for _, fault := range found.faults {
		t.Error(fault)
	}
	t.Logf("%d quotations held for a figure and %d for a label alone", len(found.counted), len(found.labelled))
	if len(found.counted) < leastCounted || len(found.labelled) < leastLabelled {
		t.Fatalf("only %d quotations were held for a figure and %d for a label alone; want at least %d and %d",
			len(found.counted), len(found.labelled), leastCounted, leastLabelled)
	}
}

// bumped returns a quotation with one of its figures raised by one.
func bumped(quote string, figure span) string {
	var number int
	fmt.Sscan(quote[figure.start:figure.end], &number)
	return fmt.Sprintf("%s%d%s", quote[:figure.start], number+1, quote[figure.end:])
}

// TestNoQuotedFigureCanChangeUnseen changes every figure of every quotation
// the real pages are held to, one at a time, and checks that each change is
// reported. A figure that could be raised by one without a fault would be a
// figure nothing holds.
func TestNoQuotedFigureCanChangeUnseen(t *testing.T) {
	examples := gatherPrinted(t, repositoryRoot)
	changes := 0
	for _, quote := range examineQuotations(t, repositoryRoot).counted {
		for _, figure := range figuresOf(quote) {
			changed := bumped(quote, figure)
			changes++
			if fault, held := examples.faultOf(changed); !held || fault == "" {
				t.Errorf("%q with one figure changed, %q, is not reported (held: %t)", quote, changed, held)
			}
		}
	}
	if changes < leastCounted {
		t.Fatalf("only %d figures were changed; the quotations are not being found", changes)
	}
}

// wordNoExamplePrints stands where a word of a quotation was, in
// TestNoLabelledQuotationCanChangeUnseen. No report has it.
const wordNoExamplePrints = "zzunprinted"

// TestNoLabelledQuotationCanChangeUnseen changes every word after the label
// of every quotation of the real pages that opens with one, whether it
// carries a figure or not, one word at a time, and checks that each change
// is reported. A word that could change without a fault, as "did not
// establish" becoming "did establish" would be, is a word nothing holds.
func TestNoLabelledQuotationCanChangeUnseen(t *testing.T) {
	examples := gatherPrinted(t, repositoryRoot)
	found := examineQuotations(t, repositoryRoot)
	changes := 0
	for _, quote := range slices.Concat(found.labelled, found.counted) {
		label := labelOf(quote)
		if !examples.labels[label] {
			continue
		}
		words := strings.Fields(quote[len(label):])
		for i := range words {
			changed := label + strings.Join(slices.Replace(slices.Clone(words), i, i+1, wordNoExamplePrints), " ")
			changes++
			if fault, held := examples.faultOf(changed); !held || fault == "" {
				t.Errorf("%q with one word changed, %q, is not reported (held: %t)", quote, changed, held)
			}
		}
	}
	if changes < leastLabelled {
		t.Fatalf("only %d words were changed; the quotations are not being found", changes)
	}
}

// TestFiguresAreCountsAndNothingElse checks what figuresOf takes for a
// figure: a whole number that a word follows, and not the numbers of a
// version, an address, a date, a score, a share or a port.
func TestFiguresAreCountsAndNothingElse(t *testing.T) {
	for text, want := range map[string][]string{
		"3 open, 7 closed, 0 filtered.":           {"3", "7", "0"},
		"1 address scanned (1 up), 10 ports each": {"1", "1", "10"},
		"port 20022 of this address":              {"20022"},
		"Key: ECDSA, 256 bits":                    {"256"},
		"OpenSSH 9.6p1 Ubuntu 3ubuntu13.20":       nil,
		"Scan report for 127.0.0.1":               nil,
		"CVE-2099-0101 critical 9.8 likelihood":   nil,
		"likelihood 94.2% version match":          nil,
		"Published 2099-01-02. Invented":          nil,
		"20022/tcp open ssh":                      nil,
		"raadmap --vuln-limit 4":                  nil,
		"Ignored State: closed (7)":               nil,
	} {
		var got []string
		for _, figure := range figuresOf(text) {
			got = append(got, text[figure.start:figure.end])
		}
		if !slices.Equal(got, want) {
			t.Errorf("the figures of %q are %q, want %q", text, got, want)
		}
	}
}

// TestALabelEndsWithAColonOrABracket checks what labelOf takes for a label,
// and that the words a wrapped line happens to begin with are not one.
func TestALabelEndsWithAColonOrABracket(t *testing.T) {
	for line, want := range map[string]string{
		"Note: The scan ruled out 3 record(s): each is published":        "Note: ",
		"Vulnerabilities (6 matched: 4 may apply to this service; 2":     "Vulnerabilities (",
		"Note: Listed all the same: 2 match(es) known to be exploited":   "Note: ",
		"Left out: 1 published as applying only to one edition":          "Left out: ",
		"Condition: applies only on Alpine, which this scan did not":     "Condition: ",
		"Condition: applies only on Windows; ruled out because port 22 ": "Condition: ",
		"Needs a module: the published description of each places":       "Needs a module: ",
		"Ignored State: closed (7)":                                      "Ignored State: ",
		"OS: Ubuntu":                                                     "OS: ",
		"Condition:":                                                     "",
		"and 2 more, 1 of them client-side or needing a module":          "",
		"port 20022 of this address states Ubuntu.":                      "",
		"the address's own services state; 2 of them known":              "",
		"3 known to be exploited; 10 not confirmed by a test":            "",
		"ruled out, known to be exploited)":                              "",
		"20022/tcp open ssh OpenSSH 9.6p1 Ubuntu (protocol 2.0)":         "",
		"CVE-2099-0101 critical 9.8 KNOWN EXPLOITED likelihood: none":    "",
		`{"host":"127.0.0.1","ip":"127.0.0.1","port":20022}`:             "",
	} {
		if got := labelOf(line); got != want {
			t.Errorf("the label of %q is %q, want %q", line, got, want)
		}
	}
}

// TestAnExampleGivesTheLabelsOfItsLinesAndFields checks that labelsOf reads
// a label off each line however far it is indented, and off each field of
// a line that tabs part.
func TestAnExampleGivesTheLabelsOfItsLinesAndFields(t *testing.T) {
	shown := "PORT  STATE\n      Status:           200\n          Condition: applies only on Alpine\n" +
		"Host: 127.0.0.1 ()\tPorts: 22/open/tcp//ssh///\tOS: Ubuntu\n"
	want := []string{"Status: ", "Condition: ", "Host: ", "Ports: ", "OS: "}
	if got := labelsOf(shown); !slices.Equal(got, want) {
		t.Errorf("the labels are %q, want %q", got, want)
	}
}
