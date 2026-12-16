package main

import (
	"regexp"
	"strings"
	"testing"
)

// The check of the quotations (docs_quotes_test.go) is held here in its
// turn, as the checks of the examples are in docs_damage_test.go: each case
// below misquotes an example on a copy of the documentation, and the check
// must report it.

// reworded returns a way to spoil a page: the first place that has the
// words of from, however its lines wrap there, is given the text to
// instead.
func reworded(from, to string) func(string) string {
	words := strings.Fields(from)
	for i, word := range words {
		words[i] = regexp.QuoteMeta(word)
	}
	place := regexp.MustCompile(strings.Join(words, `\s+`))
	return func(page string) string {
		at := place.FindStringIndex(page)
		if at == nil {
			return page
		}
		return page[:at[0]] + to + page[at[1]:]
	}
}

// Two places that quote a count of the records ruled out, with enough of
// its line to fit one place of an example. Each is given with the words
// around the quotation, so that reworded finds that place and no other.
const (
	// lookupPlace is on docs/VULNERABILITIES.md and quotes the heading of
	// one port; outputPlace is on docs/OUTPUT.md and quotes the end of the
	// line of totals.
	lookupPlace = "`Vulnerabilities (4 matched: 3 may apply to this service; " +
		"1 client-side or needing a module; 1 ruled out, known to be exploited)`. One address"
	outputPlace = "`10 not confirmed by a test; 2 ruled out, known to be exploited.`: one such record"
)

// The same count quoted bare, with a 1 and with a 2. The examples print it
// with a 1 on two lines and with a 2 on a third, so a bare quotation fits
// more than one place, its figure cannot be told right from wrong, and the
// check must report it with either figure.
const (
	bareCount        = "1 ruled out, known to be exploited"
	bareCountChanged = "2 ruled out, known to be exploited"
)

// Four places that quote a line from its label, which holds every word of
// it, on whichever page the quotation stands.
const (
	// openConditionPlace is on docs/VULNERABILITIES.md and quotes the
	// condition of a record listed with it; releasePlace and fieldPlace
	// are on docs/OUTPUT.md and quote the condition of a record that names
	// no release, and a field of the line form; rulingPlace
	// is on the front page and quotes a ruling with the port it rests on.
	rulingPlace = "out: " +
		"`Condition: applies only on Windows; ruled out because port 20022 of this address states Ubuntu.`"
	openConditionPlace = "on a line of its own: " +
		"`Condition: applies only on Alpine, which this scan did not establish.`"
	releasePlace = "the line reads " +
		"`Condition: the record names no release of the product, so the version was not compared.`"
	fieldPlace = "| `OS: Ubuntu` |"
)

// What the check says of a quotation, by what is wrong with it.
const (
	saysNotPrinted = "which no example prints"
	saysLabel      = "opens with a label of the examples"
	saysOneFigure  = "the same words with one figure changed"
	saysCutShort   = "which the examples print only as part of"
)

// misquote is one way to misquote an example that the check must catch.
type misquote struct {
	// what names the case in a failure.
	what string
	// page is the page spoilt, and spoil returns it as spoilt. A page the
	// repository does not have is added by the case.
	page  string
	spoil func(page string) string
	// wantFault is text the check's fault for the page must hold.
	wantFault string
}

// misquotes are the cases. The first group changes one figure at each of
// the two places; the second quotes the bare count at each place and on a
// new page, with either figure; the third quotes lines of a lookup, a note
// and the totals on a page nobody has written yet; the fourth changes a
// word of a quotation held by its label, on three pages that have one and
// on two new ones; the fifth sets a misquote apart in each way a page can:
// curly, angle and low marks, marks written as references, an element of
// code or of quotation, and a straight mark after one that closes nothing;
// the sixth cuts a quotation off in the middle of a word.
var misquotes = []misquote{
	{
		what:      "the heading of a port, with its count of records ruled out changed",
		page:      lookupPage,
		spoil:     reworded(lookupPlace, strings.Replace(lookupPlace, "; 1 ruled out", "; 2 ruled out", 1)),
		wantFault: saysNotPrinted,
	},
	{
		what:      "the end of the totals, with its count of records ruled out lowered",
		page:      outputPage,
		spoil:     reworded(outputPlace, strings.Replace(outputPlace, "; 2 ruled out", "; 1 ruled out", 1)),
		wantFault: saysNotPrinted,
	},
	{
		what:      "the end of the totals, with its count of records ruled out raised",
		page:      outputPage,
		spoil:     reworded(outputPlace, strings.Replace(outputPlace, "; 2 ruled out", "; 3 ruled out", 1)),
		wantFault: saysNotPrinted,
	},

	{
		what:      "the bare count on the lookup page, with a 1",
		page:      lookupPage,
		spoil:     reworded(lookupPlace, "`"+bareCount+"`). One address"),
		wantFault: saysOneFigure,
	},
	{
		what:      "the bare count on the lookup page, with a 2",
		page:      lookupPage,
		spoil:     reworded(lookupPlace, "`"+bareCountChanged+"`). One address"),
		wantFault: saysOneFigure,
	},
	{
		what:      "the bare count on the output page, with a 1",
		page:      outputPage,
		spoil:     reworded(outputPlace, "`"+bareCount+"`: one such record"),
		wantFault: saysOneFigure,
	},
	{
		what:      "the bare count on the output page, with a 2",
		page:      outputPage,
		spoil:     reworded(outputPlace, "`"+bareCountChanged+"`: one such record"),
		wantFault: saysOneFigure,
	},
	{
		what:      "the bare count in double quotation marks on a new page, with a 1",
		page:      topPage,
		spoil:     newPage(`The count reads "` + bareCount + `", in every place.` + "\n"),
		wantFault: saysOneFigure,
	},
	{
		what:      "the bare count in double quotation marks on a new page, with a 2",
		page:      deepPage,
		spoil:     newPage(`The count reads "` + bareCountChanged + `", in every place.` + "\n"),
		wantFault: saysOneFigure,
	},

	{
		what:      "a line of a lookup, on a new page, with its count changed",
		page:      topPage,
		spoil:     newPage("A lookup closes with `Left out: 2 published as applying only to one edition`.\n"),
		wantFault: saysNotPrinted,
	},
	{
		what:      "a closing note with a word changed and its count kept",
		page:      topPage,
		spoil:     newPage("The note reads `Note: 3 records ruled out`.\n"),
		wantFault: saysLabel,
	},
	{
		what:      "a line of a lookup with a word changed and its count kept",
		page:      topPage,
		spoil:     newPage("A lookup closes with `Left out: 1 issued as applying only to one edition`.\n"),
		wantFault: saysLabel,
	},
	{
		what:      "the front page's totals in double quotation marks, wrapped, with one count changed",
		page:      deepPage,
		spoil:     newPage("The report closes with \"3 ports each: 2 open,\n2 closed, 0 filtered\".\n"),
		wantFault: saysNotPrinted,
	},

	{
		what:      "a condition left open, quoted on the lookup page with its sense turned round",
		page:      lookupPage,
		spoil:     reworded(openConditionPlace, strings.Replace(openConditionPlace, "did not establish", "did establish", 1)),
		wantFault: saysLabel,
	},
	{
		what:      "the condition of a record that names no release, quoted on the output page with its sense turned round",
		page:      outputPage,
		spoil:     reworded(releasePlace, strings.Replace(releasePlace, "was not compared", "was compared", 1)),
		wantFault: saysLabel,
	},
	{
		what:      "a field of the line form, quoted with another system",
		page:      outputPage,
		spoil:     reworded(fieldPlace, strings.Replace(fieldPlace, "Ubuntu", "Debian", 1)),
		wantFault: saysLabel,
	},
	{
		what:      "a ruling quoted on the front page with another system, its port kept",
		page:      frontPage,
		spoil:     reworded(rulingPlace, strings.Replace(rulingPlace, "Ubuntu", "Debian", 1)),
		wantFault: saysLabel,
	},
	{
		what:      "a field of the line form that no example prints, on a new page",
		page:      topPage,
		spoil:     newPage("The line of an address ends with `Status: Unknown`.\n"),
		wantFault: saysLabel,
	},
	{
		what: "a ruling in double quotation marks, wrapped, with the system changed, on a new page",
		page: deepPage,
		spoil: newPage("The entry reads \"Condition: applies only on Windows; ruled out because\n" +
			"the service on this port states Debian.\"\n"),
		wantFault: saysLabel,
	},

	{
		what:      "a closing note with a word changed, between curly marks",
		page:      topPage,
		spoil:     newPage("The note reads \u201CNote: 3 records ruled out\u201D.\n"),
		wantFault: saysLabel,
	},
	{
		what: "the front page's totals with one count changed, between angle marks, wrapped",
		page: deepPage,
		spoil: newPage("The report closes with \u00AB\u00A03 ports each: 2 open,\n" +
			"2 closed, 0 filtered\u00A0\u00BB.\n"),
		wantFault: saysNotPrinted,
	},
	{
		what:      "a field that no example prints, between a low mark and a high one",
		page:      topPage,
		spoil:     newPage("The line of an address ends with \u201EStatus: Unknown\u201C.\n"),
		wantFault: saysLabel,
	},
	{
		what:      "a line of a lookup with its count changed, between marks written as references",
		page:      topPage,
		spoil:     newPage("A lookup closes with &ldquo;Left out: 2 published as applying only to one edition&rdquo;.\n"),
		wantFault: saysNotPrinted,
	},
	{
		what:      "a closing note with a word changed, in an element of code",
		page:      topPage,
		spoil:     newPage("The note reads <code>Note: 3 records ruled out</code>.\n"),
		wantFault: saysLabel,
	},
	{
		what:      "a field that no example prints, in an element of quotation",
		page:      deepPage,
		spoil:     newPage("The line of an address ends with <q>Status: Unknown</q>.\n"),
		wantFault: saysLabel,
	},
	{
		what:      "a closing note with a word changed, after a mark that closes nothing",
		page:      topPage,
		spoil:     newPage("A 5\" disc holds it. The note reads \"Note: The scan ruled out 3 records\".\n"),
		wantFault: saysLabel,
	},

	{
		what:      "a condition left open, quoted on the lookup page and cut short in its last word",
		page:      lookupPage,
		spoil:     reworded(openConditionPlace, strings.Replace(openConditionPlace, "establish.`", "establ`", 1)),
		wantFault: saysCutShort,
	},
	{
		what:      "a field of the line form, quoted with its system cut short",
		page:      outputPage,
		spoil:     reworded(fieldPlace, strings.Replace(fieldPlace, "Ubuntu", "Ubun", 1)),
		wantFault: saysCutShort,
	},
	{
		what:      "the end of the totals, cut short in its last word",
		page:      outputPage,
		spoil:     reworded(outputPlace, strings.Replace(outputPlace, "exploited.`", "explo`", 1)),
		wantFault: saysCutShort,
	},
	{
		what:      "the first port of the line form, cut short inside its version, on a new page",
		page:      topPage,
		spoil:     newPage("The field begins with `Ports: 20022/open/tcp//ssh//OpenSSH 9.6`.\n"),
		wantFault: saysCutShort,
	},
	{
		what:      "the front page's totals between curly marks, begun in the middle of a word",
		page:      deepPage,
		spoil:     newPage("The report closes with \u201Corts each: 2 open, 1 closed, 0 filtered\u201D.\n"),
		wantFault: saysCutShort,
	},
}

// TestCheckOfTheQuotationsCatchesAMisquote runs the check of the quotations
// on a copy of the documentation, which it must pass, and then on a copy
// misquoted in each of the ways of misquotes, each of which it must report
// on the page that was spoilt and on no other.
func TestCheckOfTheQuotationsCatchesAMisquote(t *testing.T) {
	unspoilt := copyOfDocumentation(t)
	if faults := examineQuotations(t, unspoilt).faults; len(faults) > 0 {
		t.Fatalf("a copy of the documentation as it stands is reported; the cases below would prove nothing:\n%s",
			strings.Join(faults, "\n"))
	}
	for _, c := range misquotes {
		root := copyOfDocumentation(t)
		page := pageOrNone(t, root, c.page)
		spoilt := c.spoil(page)
		if spoilt == page {
			t.Errorf("%s: %s no longer holds what the case spoils, so the case proves nothing", c.what, c.page)
			continue
		}
		writePage(t, root, c.page, spoilt)
		faults := examineQuotations(t, root).faults
		if len(faults) != 1 || !strings.HasPrefix(faults[0], c.page+" quotes ") || !strings.Contains(faults[0], c.wantFault) {
			t.Errorf("%s: the check reports %q; want one fault, about %s, holding %q", c.what, faults, c.page, c.wantFault)
		}
	}
}
