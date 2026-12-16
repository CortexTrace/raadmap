package main

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// This file holds a quotation to the words of the examples: it must begin
// and end where a word of an example does. The letters of a quotation cut
// short are letters an example prints, so without this rule "Condition:
// applies only on Alp" passed for a line that names Alpine, and "OpenSSH
// 9" for a server that states 9.6p1.

// wordPattern matches one word of what the examples print: letters and
// digits, and with them a hyphen, an apostrophe, a full stop or an
// underscore that stands between two of them, as in "client-side",
// "address's", "9.6p1" and "ruled_out_by". A mark after a word, as the
// full stop that ends a sentence is, is no part of it; neither is a slash
// or a colon, which part two words.
var wordPattern = regexp.MustCompile(`[\pL\pN]+(?:[-'._][\pL\pN]+)*`)

// wordInsides says where the words of a text go on. The result has one
// entry for each place a text can be cut: entry i is the place before
// byte i, and the last entry is the end. An entry is true when a word
// begins before that place and ends after it.
func wordInsides(text string) []bool {
	inside := make([]bool, len(text)+1)
	for _, word := range wordPattern.FindAllStringIndex(text, -1) {
		for at := word[0] + 1; at < word[1]; at++ {
			inside[at] = true
		}
	}
	return inside
}

// cutFault holds a quotation the examples print to their words. It returns
// "" when some example prints the quotation beginning and ending with a
// whole word, and otherwise a fault that shows the first place an example
// prints it, with the words it was cut from given whole.
func (p printed) cutFault(quote string) string {
	whole := ""
	for from := 0; ; {
		at := strings.Index(p.text[from:], quote)
		if at < 0 {
			break
		}
		start := from + at
		end := start + len(quote)
		if !p.insideWord[start] && !p.insideWord[end] {
			return ""
		}
		if whole == "" {
			whole = p.widened(start, end)
		}
		from = start + 1
	}
	if whole == "" {
		// No example prints the quotation at all, which is another fault
		// and is reported by the caller.
		return ""
	}
	return fmt.Sprintf(faultCutShort, quote, whole)
}

// widened returns the stretch of what the examples print from start to
// end, made longer at either side until it begins and ends with a whole
// word.
func (p printed) widened(start, end int) string {
	for p.insideWord[start] {
		start--
	}
	for p.insideWord[end] {
		end++
	}
	return p.text[start:end]
}

// wordsExample is a small example for the tests of this file: a condition,
// a field of the line form, a line of totals, a count, a header a service
// sent and the heading of a port.
const wordsExample = "Condition: applies only on Alpine, which this scan did not establish.\n" +
	"Host: 127.0.0.1 ()\tPorts: 22/open/tcp//ssh//OpenSSH 9.6p1 Ubuntu 3ubuntu13.20/\n" +
	"3 open, 7 closed, 0 filtered.\n" +
	"   2 client-side or needing a module\n" +
	"Server: nginx/1.27.5\n" +
	"Vulnerabilities (4 matched: 3 may apply)\n"

// TestAQuotationBeginsAndEndsWithAWholeWord checks which quotations of
// wordsExample are taken for whole and which for cut short. A quotation may
// stop at any word, before the mark that follows it; it may not stop or
// begin inside a word, a version, or a word a hyphen joins.
func TestAQuotationBeginsAndEndsWithAWholeWord(t *testing.T) {
	examples := printedBy([]string{wordsExample})
	for quote, wantCut := range map[string]bool{
		"Condition: applies only on Alpine, which this scan did not establish.": false,
		"Condition: applies only on Alpine, which this scan did not establish":  false,
		"Condition: applies only on Alpine":                                     false,
		"Condition: applies only on Alpine, which this scan did not establ":     true,
		"Condition: applies only on Alp":                                        true,
		"Condition: applies only on Alpine, whi":                                true,
		"Ports: 22/open/tcp//ssh//OpenSSH 9.6p1 Ubuntu 3ubuntu13.20/":           false,
		"Ports: 22/open/tcp//ssh//OpenSSH 9.6p1":                                false,
		"Ports: 22/open/tcp//ssh//OpenSSH 9.6":                                  true,
		"Ports: 22/open/tcp//ssh//OpenSSH 9":                                    true,
		"Ports: 22/open/tcp//ssh//OpenSSH 9.6p1 Ubuntu 3ubuntu13":               true,
		"Ports: 22/open/tcp//ssh":                                               false,
		"Host: 127.0.0.1 ()":                                                    false,
		"3 open, 7 closed, 0 filtered.":                                         false,
		"3 open, 7 closed":                                                      false,
		"3 open, 7 clos":                                                        true,
		"pen, 7 closed":                                                         true,
		"2 client-side or needing a module":                                     false,
		"2 client-side":                                                         false,
		"2 client":                                                              true,
		"Server: nginx/1.27.5":                                                  false,
		"Server: nginx":                                                         false,
		"Server: nginx/1.27":                                                    true,
		"Vulnerabilities (4 matched: 3 may apply)":                              false,
		"Vulnerabilities (4 matched":                                            false,
		"Vulnerabilities (4 match":                                              true,
	} {
		fault, held := examples.faultOf(quote)
		if !held {
			t.Errorf("%q is not held at all", quote)
			continue
		}
		if isCut := strings.Contains(fault, saysCutShort); isCut != wantCut {
			t.Errorf("%q: reported as cut short: %t, want %t (the fault is %q)", quote, isCut, wantCut, fault)
		}
	}
}

// TestWordsAreLettersAndDigitsAndWhatJoinsThem checks where wordInsides
// finds the inside of a word, by cutting a text at every place that is not
// inside one.
func TestWordsAreLettersAndDigitsAndWhatJoinsThem(t *testing.T) {
	for text, want := range map[string]string{
		"did not establish.":            "did| |not| |establish|.",
		"OpenSSH 9.6p1 (protocol 2.0)/": "OpenSSH| |9.6p1| |(|protocol| |2.0|)|/",
		"1 client-side; the address's":  "1| |client-side|;| |the| |address's",
		`"ruled_out_by":"-os names"`:    `"|ruled_out_by|"|:|"|-|os| |names|"`,
		"22/open/tcp//ssh":              "22|/|open|/|tcp|/|/|ssh",
		"nginx/1.27.5\tStatus: Up":      "nginx|/|1.27.5|\t|Status|:| |Up",
		"a - b ... c. 'd'":              "a| |-| |b| |.|.|.| |c|.| |'|d|'",
	} {
		inside := wordInsides(text)
		var parts []string
		last := 0
		for at := 1; at <= len(text); at++ {
			if !inside[at] {
				parts = append(parts, text[last:at])
				last = at
			}
		}
		if got := strings.Join(parts, "|"); got != want {
			t.Errorf("the words of %q are cut as %q, want %q", text, got, want)
		}
	}
}

// isWordByte reports whether a byte is a letter or a digit of the plain
// alphabet, which is all the quotations of the real pages are cut by.
func isWordByte(b byte) bool {
	return isDigit(b) || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// cutPlaces returns the places inside a quotation where a letter or digit
// stands on both sides: the places where a cut leaves part of a word.
func cutPlaces(quote string) []int {
	var places []int
	for at := 1; at < len(quote); at++ {
		if isWordByte(quote[at-1]) && isWordByte(quote[at]) {
			places = append(places, at)
		}
	}
	return places
}

// TestNoHeldQuotationCanBeCutShortUnseen cuts every quotation the real
// pages are held to in the middle of its last word, and those that carry a
// figure in the middle of their first word as well, and checks that each
// cut is reported. A quotation that opens with a label and carries no
// figure is not cut at its start: without its label it is not taken for a
// line of the examples, which is a limit of the check.
func TestNoHeldQuotationCanBeCutShortUnseen(t *testing.T) {
	examples := gatherPrinted(t, repositoryRoot)
	found := examineQuotations(t, repositoryRoot)
	cuts := 0
	report := func(quote, cut string) {
		cuts++
		if fault, held := examples.faultOf(cut); !held || fault == "" {
			t.Errorf("%q cut to %q is not reported (held: %t)", quote, cut, held)
		}
	}
	for _, quote := range slices.Concat(found.labelled, found.counted) {
		places := cutPlaces(quote)
		if len(places) == 0 {
			continue
		}
		report(quote, quote[:places[len(places)-1]])
		if len(figuresOf(quote)) > 0 {
			report(quote, quote[places[0]:])
		}
	}
	if cuts < leastCounted+leastLabelled {
		t.Fatalf("only %d quotations were cut; the quotations are not being found", cuts)
	}
}
