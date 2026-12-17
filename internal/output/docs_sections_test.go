package output

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// OUTPUT.md numbers its sections, and it and the other pages refer to them
// by number. The tests in this file hold those numbers to the headings, so
// that a section added, moved or renamed cannot leave the contents list or a
// reference pointing at the wrong place: the contents list must name every
// heading in order with its anchor, and every reference to a section must be
// a link to that section's anchor that names the same number.

var (
	// sectionHeading matches a numbered heading of the page.
	sectionHeading = regexp.MustCompile(`(?m)^## (\d+)\. (.+)$`)
	// contentsEntry matches an entry of the page's contents list.
	contentsEntry = regexp.MustCompile(`(?m)^(\d+)\. \[([^\]]+)\]\(#([^)]+)\)$`)
	// sectionWords matches words that refer to one section or several:
	// "section 6", "sections 2 to 5", "sections 2, 3 and 4".
	sectionWords = regexp.MustCompile(`\b[Ss]ections? (\d+)((?:, \d+)*(?:\s+(?:to|and)\s+\d+)?)`)
	// externalCitation matches the end of a citation of another document's
	// section, such as "RFC 6298, " or "NIST IR 7695, ".
	externalCitation = regexp.MustCompile(`(?:RFC|IR)\s+\d+[\s,(]*$`)
	// markdownLink matches a link, with its words and its target.
	markdownLink = regexp.MustCompile(`\[([^\]]*)\]\(([^)]*)\)`)
	// numberInWords matches each number of a reference.
	numberInWords = regexp.MustCompile(`\d+`)
)

// sectionAnchor is the anchor a heading gets on the page: its words in
// small letters, without punctuation, with a hyphen for each space.
func sectionAnchor(heading string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(heading) {
		switch {
		case r == ' ':
			b.WriteRune('-')
		case r == '-' || r == '_' || ('a' <= r && r <= 'z') || ('0' <= r && r <= '9'):
			b.WriteRune(r)
		}
	}
	return b.String()
}

// outputSections returns the anchor of each numbered section of OUTPUT.md,
// by number, and fails unless the sections are numbered from 1 in order.
func outputSections(t *testing.T, page string) map[int]string {
	t.Helper()
	anchors := map[int]string{}
	for i, m := range sectionHeading.FindAllStringSubmatch(page, -1) {
		number, _ := strconv.Atoi(m[1])
		if number != i+1 {
			t.Errorf("%s: heading %q is section %d of the page", documentationPath, m[0], i+1)
		}
		anchors[number] = sectionAnchor(m[1] + ". " + m[2])
	}
	if len(anchors) < 10 {
		t.Fatalf("only %d numbered sections found in %s; the pattern is broken", len(anchors), documentationPath)
	}
	return anchors
}

func TestTheContentsListEverySection(t *testing.T) {
	page := readDocumentation(t)
	headings := sectionHeading.FindAllStringSubmatch(page, -1)
	anchors := outputSections(t, page)
	entries := contentsEntry.FindAllStringSubmatch(page, -1)
	if len(entries) != len(headings) {
		t.Fatalf("%s: the contents list has %d entries for %d sections", documentationPath, len(entries), len(headings))
	}
	for i, entry := range entries {
		number, title := headings[i][1], headings[i][2]
		if entry[1] != number || entry[2] != title || entry[3] != anchors[i+1] {
			t.Errorf("%s: contents entry %q, want \"%s. [%s](#%s)\"", documentationPath, entry[0], number, title, anchors[i+1])
		}
	}
}

// documentationFiles lists every Markdown page of the tree that may refer
// to a section of OUTPUT.md: those at the top and those under docs.
func documentationFiles(t *testing.T) []string {
	t.Helper()
	var files []string
	for _, pattern := range []string{"../../*.md", "../../docs/*.md"} {
		found, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, found...)
	}
	if len(files) < 10 {
		t.Fatalf("only %d pages found; the patterns are broken", len(files))
	}
	return files
}

// outputTarget returns the anchor a link target points to on OUTPUT.md,
// and false when the target is not a section of that page. inPage says
// the link is on OUTPUT.md itself, where a target may be the anchor alone.
func outputTarget(target string, inPage bool) (string, bool) {
	page, anchor, found := strings.Cut(target, "#")
	if !found {
		return "", false
	}
	if (page == "" && inPage) || page == "OUTPUT.md" || page == "docs/OUTPUT.md" {
		return anchor, true
	}
	return "", false
}

// subsectionFollows reports whether the text after a section's number
// carries on with a numbered part of it, as "section 4.3.2.8" of an RFC
// does. OUTPUT.md has no numbered parts, so such a number is another
// document's.
func subsectionFollows(after string) bool {
	return len(after) > 1 && after[0] == '.' && '0' <= after[1] && after[1] <= '9'
}

func TestEveryReferenceToASectionLinksToIt(t *testing.T) {
	anchors := outputSections(t, readDocumentation(t))
	numberOf := map[string]int{}
	for number, anchor := range anchors {
		numberOf[anchor] = number
	}
	references := 0
	for _, file := range documentationFiles(t) {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		name := strings.TrimPrefix(file, "../../")
		inPage := name == "docs/OUTPUT.md"
		links := markdownLink.FindAllStringSubmatchIndex(text, -1)

		// Every link to a section of OUTPUT.md names one that exists.
		for _, l := range links {
			target := text[l[4]:l[5]]
			if anchor, ok := outputTarget(target, inPage); ok && numberOf[anchor] == 0 {
				t.Errorf("%s: the link %q points to no section of OUTPUT.md", name, text[l[0]:l[1]])
			}
		}

		// Every reference to a section is the words of such a link, and
		// names the section the link points to.
		for _, m := range sectionWords.FindAllStringSubmatchIndex(text, -1) {
			words := text[m[0]:m[1]]
			before := text[max(0, m[0]-25):m[0]]
			if externalCitation.MatchString(before) || subsectionFollows(text[m[1]:]) {
				// A section of another document, or a numbered part of one.
				continue
			}
			references++
			var link []int
			for _, l := range links {
				if l[2] <= m[0] && m[1] <= l[3] {
					link = l
					break
				}
			}
			if link == nil {
				t.Errorf("%s: %q refers to a section without a link to it", name, words)
				continue
			}
			anchor, ok := outputTarget(text[link[4]:link[5]], inPage)
			first, _ := strconv.Atoi(text[m[2]:m[3]])
			if !ok || numberOf[anchor] != first {
				t.Errorf("%s: the link %q names section %d and points to another place", name, text[link[0]:link[1]], first)
			}
			for _, n := range numberInWords.FindAllString(words, -1) {
				if number, _ := strconv.Atoi(n); anchors[number] == "" {
					t.Errorf("%s: %q names section %d, which OUTPUT.md does not have", name, words, number)
				}
			}
		}
	}
	if references < 30 {
		t.Fatalf("only %d references to a section found; the patterns are broken", references)
	}
}
