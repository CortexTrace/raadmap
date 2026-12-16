package main

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The checks of docs_test.go are held here in their turn. Each case below
// spoils a copy of the documentation in one way, and the checks must
// report it. The copy is laid out as the repository is, so
// the checks read it exactly as they read the real pages.

// copyOfDocumentation copies every page of the documentation into a new
// directory, under the names the pages have inside the repository, and
// returns that directory.
func copyOfDocumentation(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, name := range documentationPages(t, repositoryRoot) {
		writePage(t, root, name, readPage(t, repositoryRoot, name))
	}
	return root
}

// writePage writes one page of a copy of the documentation, and makes the
// folder it is in when the copy has none yet.
func writePage(t *testing.T, root, name, page string) {
	t.Helper()
	path := pagePath(root, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(page), 0o644); err != nil {
		t.Fatal(err)
	}
}

// The pages the cases spoil, and what they spoil on them.
const (
	lookupPage = "docs/VULNERABILITIES.md"
	// frontMarkerStart opens the marker of the front page's one example,
	// and frontTotals is a line of the report that example shows.
	frontMarkerStart = "<!-- run with no index: raadmap "
	frontTotals      = "3 ports each: 2 open, 1 closed, 0 filtered."
	// forgedTotals is frontTotals as somebody might edit it by hand.
	forgedTotals = "3 ports each: 3 open, 0 closed, 0 filtered."
	// exampleEnd closes an example.
	exampleEnd = "<!-- /run -->"
	// topPage and deepPage are pages nobody has written yet: one at the
	// top of the repository and one in a folder of its own, two levels
	// down. The checks must find both without being told of either.
	topPage  = "NOTES.md"
	deepPage = "notes/2027/EXTRA.md"
	// capitalsPage, longSuffixPage and hiddenFolderPage are pages nobody
	// has written yet whose names are easy to pass over: a suffix in
	// capitals, the longer suffix, and a folder whose name begins with a
	// full stop. The checks must find each.
	capitalsPage     = "docs/CAPITALS.MD"
	longSuffixPage   = "docs/guide.Markdown"
	hiddenFolderPage = ".github/SECURITY.md"
	// handWrittenBlock is a block of program output that no run printed.
	handWrittenBlock = "```text\nPORT    STATE  SERVICE\n22/tcp  open   ssh\n```\n"
	// uncountedExample is an example whose marker is spelt rightly, on a
	// page that examplePages records as holding none.
	uncountedExample = "<!-- run: raadmap vuln help -->\n```text\n```\n" + exampleEnd + "\n"
)

// newPage returns a way to spoil the documentation by adding a page to it:
// the page was not there, and it now holds a heading and the text.
func newPage(text string) func(string) string {
	return func(string) string { return "# A new page\n\n" + text }
}

// commandsExample matches the whole example of "raadmap vuln help", from
// its marker to the comment that closes it.
var commandsExample = regexp.MustCompile("(?s)<!-- run[^\n]*: raadmap vuln help -->\n.*?" + exampleEnd + "\n")

// withoutCommandsExample takes the example of "raadmap vuln help" off the
// lookup page.
func withoutCommandsExample(page string) string {
	return commandsExample.ReplaceAllString(page, "")
}

// forgedFrontPage returns a way to spoil the front page: its marker is
// respelt, by replacing from with to once, and a line of its block is
// edited by hand, so that the block shows what no run printed.
func forgedFrontPage(from, to string) func(string) string {
	return func(page string) string {
		return strings.Replace(strings.Replace(page, from, to, 1), frontTotals, forgedTotals, 1)
	}
}

// damage is one way to spoil a page that the checks must catch.
type damage struct {
	// what names the case in a failure.
	what string
	// page is the page spoilt, by its name inside the repository. A page
	// the repository does not have is added by the case.
	page string
	// spoil returns the page as spoilt.
	spoil func(page string) string
	// wantFault is text one of the faults examine reports must hold. Empty
	// means examine must report nothing.
	wantFault string
	// wantRefusal is text the check of the blocks must give as its reason
	// for a block of the page, because the damage leaves one there that no
	// example holds. Empty means that check must report nothing on the
	// page.
	wantRefusal string
}

// What the check of the blocks says of a block of each kind it refuses.
const (
	refusedOutput   = "not the block of an example"
	refusedNoKind   = "does not say what it holds"
	refusedKind     = "is not a kind these pages use"
	refusedTildes   = "fenced with tildes"
	refusedIndented = "an indented block"
	refusedCommands = "is not a program these pages run"
	refusedQuoted   = "inside a quotation"
	refusedComment  = "is a comment with no command under it"
	refusedHTML     = "a block of HTML that shows its text as it is typed"
)

// frontExample matches the whole example of the front page: its marker, its
// fence, what the block shows and the comment that closes it.
var frontExample = regexp.MustCompile("(?s)" + regexp.QuoteMeta(frontMarkerStart) + "[^\n]* -->\n```text\n(.*?)```\n" + exampleEnd + "\n")

// copiedByHand returns a way to spoil the front page: its example loses its
// marker and its closing comment, and what the block showed is set apart by
// hand instead, in the shape the function gives it. No run holds it then.
func copiedByHand(shape func(shown string) string) func(string) string {
	return func(page string) string {
		return frontExample.ReplaceAllStringFunc(page, func(example string) string {
			return shape(frontExample.FindStringSubmatch(example)[1])
		})
	}
}

// between returns the shape of a block between an opening line and a
// closing one: two fences, or the two tags of an element of HTML.
func between(opening, closing string) func(string) string {
	return func(shown string) string { return opening + "\n" + shown + closing + "\n" }
}

// indentedByFour is the shape of a block set apart by indenting every line
// that is not blank by four spaces.
func indentedByFour(shown string) string {
	lines := strings.Split(strings.TrimSuffix(shown, "\n"), "\n")
	for i, line := range lines {
		if line != "" {
			lines[i] = "    " + line
		}
	}
	return strings.Join(lines, "\n") + "\n"
}

// quotedAsText is the shape of a block fenced as program output inside a
// quotation: every line of it stands after the mark of one.
func quotedAsText(shown string) string {
	lines := strings.Split("```text\n"+shown+"```", "\n")
	return "> " + strings.Join(lines, "\n> ") + "\n"
}

// asComments is the shape of a block of commands that shows what its one
// command printed as comments under it.
func asComments(shown string) string {
	lines := strings.Split(strings.TrimSuffix(shown, "\n"), "\n")
	return "```sh\nraadmap 127.0.0.1\n# " + strings.Join(lines, "\n# ") + "\n```\n"
}

// damages are ways of spoiling the documentation, each of which the checks
// must report, in the order they are listed:
//
//   - an example taken off a page: every page holds exactly the number of
//     examples recorded for it, under its name inside the repository;
//   - the four with a marker or a closing comment spelt wrongly: a comment
//     that only looks like a marker excuses no block under it;
//   - the two new pages at the top and in a folder of their own, and the
//     three after them: a page is any Markdown file of the tree, whatever
//     capitals its suffix is written in and whatever folder it is in, one
//     whose name begins with a full stop included;
//   - the first five copied by hand: output is refused however its block
//     is fenced; the next two: a quotation and the comments of a block of
//     commands are read; the last two: the blocks of HTML are read like
//     those of Markdown;
//   - the example nobody counted: a page with no number recorded holds no
//     example.
var damages = []damage{
	{
		what:      "an example taken off a page",
		page:      lookupPage,
		spoil:     withoutCommandsExample,
		wantFault: lookupPage + " holds 3 examples",
	},
	{
		what:      "a marker that lost its colon, over a block edited by hand",
		page:      frontPage,
		spoil:     forgedFrontPage(frontMarkerStart, "<!-- run with no index raadmap "),
		wantFault: frontPage + " holds 0 examples", wantRefusal: refusedOutput,
	},
	{
		what:      "a marker whose first word is misspelt, over a block edited by hand",
		page:      frontPage,
		spoil:     forgedFrontPage(frontMarkerStart, "<!-- ran with no index: raadmap "),
		wantFault: frontPage + " holds 0 examples", wantRefusal: refusedOutput,
	},
	{
		what:      "a closing comment that is misspelt, under a block edited by hand",
		page:      frontPage,
		spoil:     forgedFrontPage(exampleEnd, "<!-- /ran -->"),
		wantFault: frontPage + " holds 0 examples", wantRefusal: refusedOutput,
	},
	{
		what:      "a marker with an option nobody defined, over a block edited by hand",
		page:      frontPage,
		spoil:     forgedFrontPage(frontMarkerStart, "<!-- run with no indexes: raadmap "),
		wantFault: frontPage + ": the example of", wantRefusal: refusedOutput,
	},
	{
		what:  "a new page at the top of the repository, with a block written by hand",
		page:  topPage,
		spoil: newPage(handWrittenBlock), wantRefusal: refusedOutput,
	},
	{
		what:  "a new page in a folder of its own, with a block written by hand",
		page:  deepPage,
		spoil: newPage(handWrittenBlock), wantRefusal: refusedOutput,
	},
	{
		what:  "a new page whose suffix is in capitals, with a block written by hand",
		page:  capitalsPage,
		spoil: newPage(handWrittenBlock), wantRefusal: refusedOutput,
	},
	{
		what:  "a new page with the longer suffix, with a block written by hand",
		page:  longSuffixPage,
		spoil: newPage(handWrittenBlock), wantRefusal: refusedOutput,
	},
	{
		what:  "a new page in a folder whose name begins with a full stop, with a block written by hand",
		page:  hiddenFolderPage,
		spoil: newPage(handWrittenBlock), wantRefusal: refusedOutput,
	},
	{
		what:      "an example copied by hand into a fence that names no kind",
		page:      frontPage,
		spoil:     copiedByHand(between("```", "```")),
		wantFault: frontPage + " holds 0 examples", wantRefusal: refusedNoKind,
	},
	{
		what:      "an example copied by hand into a fence of a kind nobody uses",
		page:      frontPage,
		spoil:     copiedByHand(between("```shell", "```")),
		wantFault: frontPage + " holds 0 examples", wantRefusal: refusedKind,
	},
	{
		what:      "an example copied by hand into a fence of tildes",
		page:      frontPage,
		spoil:     copiedByHand(between("~~~text", "~~~")),
		wantFault: frontPage + " holds 0 examples", wantRefusal: refusedTildes,
	},
	{
		what:      "an example copied by hand into an indented block",
		page:      frontPage,
		spoil:     copiedByHand(indentedByFour),
		wantFault: frontPage + " holds 0 examples", wantRefusal: refusedIndented,
	},
	{
		what:      "an example copied by hand into a block of commands",
		page:      frontPage,
		spoil:     copiedByHand(between("```sh", "```")),
		wantFault: frontPage + " holds 0 examples", wantRefusal: refusedCommands,
	},
	{
		what:      "an example copied by hand into a block inside a quotation",
		page:      frontPage,
		spoil:     copiedByHand(quotedAsText),
		wantFault: frontPage + " holds 0 examples", wantRefusal: refusedQuoted,
	},
	{
		what:      "an example copied by hand into comments under a command",
		page:      frontPage,
		spoil:     copiedByHand(asComments),
		wantFault: frontPage + " holds 0 examples", wantRefusal: refusedComment,
	},
	{
		what:      "an example copied by hand into a block of HTML",
		page:      frontPage,
		spoil:     copiedByHand(between("<pre>", "</pre>")),
		wantFault: frontPage + " holds 0 examples", wantRefusal: refusedHTML,
	},
	{
		what:      "an example copied by hand into code inside a block of HTML",
		page:      frontPage,
		spoil:     copiedByHand(between("<pre><code>", "</code></pre>")),
		wantFault: frontPage + " holds 0 examples", wantRefusal: refusedHTML,
	},
	{
		what:      "a new page in a folder of its own, with an example nobody counted",
		page:      deepPage,
		spoil:     newPage(uncountedExample),
		wantFault: deepPage + " holds 1 examples",
	},
}

// pageOrNone returns a page of a copy of the documentation, or nothing when
// the copy has no such page.
func pageOrNone(t *testing.T, root, name string) string {
	t.Helper()
	if !slices.Contains(documentationPages(t, root), name) {
		return ""
	}
	return readPage(t, root, name)
}

// holdsFault reports whether any of the faults holds the text.
func holdsFault(faults []string, text string) bool {
	for _, fault := range faults {
		if strings.Contains(fault, text) {
			return true
		}
	}
	return false
}

// faultsOf returns the faults that are about one page: those that begin
// with its name.
func faultsOf(faults []string, page string) []string {
	var about []string
	for _, fault := range faults {
		if strings.HasPrefix(fault, page+", line ") {
			about = append(about, fault)
		}
	}
	return about
}

// holdsOnly reports whether the faults are exactly what was wanted: none
// when no text is wanted, and otherwise one fault that holds the text.
func holdsOnly(faults []string, text string) bool {
	if text == "" {
		return len(faults) == 0
	}
	return len(faults) == 1 && strings.Contains(faults[0], text)
}

// TestChecksOfTheExamplesCatchASpoiltPage runs the checks of the examples
// on a copy of the documentation, which they must pass, and then on a copy
// spoilt in each of the ways of damages. The check of the runs must report
// each, and the check of the blocks must report those that leave a block no
// example holds, with the reason for that kind of block, and no other.
func TestChecksOfTheExamplesCatchASpoiltPage(t *testing.T) {
	lab := openLaboratory(t)
	unspoilt := copyOfDocumentation(t)
	if faults := append(lab.examine(unspoilt, false), refusedBlocks(t, unspoilt)...); len(faults) > 0 {
		t.Fatalf("a copy of the documentation as it stands is reported; the cases below would prove nothing:\n%s",
			strings.Join(faults, "\n"))
	}
	for _, c := range damages {
		root := copyOfDocumentation(t)
		page := pageOrNone(t, root, c.page)
		spoilt := c.spoil(page)
		if spoilt == page {
			t.Errorf("%s: %s no longer holds what the case spoils, so the case proves nothing", c.what, c.page)
			continue
		}
		writePage(t, root, c.page, spoilt)
		faults := lab.examine(root, false)
		switch {
		case c.wantFault == "":
			if len(faults) > 0 {
				t.Errorf("%s: the check of the runs reports %q, want nothing", c.what, faults)
			}
		case !holdsFault(faults, c.wantFault):
			t.Errorf("%s: the check reports %q, want a fault holding %q", c.what, faults, c.wantFault)
		}
		if refused := faultsOf(refusedBlocks(t, root), c.page); !holdsOnly(refused, c.wantRefusal) {
			t.Errorf("%s: the check of the blocks reports %q on the page; want one reason holding %q, or nothing when that is empty",
				c.what, refused, c.wantRefusal)
		}
		if after := readPage(t, root, c.page); after != spoilt {
			t.Errorf("%s: the check rewrote the page without being asked to", c.what)
		}
	}
}

// TestPagesAreFoundWhateverTheirNameAndFolder checks what the walk takes
// for a page: a Markdown file by either suffix, in any capitals and in any
// folder but the version control's own.
func TestPagesAreFoundWhateverTheirNameAndFolder(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{
		"README.md", "docs/LOUD.MD", "docs/long.markdown", "docs/Mixed.MarkDown", ".github/SECURITY.md",
		".git/description.md", "docs/notes.txt", "docs/md", "main.go",
	} {
		writePage(t, root, name, "# A file\n")
	}
	want := []string{".github/SECURITY.md", "README.md", "docs/LOUD.MD", "docs/Mixed.MarkDown", "docs/long.markdown"}
	if got := documentationPages(t, root); !slices.Equal(got, want) {
		t.Errorf("the pages are %q, want %q", got, want)
	}
}
