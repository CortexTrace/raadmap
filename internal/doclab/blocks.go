package doclab

import (
	"fmt"
	"regexp"
	"strings"
)

// This file decides which blocks a page of the documentation may hold.
//
// A block is text a page sets apart from its prose: the lines between two
// fences, lines indented far enough that Markdown shows them the same way,
// or the text of an element of HTML that shows it as it is typed, as "pre"
// does. A reader takes a block for something a person types or the program
// prints, so every block must be one of two things:
//
//   - the block of an example (page.go), which a test holds to a run;
//   - input, fenced as one of inputKinds and passing that kind's check
//     (input.go): commands a reader types, the forms of the command line,
//     or a file a person writes.
//
// Any other block is refused, with its reason (Refused). Nothing is excused
// because of how it is set apart: a block with no kind, a kind these pages
// do not use, a fence of tildes, an indented block, a block of HTML and any
// block inside a quotation are each refused, because each is a way for
// program output written by hand to stand on a page with no test to hold
// it.

// Refusal is a block a page may not hold as it stands.
type Refusal struct {
	// Line is the number of the block's first line on the page: its
	// opening fence, the first of its indented lines, or the line its
	// opening tag is on.
	Line int
	// Reason says what is wrong with the block and what to do about it.
	Reason string
}

// The marks a fence is made of.
const (
	backtick = '`'
	tilde    = '~'
	// fenceLength is the least number of marks that make a fence.
	fenceLength = 3
)

// outputKinds are the kinds of block that show what the program prints: the
// readable report, the line forms, the JSON lines and the XML. Such a block
// may only be the block of an example.
var outputKinds = map[string]bool{"text": true, "json": true, "xml": true}

// Why a block is refused. Each reason ends with what to do about it.
const (
	howToMark = `mark it as an example, between "<!-- run: COMMAND -->" ` +
		`on the line before its fence and "<!-- /run -->" after it`
	reasonOutput = "a block of program output (fenced as %s) that is not the block of an example, " +
		"so no run holds it: the line before it is not a marker spelt rightly, or nothing closes it; " +
		howToMark
	reasonNoKind = "a fenced block that does not say what it holds, " +
		"so nothing can tell a command from output written by hand: " +
		howToMark + ", or fence it as %s"
	reasonUnknownKind = "a block fenced as %q, which is not a kind these pages use: " +
		howToMark + ", or fence it as %s"
	reasonTilde = "a block fenced with tildes, which the checks of the examples do not read: " +
		"fence it with backticks, and " + howToMark + " when it is program output"
	reasonIndented = "an indented block, which shows as code but says nothing of what it holds: " +
		"fence it, and " + howToMark + " when it is program output"
	reasonPreformatted = "a block of HTML that shows its text as it is typed (<%s>), " +
		"which the checks of the examples do not read: fence it with backticks, and " +
		howToMark + " when it is program output; to name the element in prose, " +
		"leave out its angle bracket"
	reasonQuoted = "a block inside a quotation (lines that begin with \">\"), " +
		"which the checks of the examples do not read: move it out of the quotation, and " +
		howToMark + " when it is program output"
	reasonNotItsKind = "a block fenced as %s that is not %s: %v; " +
		"program output is never written by hand: " + howToMark
)

// Refused returns the blocks of a page that are neither the block of an
// example nor input, in the order they appear, each with its reason. A
// comment that only looks like a marker does not make an example: the
// block must be one Examples reads, with its marker whole on the line
// before the fence, its options known and its closing comment after it. A
// marker spelt wrongly is therefore reported here, by the line of the block
// under it.
func Refused(page string) []Refusal {
	held := exampleFences(page)
	onPage := judge{
		fenced: func(line int, opening fenceLine, body []string) string {
			if held[line] {
				return ""
			}
			return refuseFenced(opening, body)
		},
		indented: reasonIndented,
		preformatted: func(element string) string {
			return fmt.Sprintf(reasonPreformatted, element)
		},
	}
	return refusedAmong(strings.Split(page, "\n"), 0, onPage)
}

// judge says how the blocks of a stretch of a page are judged.
type judge struct {
	// fenced returns why a fenced block may not stand, or "" when it may.
	// It is given the number of the block's opening line on the page, that
	// line as read, and the lines between the fences.
	fenced func(line int, opening fenceLine, body []string) string
	// indented is the reason every indented block is refused for.
	indented string
	// preformatted returns the reason a block of HTML is refused for. It
	// is given the name of the element the block is the text of.
	preformatted func(element string) string
}

// inQuotation judges the blocks inside a quotation: each is refused,
// whatever it holds. The checks of the examples take a line that begins
// with the mark of a quotation for prose, so a block there is one no run
// could hold. To the lines around it a quotation stays what it was before
// its blocks were looked at: running text.
var inQuotation = judge{
	fenced:       func(int, fenceLine, []string) string { return reasonQuoted },
	indented:     reasonQuoted,
	preformatted: func(string) string { return reasonQuoted },
}

// refusedAmong walks the lines of a page, or of a quotation on it, and
// returns the blocks the judge refuses. before is how many lines of the
// page stand before the first of these lines.
func refusedAmong(lines []string, before int, by judge) []Refusal {
	var refused []Refusal
	var around prose
	for i := 0; i < len(lines); i++ {
		number := before + i + 1
		if opening, isFence := openingFence(lines[i]); isFence {
			end := closingFence(lines, i, opening)
			if reason := by.fenced(number, opening, opening.body(lines[i+1:end])); reason != "" {
				refused = append(refused, Refusal{Line: number, Reason: reason})
			}
			around.interrupt()
			i = end
			continue
		}
		opensIndented := around.opensIndentedBlock(lines[i])
		_, quoted := insideQuotation(lines[i])
		switch {
		case opensIndented:
			refused = append(refused, Refusal{Line: number, Reason: by.indented})
		case around.inBlock:
			// A later line of an indented block, reported at its first.
		case quoted:
			// A quotation is walked once, from its first line, by the
			// rule for what stands inside one.
			if opensQuotation(lines, i) {
				refused = append(refused, refusedAmong(quotationAt(lines, i), before+i, inQuotation)...)
			}
		default:
			element, end, opens := preformattedAt(lines, i)
			if !opens {
				continue
			}
			refused = append(refused, Refusal{Line: number, Reason: by.preformatted(element)})
			around.interrupt()
			i = end
		}
	}
	return refused
}

// preformattedElements are the elements of HTML that show their text as it
// is typed, line for line, in the letters of a block of code: "pre", the
// three older elements a browser lays out the same way, and the box of text
// of a form. Markdown passes HTML through as it stands, so the text of one
// is a block like any other.
var preformattedElements = []string{"pre", "xmp", "listing", "plaintext", "textarea"}

// The tags of preformattedElements. A tag is read in any capitals. An
// opening tag ends its name with a space, a slash, its closing bracket or
// the end of the line, where its attributes go on with the next; so "pre"
// is not found in a longer name such as "preview".
var (
	preformattedOpening = regexp.MustCompile(
		`(?i)<(` + strings.Join(preformattedElements, "|") + `)(?:[\s/>]|$)`)
	preformattedClosing = closingTags(preformattedElements)
)

// closingTags returns what matches the closing tag of each element, by the
// element's name.
func closingTags(elements []string) map[string]*regexp.Regexp {
	closing := map[string]*regexp.Regexp{}
	for _, element := range elements {
		closing[element] = regexp.MustCompile(`(?i)</` + element + `\s*>`)
	}
	return closing
}

// preformattedAt reports whether lines[at] holds the opening tag of one of
// preformattedElements, wherever on the line it stands. It returns the
// element's name and the index of the line that holds its closing tag,
// which may be the same line. An element nothing closes runs to the end,
// and the index is then the number of lines.
//
// Inline code is no exception: a tag between backticks is reported too.
// Telling a span of code that runs over several lines from a backtick that
// opens none takes a reading of the whole paragraph, and a rule that can be
// read wrongly is a rule output can hide behind. A page that names an
// element in its prose leaves the angle bracket out.
func preformattedAt(lines []string, at int) (element string, end int, opens bool) {
	tag := preformattedOpening.FindStringSubmatchIndex(lines[at])
	if tag == nil {
		return "", 0, false
	}
	// tag[2] and tag[3] bound the element's name.
	element = strings.ToLower(lines[at][tag[2]:tag[3]])
	closing := preformattedClosing[element]
	if closing.MatchString(lines[at][tag[3]:]) {
		return element, at, true
	}
	for i := at + 1; i < len(lines); i++ {
		if closing.MatchString(lines[i]) {
			return element, i, true
		}
	}
	return element, len(lines), true
}

// quoteMark opens every line of a quotation, after any indentation.
const quoteMark = ">"

// insideQuotation reads a line as a line of a quotation and returns what
// stands inside it: the line without its indentation, its mark and the one
// space that may follow the mark. The second result is false when the line
// is no line of a quotation.
func insideQuotation(line string) (string, bool) {
	text, quoted := strings.CutPrefix(strings.TrimLeft(line, " \t"), quoteMark)
	return strings.TrimPrefix(text, " "), quoted
}

// opensQuotation reports whether lines[at] is the first line of a
// quotation: a line of one that the line before is not.
func opensQuotation(lines []string, at int) bool {
	if _, quoted := insideQuotation(lines[at]); !quoted {
		return false
	}
	if at == 0 {
		return true
	}
	_, quotedBefore := insideQuotation(lines[at-1])
	return !quotedBefore
}

// quotationAt returns what stands inside the quotation that begins at
// lines[start]: one line for each line of the quotation, which runs while
// the lines begin with its mark. A quotation inside it keeps its own marks,
// and is found in its turn when the result is walked.
func quotationAt(lines []string, start int) []string {
	var inside []string
	for _, line := range lines[start:] {
		text, quoted := insideQuotation(line)
		if !quoted {
			break
		}
		inside = append(inside, text)
	}
	return inside
}

// Prose returns a page without its fenced blocks, which leaves the running
// text: what a reader is told, as against what is shown. An empty line
// stands where each block was, so the paragraphs on either side stay apart.
func Prose(page string) string {
	lines := strings.Split(page, "\n")
	var kept []string
	for i := 0; i < len(lines); i++ {
		opening, isFence := openingFence(lines[i])
		if !isFence {
			kept = append(kept, lines[i])
			continue
		}
		kept = append(kept, "")
		i = closingFence(lines, i, opening)
	}
	return strings.Join(kept, "\n")
}

// refuseFenced returns why a fenced block that is not the block of an
// example may not stand, or "" when it is input of the kind it names.
func refuseFenced(opening fenceLine, body []string) string {
	kind, isInput := inputKinds[opening.kind]
	switch {
	case opening.mark != backtick:
		return reasonTilde
	case opening.kind == "":
		return fmt.Sprintf(reasonNoKind, inputKindNames())
	case outputKinds[opening.kind]:
		return fmt.Sprintf(reasonOutput, opening.kind)
	case !isInput:
		return fmt.Sprintf(reasonUnknownKind, opening.kind, inputKindNames())
	}
	if err := kind.check(body); err != nil {
		return fmt.Sprintf(reasonNotItsKind, opening.kind, kind.holds, err)
	}
	return ""
}

// fenceLine is the line that opens a fenced block.
type fenceLine struct {
	// indent is how many spaces stand before the fence, as they do when
	// the block belongs to an item of a list.
	indent int
	// mark is the character the fence is made of, a backtick or a tilde,
	// and length is how many of them it has.
	mark   byte
	length int
	// kind is the word after the fence, which says what the block holds:
	// "sh", "text". It is empty when the fence says nothing.
	kind string
}

// openingFence reads a line as the opening of a fenced block. The second
// result is false when the line opens none.
func openingFence(line string) (fenceLine, bool) {
	text := strings.TrimLeft(line, " ")
	opening := fenceLine{indent: len(line) - len(text)}
	if text == "" || (text[0] != backtick && text[0] != tilde) {
		return fenceLine{}, false
	}
	opening.mark = text[0]
	opening.length = len(text) - len(strings.TrimLeft(text, string(opening.mark)))
	opening.kind = strings.TrimSpace(text[opening.length:])
	// A line of prose may begin with inline code, which backticks close
	// on the same line. A fence has none after its marks.
	inlineCode := opening.mark == backtick && strings.ContainsRune(opening.kind, backtick)
	if opening.length < fenceLength || inlineCode {
		return fenceLine{}, false
	}
	return opening, true
}

// closes reports whether a line closes the block this fence opened: it
// holds nothing but the same mark, at least as many times.
func (f fenceLine) closes(line string) bool {
	text := strings.TrimSpace(line)
	return len(text) >= f.length && strings.Trim(text, string(f.mark)) == ""
}

// closingFence returns the index of the line that closes the block opened
// at lines[open]. A block nothing closes runs to the end of the page, and
// the result is then the number of lines.
func closingFence(lines []string, open int, opening fenceLine) int {
	for i := open + 1; i < len(lines); i++ {
		if opening.closes(lines[i]) {
			return i
		}
	}
	return len(lines)
}

// body returns the lines of a block without the spaces its fence is
// indented by, so that a block inside a list reads like any other.
func (f fenceLine) body(lines []string) []string {
	body := make([]string, len(lines))
	for i, line := range lines {
		indent := len(line) - len(strings.TrimLeft(line, " "))
		body[i] = line[min(indent, f.indent):]
	}
	return body
}

// blockIndent is how far beyond the text around it a line must be indented
// for Markdown to show it as a block of code.
const blockIndent = 4

// listMarker matches what opens an item of a list, with the spaces after
// it: "- ", "* ", "12. ". The text of the item begins where it ends.
var listMarker = regexp.MustCompile(`^(?:[-*+]|[0-9]{1,9}[.)]) +`)

// prose follows the lines of a page outside its fenced blocks, far enough to
// tell an indented block from the lines of a list and from a paragraph that
// goes on.
type prose struct {
	// items holds, for each item of a list the line could belong to, the
	// column its text begins in; the innermost is last.
	items []int
	// inParagraph reports that the line before was running text. A line
	// after it only continues it, however far it is indented.
	inParagraph bool
	// inBlock reports that the line before belongs to an indented block,
	// which has been reported already.
	inBlock bool
}

// interrupt records that a fenced block stood here, which ends a paragraph
// and an indented block.
func (p *prose) interrupt() {
	p.inParagraph, p.inBlock = false, false
}

// opensIndentedBlock takes the next line outside a fenced block and reports
// whether it is the first line of an indented block.
func (p *prose) opensIndentedBlock(line string) bool {
	text := strings.TrimLeft(line, " \t")
	if text == "" {
		// A blank line ends a paragraph. An indented block goes on across
		// it when the next line is indented as well.
		p.inParagraph = false
		return false
	}
	marker := listMarker.FindString(text)
	if p.inParagraph && marker == "" {
		return false
	}
	indent := indentOf(line)
	p.leaveItems(indent)
	if !p.inParagraph && indent-p.textColumn() >= blockIndent {
		first := !p.inBlock
		p.inBlock = true
		return first
	}
	if marker != "" {
		p.items = append(p.items, indent+len(marker))
	}
	p.inParagraph, p.inBlock = continues(text), false
	return false
}

// leaveItems closes the items of a list that a line indented this far is
// outside of.
func (p *prose) leaveItems(indent int) {
	for len(p.items) > 0 && p.items[len(p.items)-1] > indent {
		p.items = p.items[:len(p.items)-1]
	}
}

// textColumn returns the column the text around the next line begins in:
// that of the innermost open item of a list, or the margin.
func (p *prose) textColumn() int {
	if len(p.items) == 0 {
		return 0
	}
	return p.items[len(p.items)-1]
}

// indentOf returns how far a line is indented, in columns. A tab counts as
// a whole step of blockIndent, which is the least it can stand for.
func indentOf(line string) int {
	indent := 0
	for _, r := range line {
		switch r {
		case ' ':
			indent++
		case '\t':
			indent += blockIndent
		default:
			return indent
		}
	}
	return indent
}

// The lines after which an indented line cannot continue a paragraph,
// because they are not running text: a heading, the end of a comment (a
// marker is one) and a rule across the page.
const (
	headingStart = "#"
	commentEnd   = "-->"
	rule         = "---"
)

// continues reports whether a line, given without its indentation, is
// running text that the next line may continue.
func continues(text string) bool {
	text = strings.TrimSpace(text)
	return !strings.HasPrefix(text, headingStart) && !strings.HasSuffix(text, commentEnd) && text != rule
}
