package output

import (
	"bufio"
	"io"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/cortextrace/raadmap/internal/colour"
)

// Layout of the lines printed under a port in the text report.
const (
	// portIndent is the indent of a line that belongs to the port above it.
	portIndent = 4
	// sectionIndent is the indent of a line inside a section such as SSH.
	sectionIndent = 6
	// answerIndent is the indent of the line that names the probes a quoted
	// answer came from.
	answerIndent = 8
	// quoteIndent is the indent of a quoted answer inside a section.
	quoteIndent = 10
	// valueColumn is the column every labelled value starts in, whatever the
	// indent of its label, so the values of a port line up.
	valueColumn = 24
	// minValueWidth is the least room a value is wrapped to, however narrow
	// the report is asked to be.
	minValueWidth = 30
)

// ownIndents are the columns at which the report starts lines of its own:
// headings, table rows and totals, the lines of a port, the lines of a
// section, the titles of quoted answers and the answers themselves. Text a
// service supplied is never allowed to start a line at one of the first four
// (see printer.hanging); the last holds quoted answers, which say on the line
// above that they are the service's words.
var ownIndents = []int{0, portIndent, sectionIndent, answerIndent, quoteIndent}

// printer writes the lines of the text report. The text it is given is the
// report's own words and values that were sanitised already (bounded,
// Sanitise). Every line still passes through Printable before it is
// written, so whatever a field holds, no control character reaches the
// reader's terminal and no field can begin a line of its own. The first
// write error is kept and later calls do nothing.
//
// Colour is added here and nowhere else in the report, and last of all:
// every piece of a line is checked by Printable, which writes out any
// escape character it holds, and only then painted (see parts). So the
// escape sequences of a report are the palette's own, whatever a service
// sent, and the report with them taken out is the report without colour,
// character for character.
type printer struct {
	w     *bufio.Writer
	width int
	// paint colours the pieces of a line; the zero palette leaves them
	// as they are.
	paint colour.Palette
	err   error
}

// newPrinter returns a printer that wraps long values at width columns and
// paints with the palette given.
func newPrinter(w io.Writer, width int, paint colour.Palette) *printer {
	return &printer{w: bufio.NewWriter(w), width: width, paint: paint}
}

// part is a piece of a line and the style it is painted in.
type part struct {
	style colour.Style
	text  string
}

// plain returns a piece of a line in the terminal's own colour.
func plain(text string) part {
	return part{text: text}
}

// styled returns a piece of a line in a style.
func styled(style colour.Style, text string) part {
	return part{style: style, text: text}
}

// line writes one line at the given indent.
func (p *printer) line(indent int, text string) {
	p.parts(indent, plain(text))
}

// styledLine writes one line at the given indent, all of it in one style.
func (p *printer) styledLine(indent int, style colour.Style, text string) {
	p.parts(indent, styled(style, text))
}

// parts writes one line at the given indent from its pieces, each painted
// in its style. It is the printer's one way to its writer. Each piece is
// checked by Printable first and painted after, so the line holds the same
// characters as its pieces joined and written by line, with the palette's
// sequences around those that have a style.
func (p *printer) parts(indent int, pieces ...part) {
	if p.err != nil {
		return
	}
	var b strings.Builder
	b.WriteString(strings.Repeat(" ", indent))
	for _, piece := range pieces {
		b.WriteString(p.paint.Paint(piece.style, Printable(piece.text)))
	}
	b.WriteString("\n")
	_, p.err = p.w.WriteString(b.String())
}

// leading writes a line that is known as plain text, painting the pieces
// it begins with. pieces are the start of the line as it was built, before
// it was wrapped or cut; whatever of them the line still begins with is
// painted, and the rest of the line is written plain. A line that does not
// begin with them, because wrapping moved its words, is written plain.
func (p *printer) leading(indent int, line string, pieces ...part) {
	rest := Printable(line)
	var painted []part
	for _, piece := range pieces {
		text := Printable(piece.text)
		if !strings.HasPrefix(rest, text) {
			// The line ends inside this piece, or goes another way.
			if strings.HasPrefix(text, rest) {
				painted, rest = append(painted, styled(piece.style, rest)), ""
			}
			break
		}
		painted, rest = append(painted, styled(piece.style, text)), rest[len(text):]
	}
	p.parts(indent, append(painted, plain(rest))...)
}

// blank writes an empty line.
func (p *printer) blank() {
	p.line(0, "")
}

// field writes "Label: value" with the value starting in the column after the
// label column, wrapping a long value onto further lines under it.
func (p *printer) field(indent int, label, value string) {
	p.rows(indent, label, []string{value})
}

// rows writes a label followed by several values, one to a line, each value
// wrapped under itself: the form of a list whose items are long, such as
// response headers. The label is painted as one; the values are plain.
func (p *printer) rows(indent int, label string, values []string) {
	labelWidth := max(valueColumn-indent, 0)
	room := max(p.width-indent-labelWidth, minValueWidth)
	name := label + ":"
	head := padRight(name, labelWidth)
	for _, value := range values {
		for _, row := range wrapWords(Printable(value), room) {
			p.leading(indent, strings.TrimRight(head+row, " "), styled(colour.Label, name))
			head, name = strings.Repeat(" ", labelWidth), ""
		}
	}
}

// optional writes a field only when it has a value.
func (p *printer) optional(indent int, label, value string) {
	if value != "" {
		p.field(indent, label, value)
	}
}

// list writes a field whose value is a list, saying how many items were left
// out when the list was cut.
func (p *printer) list(indent int, label string, items []string, omitted int) {
	p.field(indent, label, listText(items, omitted))
}

// hanging writes lead followed by text, wrapping text so that each further
// line starts under its first character. It is the form for a line that
// carries text a service supplied: however that text wraps, no part of it
// starts a line at an indent where the report starts lines of its own, so it
// can never pass for a heading, a port or a field. lead is the report's own
// words and ends with the space that separates it from text.
func (p *printer) hanging(indent int, lead, text string) {
	p.hangingIn(indent, colour.Plain, lead, text)
}

// labelled is hanging for a lead that names what follows it, such as
// "Command: ": the lead is painted as a label.
func (p *printer) labelled(indent int, lead, text string) {
	p.hangingIn(indent, colour.Label, lead, text)
}

// hangingIn is hanging with the lead painted in a style. The text after
// the lead is always plain.
func (p *printer) hangingIn(indent int, style colour.Style, lead, text string) {
	hang := indent + utf8.RuneCountInString(lead)
	for slices.Contains(ownIndents, hang) {
		hang++
	}
	rows := wrapWords(Printable(text), max(p.width-hang, minValueWidth))
	p.leading(indent, strings.TrimRight(lead+rows[0], " "), styled(style, strings.TrimRight(lead, " ")))
	for _, row := range rows[1:] {
		p.line(hang, row)
	}
}

// summary writes a line of the closing summary, lead and text, all in one
// style. A summary that runs past the width wraps with a hanging indent
// under the first word after its lead, as a note does, so that a total
// carried onto the next line is not mistaken for a line of its own. The
// summary is RaadMap's own words and counts, never a service's text, so
// the indent stays under that word even where it is one of ownIndents.
func (p *printer) summary(style colour.Style, lead, text string) {
	hang := utf8.RuneCountInString(lead)
	rows := wrapWords(Printable(text), max(p.width-hang, minValueWidth))
	p.styledLine(0, style, lead+rows[0])
	for _, row := range rows[1:] {
		p.styledLine(hang, style, row)
	}
}

// paragraph writes the report's own prose wrapped to its width at the given
// indent, every line starting at that indent. Text a service supplied goes
// through hanging instead.
func (p *printer) paragraph(indent int, text string) {
	p.paragraphIn(indent, colour.Plain, text)
}

// paragraphIn is paragraph with every line in one style.
func (p *printer) paragraphIn(indent int, style colour.Style, text string) {
	for _, row := range wrapWords(Printable(text), max(p.width-indent, minValueWidth)) {
		p.styledLine(indent, style, row)
	}
}

// opened is paragraph for prose that opens with a word of its own, such as
// "Note:" or "Condition:". opening is that word, which text begins with;
// it is painted in the style and the rest is plain.
func (p *printer) opened(indent int, style colour.Style, opening, text string) {
	for i, row := range wrapWords(Printable(text), max(p.width-indent, minValueWidth)) {
		if i == 0 {
			p.leading(indent, row, styled(style, opening))
			continue
		}
		p.line(indent, row)
	}
}

// row writes text whose columns are already aligned. It is written as it
// stands when it fits the report's width. Otherwise as many whole columns as
// fit are written as they stand, so the columns of a long row still line up
// with its neighbours, and the columns left over follow on further lines
// indented under the first, still set apart by the gap between columns.
//
// The row is given in pieces, each with its style. The first line written
// is painted as far as it still begins with them (see leading); the lines
// that follow it are plain.
func (p *printer) row(indent int, pieces ...part) {
	text := Printable(joinParts(pieces))
	room := p.width - indent
	if utf8.RuneCountInString(text) <= room {
		p.leading(indent, text, pieces...)
		return
	}
	head, rest := splitAtColumn(text, room)
	if head != "" {
		p.leading(indent, head, pieces...)
	}
	for i, column := range wrapColumns(rest, max(room-portIndent, minValueWidth)) {
		if i == 0 && head == "" {
			p.leading(indent, column, pieces...)
			continue
		}
		p.line(indent+portIndent, column)
	}
}

// joinParts returns the text of the pieces of a line, as it is printed
// with colour off.
func joinParts(pieces []part) string {
	var b strings.Builder
	for _, piece := range pieces {
		b.WriteString(piece.text)
	}
	return b.String()
}

// tableRow writes one row of a table whose last column holds a value that
// may be long, such as the version of a service. A row that fits the
// report's width is written as it stands. Otherwise the last cell is
// wrapped, and its further lines start under its own column, so the columns
// before it still line up with the rows above and below.
//
// The last cell is text a service supplied. Like the further lines of
// hanging, the lines it continues on never start at an indent where the
// report starts lines of its own, so no part of it can pass for a heading,
// a port or a field.
//
// styles gives the style of each cell; the gaps between cells are plain.
func (p *printer) tableRow(cells []string, styles []colour.Style, widths []int) {
	pieces := alignParts(cells, styles, widths)
	whole := Printable(alignRow(cells, widths))
	last := Printable(cells[len(cells)-1])
	hang := lastColumnStart(widths)
	if utf8.RuneCountInString(whole) <= p.width || last == "" {
		p.leading(0, whole, pieces...)
		return
	}
	for slices.Contains(ownIndents, hang) {
		hang++
	}
	rows := wrapWords(last, max(p.width-hang, minValueWidth))
	p.leading(0, strings.TrimSuffix(whole, last)+rows[0], pieces...)
	for _, row := range rows[1:] {
		p.styledLine(hang, styles[len(styles)-1], row)
	}
}

// wrapColumns splits the columns of a row, which columnGap sets apart, into
// rows of at most width characters. Columns that share a row keep the gap
// between them, so a reader still sees where one ends and the next begins.
// A column too long for a row of its own is wrapped like prose, and the
// next column may follow on its last line. It always returns at least one
// row.
func wrapColumns(text string, width int) []string {
	var rows []string
	row := ""
	for _, column := range strings.Split(text, columnGap) {
		column = strings.TrimSpace(column)
		switch {
		case column == "":
			continue
		case row == "":
			row = column
		case utf8.RuneCountInString(row)+len(columnGap)+utf8.RuneCountInString(column) <= width:
			row += columnGap + column
		default:
			rows = append(rows, row)
			row = column
		}
		if utf8.RuneCountInString(row) > width {
			wrapped := wrapWords(row, width)
			rows = append(rows, wrapped[:len(wrapped)-1]...)
			row = wrapped[len(wrapped)-1]
		}
	}
	return append(rows, row)
}

// splitAtColumn cuts an aligned row at the last gap between two columns that
// leaves the first part within room characters. It returns that part and
// what follows the gap. When not even the first column fits, the first part
// is empty and the whole row is returned as the rest.
func splitAtColumn(text string, room int) (head, rest string) {
	cut := -1
	for i, width := 0, 0; i < len(text); width++ {
		if width > room {
			break
		}
		if strings.HasPrefix(text[i:], columnGap) && strings.TrimSpace(text[:i]) != "" {
			cut = i
		}
		_, size := utf8.DecodeRuneInString(text[i:])
		i += size
	}
	if cut < 0 {
		return "", text
	}
	return strings.TrimRight(text[:cut], " "), strings.TrimLeft(text[cut:], " ")
}

// flush writes what is buffered and returns the first error met.
func (p *printer) flush() error {
	if p.err != nil {
		return p.err
	}
	return p.w.Flush()
}

// padRight pads s with spaces to width characters; a longer s is followed by
// one space so the next column never touches it.
func padRight(s string, width int) string {
	gap := width - utf8.RuneCountInString(s)
	if gap < 1 {
		gap = 1
	}
	return s + strings.Repeat(" ", gap)
}

// wrapWords splits text into rows of at most width characters, breaking at
// spaces. A single word longer than width keeps a row to itself. It always
// returns at least one row.
func wrapWords(text string, width int) []string {
	words := strings.Fields(text)
	if len(words) == 0 {
		return []string{""}
	}
	rows := []string{}
	row := words[0]
	for _, word := range words[1:] {
		if utf8.RuneCountInString(row)+1+utf8.RuneCountInString(word) > width {
			rows = append(rows, row)
			row = word
			continue
		}
		row += " " + word
	}
	return append(rows, row)
}

// lineFeedEscape ends a line of a quoted answer.
const lineFeedEscape = `\n`

// wrapQuoted splits an answer quoted by Quote into rows of at most width
// characters. A row ends after each \n escape, so the answer reads line by
// line as the service sent it, and neither an escape nor a character is
// ever split across rows (see escapeUnit).
func wrapQuoted(quoted string, width int) []string {
	var rows []string
	var row strings.Builder
	rowLength := 0
	for i := 0; i < len(quoted); {
		unit := escapeUnit(quoted[i:])
		unitLength := utf8.RuneCountInString(unit)
		if rowLength > 0 && rowLength+unitLength > width {
			rows = append(rows, row.String())
			row.Reset()
			rowLength = 0
		}
		row.WriteString(unit)
		rowLength += unitLength
		i += len(unit)
		if unit == lineFeedEscape {
			rows = append(rows, row.String())
			row.Reset()
			rowLength = 0
		}
	}
	if rowLength > 0 {
		rows = append(rows, row.String())
	}
	return rows
}
