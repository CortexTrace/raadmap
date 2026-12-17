// Package terminal holds the one way RaadMap's commands write a line of
// their own to a terminal: the notes, messages, progress and closing remarks
// of a scan, a refusal, the list of targets, and everything the vuln and
// vendor commands print. The reports are not written here; their writers
// (internal/output) make their own text safe, by the same rule.
//
// A line can carry words RaadMap did not write: the name of a network
// interface, the reason something failed in the words of whatever reported
// it, a summary from the vulnerability index, the name of an organisation
// from a registry, a word of the command line repeated in a message. The
// terminal does not rely on any of them. The rule is kept here, once, and
// not by each caller for the words it knows to be foreign: a caller cannot
// forget it, and a line reads the same wherever it is printed.
//
// A word of the command line is one of those words, and it is a value: the
// code that puts it into a message sanitises it there, as every value is
// (output.Echo), so its own backslash is doubled before the line is
// written. The flags of the vuln and vendor commands are read in this
// package for that reason (ParseFlags).
//
// A test in each package that prints reads the package's source and fails
// when anything but this package writes to a stream (internal/streamtest).
package terminal

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/cortextrace/raadmap/internal/colour"
	"github.com/cortextrace/raadmap/internal/output"
)

// lineBreak ends a line.
const lineBreak = "\n"

// WriteLines writes each line to w, with a line break after it. Every
// character a terminal could act on is written out first (output.Printable):
// a control character, an escape, a character that reorders text, a byte
// that is not text. A line break inside a line is written out too, so one
// line given is one line printed and no text can forge a second.
//
// A backslash is left as it is. A line is RaadMap's own words around the
// values it names, and some of it may be sanitised already (a note, see
// output.PrintedNote), so the rule for one value (output.Sanitise, which
// doubles a backslash) is not the rule for a whole line.
func WriteLines(w io.Writer, lines ...string) {
	for _, line := range lines {
		fmt.Fprintln(w, output.Printable(line))
	}
}

// WriteStyled writes each line as WriteLines does, painted in a style for
// a terminal. The line is made safe first and painted after, so the escape
// sequences written are the palette's own and the words are those
// WriteLines writes. A palette that is off writes exactly what WriteLines
// does.
func WriteStyled(w io.Writer, paint colour.Palette, style colour.Style, lines ...string) {
	for _, line := range lines {
		fmt.Fprintln(w, paint.Paint(style, output.Printable(line)))
	}
}

// WriteOpened writes each line as WriteLines does and paints the word a
// line opens with, when it opens with it: the label of a note, say. The
// rest of the line, and a line that opens another way, are plain. As in
// WriteStyled the line is made safe first, and a palette that is off writes
// exactly what WriteLines does.
func WriteOpened(w io.Writer, paint colour.Palette, style colour.Style, opening string, lines ...string) {
	for _, line := range lines {
		safe := output.Printable(line)
		if rest, opens := strings.CutPrefix(safe, opening); opens {
			safe = paint.Paint(style, opening) + rest
		}
		fmt.Fprintln(w, safe)
	}
}

// Part is a piece of a line and the style it is painted in (WriteParts).
type Part struct {
	// Style is the look of the piece; colour.Plain leaves it unpainted.
	Style colour.Style
	// Text is the piece's words.
	Text string
}

// WriteParts writes one line made of pieces, each painted in its style
// for a terminal. As in WriteStyled each piece is made safe first and
// painted after, so the line holds the words WriteLines writes for the
// pieces joined, and a palette that is off writes exactly that.
func WriteParts(w io.Writer, paint colour.Palette, parts ...Part) {
	var b strings.Builder
	for _, part := range parts {
		b.WriteString(paint.Paint(part.Style, output.Printable(part.Text)))
	}
	fmt.Fprintln(w, b.String())
}

// WriteLinef formats one line and writes it as WriteLines does. A value
// that holds a line break cannot start a second line: the break is written
// out with the rest.
func WriteLinef(w io.Writer, format string, args ...any) {
	WriteLines(w, fmt.Sprintf(format, args...))
}

// WriteText writes a text of several lines, each as WriteLines writes a
// line. It is for text that is RaadMap's own from the first word to the
// last, such as the list of a command's sub-commands: the line breaks of
// the text are kept as line breaks, so a caller must never build the text
// from a value it did not write. A line break that ends the text adds no
// empty line.
func WriteText(w io.Writer, text string) {
	WriteLines(w, strings.Split(strings.TrimSuffix(text, lineBreak), lineBreak)...)
}

// The tab a help text is laid out with, and the spaces it is printed as. A
// tab is a control character and would be written out as two characters.
const (
	tab       = "\t"
	tabSpaces = "    "
)

// LineWriter is a writer for code that RaadMap does not own and that must
// be handed one: the flag package, which prints a mistake in the command
// line and the list of a command's flags to the writer it is given. What is
// written to a LineWriter leaves a line at a time, each as WriteLines
// writes a line, with every tab as spaces.
//
// A line is passed on when its line break arrives. Close passes on what is
// left of a last line that had none. A LineWriter may be used by several
// goroutines.
type LineWriter struct {
	mu sync.Mutex
	w  io.Writer
	// pending is the part of a line written so far whose line break has
	// not arrived.
	pending []byte
}

// NewLineWriter returns a LineWriter that writes to w.
func NewLineWriter(w io.Writer) *LineWriter {
	return &LineWriter{w: w}
}

// Write takes the next bytes and passes on every line they complete. It
// never fails: the lines leave through WriteLines, which reports no error,
// as a line on a screen has no one to report one to.
func (l *LineWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pending = append(l.pending, p...)
	for {
		end := bytes.IndexByte(l.pending, lineBreak[0])
		if end < 0 {
			return len(p), nil
		}
		l.pass(string(l.pending[:end]))
		l.pending = l.pending[end+1:]
	}
}

// Close passes on a last line that ended without a line break.
func (l *LineWriter) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.pending) > 0 {
		l.pass(string(l.pending))
		l.pending = nil
	}
	return nil
}

// pass writes one line, its tabs as spaces.
func (l *LineWriter) pass(line string) {
	WriteLines(l.w, strings.ReplaceAll(line, tab, tabSpaces))
}
