// Package colour holds the colours of what RaadMap prints on a terminal:
// which colour each area of the output has, when colour is used at all,
// and the escape sequences that paint it.
//
// Colour is for a person reading a terminal. It is used when the stream
// being written to is a terminal, and never in a file or a pipe unless the
// command line asks for it (see Mode and Choose). The words are the same
// with colour and without: colour marks what the words already say, so no
// reader depends on it.
//
// The escape sequences are the only ones RaadMap ever writes, and they are
// written by its own writers around text that was made safe already: the
// writer of the readable report (internal/output) and the writer of every
// other line (internal/terminal). Nothing a scanned service sent can add
// one, because every escape character in such text is written out before
// the text reaches a writer.
//
// The colours are eight of the sixteen a terminal's own theme defines,
// with bold and reverse video. The theme decides the exact shade of each,
// so a light theme and a dark one each show the shades made for it.
// Sentences are left in the terminal's own colour; a colour goes on a
// label, a state, a name or a mark, which stays readable where a whole
// sentence in a pale shade would not.
package colour

import "strings"

// Style is an area of the output. Each has one look (see sequences).
type Style int

// The areas of the output.
const (
	// Plain is text in the terminal's own colour.
	Plain Style = iota
	// Heading is the line that opens a report and the words that open the
	// report of a host.
	Heading
	// Host is the name or address a report is about.
	Host
	// Open is the state of an open port.
	Open
	// Closed is the state of a closed port.
	Closed
	// Uncertain is the state of a port that is filtered, or that is open
	// or filtered and the scan cannot tell which.
	Uncertain
	// Service is the name of the service on a port.
	Service
	// Label is the name of a field, of a section or of a column.
	Label
	// Critical, High, Medium and Low are the severity bands of a
	// vulnerability.
	Critical
	High
	Medium
	Low
	// Exploited is the mark of a vulnerability known to be exploited.
	Exploited
	// Note is the label of a note or of a caveat.
	Note
	// Error is a line that reports an error.
	Error
	// Summary is the closing summary of a report.
	Summary
)

// The parameters of the escape sequences, as ECMA-48 numbers them.
const (
	bold    = "1"
	reverse = "7"
	red     = "31"
	green   = "32"
	yellow  = "33"
	blue    = "34"
	magenta = "35"
	cyan    = "36"
	// separator stands between two parameters of one sequence.
	separator = ";"
)

// The frame of an escape sequence that sets how text is shown.
const (
	// introducer begins a sequence and final ends it; the parameters
	// stand between them.
	introducer = "\x1b["
	final      = "m"
	// reset is the sequence that ends every painted text: it returns the
	// terminal to its own colours.
	reset = introducer + "0" + final
)

// sequences gives each style the parameters of the sequence that begins
// it. A style that is not here is not painted.
//
// Blue is used at its normal weight. The faint attribute would make it a
// "dim blue", but a faint blue falls below a contrast of 2.5 to 1 on dark
// and light themes alike, so labels would not read.
var sequences = map[Style]string{
	Heading:   bold,
	Host:      bold + separator + cyan,
	Open:      green,
	Closed:    red,
	Uncertain: yellow,
	Service:   bold,
	Label:     blue,
	Critical:  bold + separator + magenta,
	High:      red,
	Medium:    yellow,
	Low:       blue,
	Exploited: bold + separator + reverse + separator + red,
	Note:      yellow,
	Error:     red,
	Summary:   bold,
}

// Palette paints text, or leaves it as it is. The zero value leaves it as
// it is, so a writer that was given no palette writes plain text.
type Palette struct {
	// on reports that text is painted.
	on bool
}

// On returns the palette that paints.
func On() Palette {
	return Palette{on: true}
}

// Off returns the palette that leaves text as it is.
func Off() Palette {
	return Palette{}
}

// Enabled reports whether the palette paints.
func (p Palette) Enabled() bool {
	return p.on
}

// Paint returns text in the look of a style: the sequence that begins the
// style, the text, and the sequence that returns the terminal to its own
// colours. Text is returned as it is when the palette is off, when the
// style has no look or when there is no text.
//
// The text must have been made safe for a terminal already. Paint is
// called by the two writers that do so and by nothing else (a test of each
// package that prints holds the rest of the program to that), and only
// after they have written out every escape character of the text, so the
// sequences in what they write are the ones added here.
func (p Palette) Paint(style Style, text string) string {
	begin, painted := sequences[style]
	if !p.on || !painted || text == "" {
		return text
	}
	return introducer + begin + final + text + reset
}

// Sequences returns every escape sequence a palette can write: the one
// that begins each style and the one that ends them all. A test uses it to
// show that a piece of output holds no other.
func Sequences() []string {
	all := []string{reset}
	for _, begin := range sequences {
		all = append(all, introducer+begin+final)
	}
	return all
}

// Strip returns text with every sequence a palette writes taken out: the
// text as it is printed with colour off. Any other escape sequence is left
// where it is.
func Strip(text string) string {
	for _, sequence := range Sequences() {
		text = strings.ReplaceAll(text, sequence, "")
	}
	return text
}

// Severity returns the style of a severity band of a vulnerability, by its
// published name in any capitals. A band with another name, or none, is
// Plain.
func Severity(band string) Style {
	switch strings.ToLower(band) {
	case "critical":
		return Critical
	case "high":
		return High
	case "medium":
		return Medium
	case "low":
		return Low
	}
	return Plain
}
