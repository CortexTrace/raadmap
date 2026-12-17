package terminal

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/colour"
)

// TestWriteLinesWritesOutWhatATerminalCouldActOn checks the one writer of
// the commands' own lines: printable text in any script is left as it is,
// and everything else is written out, a line break included, so one line
// given is one line printed.
func TestWriteLinesWritesOutWhatATerminalCouldActOn(t *testing.T) {
	cases := map[string]string{
		"OpenSSH 9.9":           "OpenSSH 9.9",
		"caf\u00e9":             "caf\u00e9",
		"a\x1b[2Jb":             `a\x1b[2Jb`,
		"line\nbreak\ttab\rend": `line\nbreak\ttab\rend`,
		"csi\u009b31m":          `csi\u{9b}31m`,
		"flip\u202eevil":        `flip\u{202e}evil`,
		"bad\xff\xfebytes":      `bad\xff\xfebytes`,
		"bell\x07 and del\x7f":  `bell\x07 and del\x7f`,
	}
	for in, want := range cases {
		var buf bytes.Buffer
		WriteLines(&buf, in)
		if got := buf.String(); got != want+"\n" {
			t.Errorf("WriteLines(%q) wrote %q, want %q and a line break", in, got, want)
		}
	}
	var buf bytes.Buffer
	WriteLines(&buf, "first", "second\nNote: forged")
	if want := "first\n" + `second\nNote: forged` + "\n"; buf.String() != want {
		t.Errorf("two lines were written as %q, want %q", buf.String(), want)
	}
}

// TestWriteLinefKeepsAValueOnItsLine checks that a value with a line break
// in it cannot start a second line of a formatted message.
func TestWriteLinefKeepsAValueOnItsLine(t *testing.T) {
	var buf bytes.Buffer
	WriteLinef(&buf, "unknown command %q, then %s", "x", "one\ntwo\x1b[2J")
	if want := `unknown command "x", then one\ntwo\x1b[2J` + "\n"; buf.String() != want {
		t.Errorf("wrote %q, want %q", buf.String(), want)
	}
}

// TestWriteTextKeepsTheLinesOfATextOfOurOwn checks that a text of several
// lines is printed as those lines, each made safe, with no empty line added
// for the line break that ends it, and with an empty line of the text kept.
func TestWriteTextKeepsTheLinesOfATextOfOurOwn(t *testing.T) {
	var buf bytes.Buffer
	WriteText(&buf, "Usage: one\n\nCommands:\n  two\x07\n")
	if want := "Usage: one\n\nCommands:\n" + `  two\x07` + "\n"; buf.String() != want {
		t.Errorf("wrote %q, want %q", buf.String(), want)
	}
}

// TestALineWriterPassesOnWholeLinesMadeSafe writes to a LineWriter as the
// flag package does: a message in pieces, a line that repeats a word of the
// command line with an escape in it, and a flag's description laid out with
// a tab. Each line leaves when its line break arrives, with the escape
// written out and the tab as spaces, and Close passes on the last line,
// which had no line break.
func TestALineWriterPassesOnWholeLinesMadeSafe(t *testing.T) {
	var buf bytes.Buffer
	w := NewLineWriter(&buf)
	fmt.Fprint(w, "flag provided but ")
	if buf.Len() != 0 {
		t.Fatalf("part of a line left before its line break: %q", buf.String())
	}
	fmt.Fprint(w, "not defined: -x\x1b[2J\n  -dir string\n    \tindex directory\nlast")
	if want := `flag provided but not defined: -x\x1b[2J` + "\n  -dir string\n        index directory\n"; buf.String() != want {
		t.Errorf("wrote %q, want %q", buf.String(), want)
	}
	if err := w.Close(); err != nil || !bytes.HasSuffix(buf.Bytes(), []byte("index directory\nlast\n")) {
		t.Errorf("after Close: %q, err %v; want the last line passed on", buf.String(), err)
	}
}

// hostileLine is a line that tries to paint the terminal itself: the very
// sequences the palette writes, and one that clears the screen.
const hostileLine = "Note: \x1b[31mforged\x1b[0m\x1b[2J and a\nsecond line"

// hostileLineShown is hostileLine as every writer of this package shows it.
const hostileLineShown = `Note: \x1b[31mforged\x1b[0m\x1b[2J and a\nsecond line`

// TestWriteStyledPaintsALineItHasMadeSafe checks the writer of a painted
// line: the line is made safe as WriteLines makes it, and the palette's
// sequences are put round the result, so the only escape characters written
// are the two of the palette.
func TestWriteStyledPaintsALineItHasMadeSafe(t *testing.T) {
	var buf bytes.Buffer
	WriteStyled(&buf, colour.On(), colour.Error, hostileLine)
	if want := "\x1b[31m" + hostileLineShown + "\x1b[0m\n"; buf.String() != want {
		t.Errorf("wrote %q, want %q", buf.String(), want)
	}
	if got := strings.Count(buf.String(), "\x1b"); got != 2 {
		t.Errorf("%d escape characters were written, want the palette's two", got)
	}
}

// TestWriteOpenedPaintsOnlyTheWordALineOpensWith checks the writer of a
// line with a label: the label is painted, the rest is plain and safe, and
// a line that opens another way is not painted at all.
func TestWriteOpenedPaintsOnlyTheWordALineOpensWith(t *testing.T) {
	var buf bytes.Buffer
	WriteOpened(&buf, colour.On(), colour.Note, "Note:", hostileLine, "A remark. Note: not a label here", "\x1b[33mNote:\x1b[0m forged")
	want := "\x1b[33mNote:\x1b[0m" + strings.TrimPrefix(hostileLineShown, "Note:") + "\n" +
		"A remark. Note: not a label here\n" +
		`\x1b[33mNote:\x1b[0m forged` + "\n"
	if buf.String() != want {
		t.Errorf("wrote %q, want %q", buf.String(), want)
	}
}

// TestWritePartsPaintsPiecesItHasMadeSafe checks the writer of a line made
// of painted pieces: every piece is made safe as WriteLines makes a line,
// a hostile one included, and the palette's sequences are put round each
// painted piece, so the only escape characters written are the palette's.
// With colour off the line is what WriteLines writes for the pieces joined.
func TestWritePartsPaintsPiecesItHasMadeSafe(t *testing.T) {
	parts := []Part{{Style: colour.Label, Text: "Label:"}, {Style: colour.Plain, Text: " "}, {Style: colour.Error, Text: hostileLine}}
	var on bytes.Buffer
	WriteParts(&on, colour.On(), parts...)
	want := colour.On().Paint(colour.Label, "Label:") + " " + colour.On().Paint(colour.Error, hostileLineShown) + "\n"
	if on.String() != want {
		t.Errorf("wrote %q, want %q", on.String(), want)
	}
	if got, palette := strings.Count(on.String(), "\x1b"), strings.Count(want, "\x1b"); got != palette || palette != 4 {
		t.Errorf("%d escape characters were written, want the palette's four", got)
	}
	var off, plain bytes.Buffer
	WriteParts(&off, colour.Off(), parts...)
	WriteLines(&plain, "Label: "+hostileLine)
	if off.String() != plain.String() {
		t.Errorf("with colour off the pieces were written %q, want %q", off.String(), plain.String())
	}
}

// TestAPaletteThatIsOffWritesWhatWriteLinesWrites checks that the painted
// writers add nothing when colour is off: the words on a pipe are the words
// on a terminal.
func TestAPaletteThatIsOffWritesWhatWriteLinesWrites(t *testing.T) {
	lines := []string{hostileLine, "Note: a note", "raadmap: an error", ""}
	var plain, styled, opened bytes.Buffer
	WriteLines(&plain, lines...)
	WriteStyled(&styled, colour.Off(), colour.Error, lines...)
	WriteOpened(&opened, colour.Off(), colour.Note, "Note:", lines...)
	if styled.String() != plain.String() || opened.String() != plain.String() {
		t.Errorf("with colour off the writers differ:\n%q\n%q\n%q", plain.String(), styled.String(), opened.String())
	}
	var on bytes.Buffer
	WriteStyled(&on, colour.On(), colour.Error, lines...)
	if colour.Strip(on.String()) != plain.String() {
		t.Errorf("colour changed the words: %q, without colour %q", colour.Strip(on.String()), plain.String())
	}
}
