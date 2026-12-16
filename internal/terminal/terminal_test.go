package terminal

import (
	"bytes"
	"fmt"
	"testing"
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
