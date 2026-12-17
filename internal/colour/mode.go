package colour

import (
	"errors"
	"io"
	"os"
	"slices"
	"strings"
)

// Mode is what the command line says about colour.
type Mode int

// The modes of the colour option.
const (
	// Auto uses colour when the stream is a terminal that can show it and
	// the environment does not ask for plain text.
	Auto Mode = iota
	// Always uses colour whatever the stream is.
	Always
	// Never uses none.
	Never
)

// The values of the colour option, as they are typed.
const (
	autoWord   = "auto"
	alwaysWord = "always"
	neverWord  = "never"
)

// ModeWords are the values of the colour option, in the order the
// documentation gives them.
var ModeWords = []string{autoWord, alwaysWord, neverWord}

// ParseMode reads a value of the colour option. It reports false for a
// word that is not one.
func ParseMode(word string) (Mode, bool) {
	switch word {
	case autoWord:
		return Auto, true
	case alwaysWord:
		return Always, true
	case neverWord:
		return Never, true
	}
	return Auto, false
}

// Set reads a value of the colour option into the mode, so that a Mode can
// be given to a flag set of the standard flag package as the value of the
// option (flag.Value). A word that is not one of ModeWords is refused.
func (m *Mode) Set(word string) error {
	mode, ok := ParseMode(word)
	if !ok {
		return errors.New("must be " + strings.Join(ModeWords[:len(ModeWords)-1], ", ") + " or " + ModeWords[len(ModeWords)-1])
	}
	*m = mode
	return nil
}

// OptionNames are the spellings of the option that says when to colour,
// without their dashes: the one most command lines use, and the one this
// project writes. Every command of RaadMap takes both.
var OptionNames = []string{"color", "colour"}

// optionsEnd is the word after which a command line holds no option.
const optionsEnd = "--"

// ModeOf reads what a command line says about colour, and nothing else of
// it: the last value of the colour option, with one dash or two, joined by
// "=" or in the next word, that is one of ModeWords, or Auto when there is
// none. Reading stops at "--". It is for the lines a command prints before
// it has read its command line, or when it could not read it: a mistake
// in another option is then still reported in the colours asked for, or in
// none.
func ModeOf(args []string) Mode {
	mode := Auto
	for i := 0; i < len(args) && args[i] != optionsEnd; i++ {
		name, value, joined := strings.Cut(strings.TrimLeft(args[i], "-"), "=")
		if !strings.HasPrefix(args[i], "-") || !slices.Contains(OptionNames, name) {
			continue
		}
		if !joined && i+1 < len(args) {
			i++
			value = args[i]
		}
		if given, ok := ParseMode(value); ok {
			mode = given
		}
	}
	return mode
}

// String returns the mode as it is typed.
func (m Mode) String() string {
	switch m {
	case Always:
		return alwaysWord
	case Never:
		return neverWord
	}
	return autoWord
}

// The variables of the environment that ask for plain text.
const (
	// NoColorEnv is the variable of no-color.org: when it is set to
	// anything but the empty string, a program adds no colour of its own.
	NoColorEnv = "NO_COLOR"
	// TermEnv names the kind of terminal, and DumbTerminal is the kind
	// that understands no escape sequence.
	TermEnv      = "TERM"
	DumbTerminal = "dumb"
)

// Stream is what Choose needs to know of the stream a palette is for.
type Stream struct {
	// Terminal reports that the stream is a terminal.
	Terminal bool
	// Enable makes the terminal understand escape sequences and reports
	// whether it does. It is called only for a terminal, and at most once.
	// Nil means the terminal needs nothing done. On Windows it switches on
	// the console's virtual terminal processing, which a console older
	// than Windows 10 does not have.
	Enable func() bool
}

// Choose returns the palette for a stream.
//
// Never gives plain text. Always gives colour, except on a terminal that
// cannot be made to understand escape sequences, where they would be
// printed as characters. Auto gives colour only when all of this holds:
// NO_COLOR is unset or empty, TERM is not "dumb", the stream is a terminal
// and the terminal understands escape sequences. So a pipe and a file get
// plain text unless the command line says Always.
//
// lookup reads a variable of the environment, as os.LookupEnv does.
func Choose(mode Mode, lookup func(string) (string, bool), stream Stream) Palette {
	switch mode {
	case Never:
		return Off()
	case Always:
		if stream.Terminal && !stream.understands() {
			return Off()
		}
		return On()
	}
	if value, _ := lookup(NoColorEnv); value != "" {
		return Off()
	}
	if value, _ := lookup(TermEnv); value == DumbTerminal {
		return Off()
	}
	if !stream.Terminal || !stream.understands() {
		return Off()
	}
	return On()
}

// understands makes the terminal understand escape sequences, where that
// takes anything, and reports whether it does.
func (s Stream) understands() bool {
	return s.Enable == nil || s.Enable()
}

// For returns the palette for what is written to w on this machine, with
// the environment of the process. Only a file of the operating system can
// be a terminal; any other writer is treated as a pipe is.
func For(mode Mode, w io.Writer) Palette {
	return Choose(mode, os.LookupEnv, StreamOf(w))
}

// StreamOf describes a writer for Choose: whether it is a terminal of this
// machine, and how that terminal is made to understand escape sequences.
func StreamOf(w io.Writer) Stream {
	file, ok := w.(*os.File)
	if !ok || file == nil {
		return Stream{}
	}
	descriptor := file.Fd()
	if !isTerminal(descriptor) {
		return Stream{}
	}
	return Stream{Terminal: true, Enable: func() bool { return enableSequences(descriptor) }}
}
