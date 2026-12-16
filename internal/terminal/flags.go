package terminal

import (
	"errors"
	"flag"
	"fmt"
	"slices"
	"strings"

	"github.com/cortextrace/raadmap/internal/output"
)

// This file reads the flags of the "vuln" and "vendor" commands. They are
// declared with the standard flag package, which keeps their values and
// prints the list of them for -h. The words of the command line are read
// here and not by that package, for one reason: a mistake is then reported
// in RaadMap's words, and the word at fault is repeated as every command
// repeats a word the user typed (output.Echo). The flag package repeats it
// in a notation of its own, or not written out at all.
//
// The command line is read the way the flag package documents:
//
//	-name, --name          a switch, or a flag whose value is the next word
//	-name=value            a flag with its value
//	--                     ends the flags; every later word is an argument
//
// and the flags end before the first word that is not one. A lone "-" is
// such a word.

// ErrUsage reports that the command line was wrong. ParseFlags has printed
// what was wrong with it and how the command is used.
var ErrUsage = errors.New("the command line was wrong")

// Marks of a flag as it is typed.
const (
	// flagDash begins a flag, once or twice.
	flagDash = "-"
	// flagsEnd is the word after which nothing is a flag.
	flagsEnd = "--"
	// valueMark joins a flag to a value given in the same word.
	valueMark = "="
	// switchedOn is the value of a switch named without one.
	switchedOn = "true"
)

// helpNames are the flags that ask for the list of flags, unless the
// command declares a flag of that name for a use of its own.
var helpNames = []string{"h", "help"}

// switchValue is how the flag package marks the value of a switch: a flag
// that may be named without a value.
type switchValue interface {
	IsBoolFlag() bool
}

// ParseFlags reads the flags at the start of args into fs and leaves the
// words after them as the arguments of fs (fs.Args), as fs.Parse does.
//
// It returns nil when the command should go on, flag.ErrHelp when the list
// of flags was asked for and has been printed, and ErrUsage when the
// command line was wrong. A mistake is printed to the output of fs, in one
// line that begins with the name of fs and repeats the word at fault
// through output.Echo, followed by the usage of fs.
func ParseFlags(fs *flag.FlagSet, args []string) error {
	for len(args) > 0 {
		word := args[0]
		if len(word) < 2 || !strings.HasPrefix(word, flagDash) {
			break
		}
		args = args[1:]
		if word == flagsEnd {
			break
		}
		name, value, hasValue := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(word, flagDash), flagDash), valueMark)
		if name == "" || strings.HasPrefix(name, flagDash) {
			return mistake(fs, "%s is not a flag: a flag is one or two dashes and a name", output.EchoQuoted(word))
		}
		declared := fs.Lookup(name)
		switch {
		case declared == nil && slices.Contains(helpNames, name):
			fs.Usage()
			return flag.ErrHelp
		case declared == nil:
			return mistake(fs, "unknown flag -%s", output.Echo(name))
		case !hasValue && isSwitch(declared):
			value = switchedOn
		case !hasValue && len(args) == 0:
			return mistake(fs, "-%s needs a value", name)
		case !hasValue:
			value, args = args[0], args[1:]
		}
		if err := fs.Set(name, value); err != nil {
			return mistake(fs, "%s is not a value for -%s: %v", output.EchoQuoted(value), name, err)
		}
	}
	// The flag set takes the remaining words as its arguments. After the
	// mark that ends the flags it reads none of them as a flag.
	return fs.Parse(append([]string{flagsEnd}, args...))
}

// isSwitch reports whether a declared flag may be named without a value.
func isSwitch(declared *flag.Flag) bool {
	value, ok := declared.Value.(switchValue)
	return ok && value.IsBoolFlag()
}

// mistake prints what is wrong with the command line, then the usage of
// fs, and returns ErrUsage. The words of a mistake that came from the
// command line are echoed by the caller, so the line holds text that
// prints and one kind of escape.
func mistake(fs *flag.FlagSet, format string, args ...any) error {
	WriteLinef(fs.Output(), "%s: %s", fs.Name(), fmt.Sprintf(format, args...))
	fs.Usage()
	return ErrUsage
}
