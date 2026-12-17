package terminal

import (
	"bytes"
	"errors"
	"flag"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/output"
)

// flagValues are the flags of a command made for these tests: one of each
// kind the commands declare.
type flagValues struct {
	dir   *string
	limit *int
	quiet *bool
	json  *bool
}

// testFlags declares the flags on a new set that prints to out.
func testFlags(out io.Writer) (*flag.FlagSet, flagValues) {
	fs := flag.NewFlagSet("raadmap test lookup", flag.ContinueOnError)
	fs.SetOutput(NewLineWriter(out))
	fs.Usage = func() { WriteLines(out, "Usage: raadmap test lookup [flags] <word>") }
	return fs, flagValues{
		dir:   fs.String("dir", "", "a directory"),
		limit: fs.Int("limit", 50, "a number"),
		quiet: fs.Bool("q", false, "a switch"),
		json:  fs.Bool("json", false, "another switch"),
	}
}

// TestParseFlagsReadsACommandLineAsTheFlagPackageDoes gives the same words
// to ParseFlags and to the flag package's own Parse, and checks that both
// leave the same values in the flags and the same arguments after them:
// every way of writing a flag, where the flags end, and what follows them.
func TestParseFlagsReadsACommandLineAsTheFlagPackageDoes(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"OpenSSH", "9.6p1"},
		{"-q", "-dir", "/tmp/index", "OpenSSH", "9.6p1"},
		{"--q", "--dir=/tmp/index", "-limit=7", "word"},
		{"-json=false", "-q=true", "-limit", "0"},
		{"-dir", "-q", "word"},
		{"-dir=", "word"},
		{"-dir=a=b", "word"},
		{"-q", "--", "-dir", "x"},
		{"--", "-q"},
		{"-q", "-", "-json"},
		{"word", "-q"},
		{"-limit", "-3", "word"},
	} {
		ours, oursValues := testFlags(io.Discard)
		theirs, theirValues := testFlags(io.Discard)
		if err := ParseFlags(ours, args, nil); err != nil {
			t.Errorf("%q: ParseFlags failed: %v", args, err)
			continue
		}
		if err := theirs.Parse(args); err != nil {
			t.Fatalf("%q: the flag package failed: %v", args, err)
		}
		if *oursValues.dir != *theirValues.dir || *oursValues.limit != *theirValues.limit || *oursValues.quiet != *theirValues.quiet || *oursValues.json != *theirValues.json {
			t.Errorf("%q: the flags are (%q, %d, %t, %t), and the flag package reads (%q, %d, %t, %t)", args,
				*oursValues.dir, *oursValues.limit, *oursValues.quiet, *oursValues.json,
				*theirValues.dir, *theirValues.limit, *theirValues.quiet, *theirValues.json)
		}
		if !slices.Equal(ours.Args(), theirs.Args()) {
			t.Errorf("%q: the arguments are %q, and the flag package reads %q", args, ours.Args(), theirs.Args())
		}
	}
}

// hostileWord is a word no honest command line holds: an escape sequence
// that clears the screen, a backslash of the user's own, a character that
// reorders text, a double quote and a tab.
const hostileWord = "a\x1b[2Jb\\c\u202ed\"e\tf"

// TestAMistakeInAFlagEchoesTheWordAsEveryCommandDoes checks each mistake
// ParseFlags reports: the line begins with the command, repeats the word at
// fault through output.Echo, written out and never dropped, and is followed
// by the usage. No other notation for a character that does not print
// appears in it.
func TestAMistakeInAFlagEchoesTheWordAsEveryCommandDoes(t *testing.T) {
	const usage = "Usage: raadmap test lookup [flags] <word>\n"
	for what, c := range map[string]struct {
		args []string
		want string
	}{
		"an unknown flag":              {[]string{"-" + hostileWord}, "unknown flag -" + output.Echo(hostileWord)},
		"an unknown flag, two dashes":  {[]string{"-q", "--fast"}, "unknown flag -fast"},
		"an unknown flag with a value": {[]string{"-fast=" + hostileWord}, "unknown flag -fast"},
		"a number that is none":        {[]string{"-limit", hostileWord}, output.EchoQuoted(hostileWord) + " is not a value for -limit: parse error"},
		"a number given in the word":   {[]string{"-limit=" + hostileWord}, output.EchoQuoted(hostileWord) + " is not a value for -limit: parse error"},
		"a switch that is neither":     {[]string{"-json=" + hostileWord}, output.EchoQuoted(hostileWord) + " is not a value for -json: parse error"},
		"a flag with no value":         {[]string{"-q", "-dir"}, "-dir needs a value"},
		"a flag with no name":          {[]string{"-=" + hostileWord}, output.EchoQuoted("-="+hostileWord) + " is not a flag: a flag is one or two dashes and a name"},
		"three dashes":                 {[]string{"---q"}, `"---q" is not a flag: a flag is one or two dashes and a name`},
	} {
		var out bytes.Buffer
		fs, _ := testFlags(&out)
		if err := ParseFlags(fs, c.args, nil); !errors.Is(err, ErrUsage) {
			t.Errorf("%s: ParseFlags returned %v, want ErrUsage", what, err)
		}
		if want := "raadmap test lookup: " + c.want + "\n" + usage; out.String() != want {
			t.Errorf("%s: printed\n%q\nwant\n%q", what, out.String(), want)
		}
		if strings.Contains(out.String(), `\u202e`) || strings.Contains(out.String(), `\"`) {
			t.Errorf("%s: the mistake is written in a second notation: %q", what, out.String())
		}
	}
}

// TestAskingForHelpPrintsTheUsage checks the two flags that ask for the
// list of flags: the usage is printed and flag.ErrHelp returned, as the
// flag package does it, and the words after them are not read.
func TestAskingForHelpPrintsTheUsage(t *testing.T) {
	for _, args := range [][]string{{"-h"}, {"--help"}, {"-q", "-help", "-" + hostileWord}} {
		var out bytes.Buffer
		fs, _ := testFlags(&out)
		if err := ParseFlags(fs, args, nil); !errors.Is(err, flag.ErrHelp) {
			t.Errorf("%q: ParseFlags returned %v, want flag.ErrHelp", args, err)
		}
		if want := "Usage: raadmap test lookup [flags] <word>\n"; out.String() != want {
			t.Errorf("%q: printed %q, want %q", args, out.String(), want)
		}
	}
}

// TestACommandMayDeclareAFlagNamedH checks that a command's own flag takes
// the place of the request for help of the same name.
func TestACommandMayDeclareAFlagNamedH(t *testing.T) {
	fs, _ := testFlags(io.Discard)
	human := fs.Bool("h", false, "a flag of the command's own")
	if err := ParseFlags(fs, []string{"-h"}, nil); err != nil || !*human {
		t.Errorf("the command's own -h was not set (value %t, error %v)", *human, err)
	}
}
