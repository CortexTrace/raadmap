package colour

import (
	"bytes"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// allStyles is every style but Plain.
var allStyles = []Style{Heading, Host, Open, Closed, Uncertain, Service, Label,
	Critical, High, Medium, Low, Exploited, Note, Error, Summary}

// wellFormed is the shape of a sequence that sets how text is shown: the
// escape character, a bracket, numbers set apart by semicolons and "m".
var wellFormed = regexp.MustCompile(`^\x1b\[[0-9]+(;[0-9]+)*m$`)

func TestEveryStyleHasALook(t *testing.T) {
	for _, style := range allStyles {
		if _, ok := sequences[style]; !ok {
			t.Errorf("style %d has no sequence", style)
		}
	}
	if len(sequences) != len(allStyles) {
		t.Errorf("%d styles have a sequence and the test knows %d; name each new one in allStyles", len(sequences), len(allStyles))
	}
	if _, ok := sequences[Plain]; ok {
		t.Error("Plain must have no sequence")
	}
}

func TestEverySequenceOnlySetsHowTextIsShown(t *testing.T) {
	for _, sequence := range Sequences() {
		if !wellFormed.MatchString(sequence) {
			t.Errorf("%q is not a sequence that only sets how text is shown", sequence)
		}
	}
}

func TestPaintWrapsTextInItsStyleAndAReset(t *testing.T) {
	on := On()
	if got, want := on.Paint(Open, "open"), "\x1b[32mopen\x1b[0m"; got != want {
		t.Errorf("Paint(Open) = %q, want %q", got, want)
	}
	if got, want := on.Paint(Critical, "critical"), "\x1b[1;35mcritical\x1b[0m"; got != want {
		t.Errorf("Paint(Critical) = %q, want %q", got, want)
	}
	for _, style := range allStyles {
		painted := on.Paint(style, "text")
		if !strings.HasSuffix(painted, reset) || Strip(painted) != "text" {
			t.Errorf("style %d painted %q: it must end with the reset and hold the text unchanged", style, painted)
		}
	}
}

func TestPaintLeavesTextAloneWhenThereIsNothingToPaint(t *testing.T) {
	for what, got := range map[string]string{
		"a palette that is off": Off().Paint(Open, "open"),
		"the zero palette":      Palette{}.Paint(Open, "open"),
		"the plain style":       On().Paint(Plain, "open"),
		"a style without look":  On().Paint(Style(-1), "open"),
	} {
		if got != "open" {
			t.Errorf("%s painted %q", what, got)
		}
	}
	if got := On().Paint(Open, ""); got != "" {
		t.Errorf("no text was painted as %q", got)
	}
	if On().Enabled() == false || Off().Enabled() || (Palette{}).Enabled() {
		t.Error("Enabled does not say what the palette does")
	}
}

func TestStripTakesOutThePaletteAndNothingElse(t *testing.T) {
	foreign := "\x1b[2J"
	text := On().Paint(Host, "host") + " " + foreign + On().Paint(Exploited, "mark")
	if got, want := Strip(text), "host "+foreign+"mark"; got != want {
		t.Errorf("Strip = %q, want %q", got, want)
	}
}

func TestSeverityNamesTheStyleOfEachBand(t *testing.T) {
	for band, want := range map[string]Style{
		"critical": Critical, "CRITICAL": Critical, "high": High, "Medium": Medium, "low": Low,
		"": Plain, "none": Plain, "-": Plain,
	} {
		if got := Severity(band); got != want {
			t.Errorf("Severity(%q) = %d, want %d", band, got, want)
		}
	}
}

func TestParseModeReadsTheThreeWords(t *testing.T) {
	for word, want := range map[string]Mode{"auto": Auto, "always": Always, "never": Never} {
		got, ok := ParseMode(word)
		if !ok || got != want || got.String() != word {
			t.Errorf("ParseMode(%q) = %v, %v", word, got, ok)
		}
		if !slices.Contains(ModeWords, word) {
			t.Errorf("ModeWords lacks %q", word)
		}
	}
	for _, word := range []string{"", "yes", "Always", "on", "true"} {
		if _, ok := ParseMode(word); ok {
			t.Errorf("ParseMode accepted %q", word)
		}
	}
}

// environment returns a lookup of the given variables, in the manner of
// os.LookupEnv.
func environment(variables map[string]string) func(string) (string, bool) {
	return func(name string) (string, bool) {
		value, ok := variables[name]
		return value, ok
	}
}

// The streams the choice is tried on. The terminal is a stub: no test of
// the choice needs a real one.
var (
	terminal = Stream{Terminal: true}
	pipe     = Stream{}
	// oldConsole is a terminal that cannot be made to understand escape
	// sequences, as a console before Windows 10.
	oldConsole = Stream{Terminal: true, Enable: func() bool { return false }}
	// newConsole is one that can.
	newConsole = Stream{Terminal: true, Enable: func() bool { return true }}
)

func TestChooseFollowsEveryRule(t *testing.T) {
	plain := map[string]string{"TERM": "xterm-256color"}
	for _, c := range []struct {
		what        string
		mode        Mode
		environment map[string]string
		stream      Stream
		want        bool
	}{
		{"a terminal", Auto, plain, terminal, true},
		{"a terminal with no TERM at all", Auto, nil, terminal, true},
		{"a pipe or a file", Auto, plain, pipe, false},
		{"NO_COLOR set", Auto, map[string]string{"NO_COLOR": "1"}, terminal, false},
		{"NO_COLOR set to any word", Auto, map[string]string{"NO_COLOR": "false"}, terminal, false},
		{"NO_COLOR set to nothing", Auto, map[string]string{"NO_COLOR": ""}, terminal, true},
		{"TERM=dumb", Auto, map[string]string{"TERM": "dumb"}, terminal, false},
		{"a console that takes escape sequences", Auto, nil, newConsole, true},
		{"a console that takes none", Auto, nil, oldConsole, false},

		{"always, into a pipe", Always, plain, pipe, true},
		{"always, over NO_COLOR", Always, map[string]string{"NO_COLOR": "1"}, terminal, true},
		{"always, over TERM=dumb", Always, map[string]string{"TERM": "dumb"}, terminal, true},
		{"always, on a console that takes none", Always, nil, oldConsole, false},
		{"always, on a console that takes them", Always, nil, newConsole, true},

		{"never, on a terminal", Never, plain, terminal, false},
		{"never, on a console that takes them", Never, nil, newConsole, false},
	} {
		if got := Choose(c.mode, environment(c.environment), c.stream).Enabled(); got != c.want {
			t.Errorf("%s: colour is %v, want %v", c.what, got, c.want)
		}
	}
}

// TestAConsoleIsLeftAloneWhenNoColourIsWanted checks that the mode of a
// console is changed only for a run that will write colour to it.
func TestAConsoleIsLeftAloneWhenNoColourIsWanted(t *testing.T) {
	asked := 0
	console := Stream{Terminal: true, Enable: func() bool { asked++; return true }}
	Choose(Never, environment(nil), console)
	Choose(Auto, environment(map[string]string{"NO_COLOR": "1"}), console)
	Choose(Auto, environment(map[string]string{"TERM": "dumb"}), console)
	Choose(Auto, environment(nil), Stream{Enable: console.Enable})
	Choose(Always, environment(nil), Stream{Enable: console.Enable})
	if asked != 0 {
		t.Errorf("the console was changed %d time(s) for runs that write no colour to it", asked)
	}
	if !Choose(Auto, environment(nil), console).Enabled() || asked != 1 {
		t.Errorf("a run that writes colour changed the console %d time(s), want once", asked)
	}
}

func TestOnlyATerminalOfTheSystemIsATerminal(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "report")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	var missing *os.File
	for what, stream := range map[string]Stream{
		"a buffer in memory": StreamOf(&bytes.Buffer{}),
		"a file":             StreamOf(file),
		"a pipe":             StreamOf(writer),
		"no file at all":     StreamOf(missing),
	} {
		if stream.Terminal || stream.Enable != nil {
			t.Errorf("%s was taken for a terminal", what)
		}
	}
}

// TestAFileGetsNoColourUnlessAsked runs the choice as a command does, with
// the environment of the process, on a stream that is not a terminal.
func TestAFileGetsNoColourUnlessAsked(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm-256color")
	var buffer bytes.Buffer
	if For(Auto, &buffer).Enabled() {
		t.Error("a writer that is no terminal was given colour")
	}
	if !For(Always, &buffer).Enabled() {
		t.Error("--color always must colour whatever it writes to")
	}
	if For(Never, &buffer).Enabled() {
		t.Error("--color never gave colour")
	}
}
