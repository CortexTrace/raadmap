package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/colour"
)

// The tests in this file run the whole command and hold it to the rules of
// colour: a stream is coloured when it is a terminal and plain when it is
// a pipe or a file, NO_COLOR and TERM=dumb ask for plain text, --color says
// otherwise, a console that cannot show colour gets none, a results file
// never carries any, and nothing a service sent adds an escape sequence.
//
// No test needs a real terminal. A run is told which of its two streams is
// one (machine.terminal), which is all the choice asks of the system.

// The sequences a terminal is sent, as the tests look for them.
const (
	greenOpen  = "\x1b[32mopen\x1b[0m"
	boldTitle  = "\x1b[1mRaadMap "
	yellowNote = "\x1b[33mNote:\x1b[0m "
	redError   = "\x1b[31mraadmap: "
	coloursOff = "\x1b[0m"
)

// seen says what the streams of a run are.
type seen struct {
	// outIsTerminal and errIsTerminal say which of the two streams is a
	// terminal.
	outIsTerminal, errIsTerminal bool
	// refusesColour makes each terminal one that cannot be made to
	// understand escape sequences, as a console before Windows 10.
	refusesColour bool
}

// Streams as a run meets them.
var (
	terminals = seen{outIsTerminal: true, errIsTerminal: true}
	pipes     = seen{}
)

// runSeen runs the command with streams that are terminals or not, as
// streams says.
func runSeen(streams seen, args ...string) result {
	var out, errOut bytes.Buffer
	m := thisMachine
	m.terminal = func(w io.Writer) colour.Stream {
		if (w == &out && streams.outIsTerminal) || (w == &errOut && streams.errIsTerminal) {
			return colour.Stream{Terminal: true, Enable: func() bool { return !streams.refusesColour }}
		}
		return colour.Stream{}
	}
	code := runOn(m, args, strings.NewReader(""), &out, &errOut)
	return result{code: code, stdout: out.String(), stderr: errOut.String()}
}

// scanSeen is runSeen for a quick scan of a loopback port. --append-output
// with no file to add to has no effect and draws a note, so every such run
// prints a line on standard error as well.
func scanSeen(streams seen, port string, args ...string) result {
	return runSeen(streams, append(append(append([]string{}, quick...), "--append-output", "-p", port), append(args, "127.0.0.1")...)...)
}

// plainEnvironment gives a test the environment of an ordinary terminal:
// nothing in it asks for plain text.
func plainEnvironment(t *testing.T) {
	t.Helper()
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm-256color")
}

// wantColoured fails unless text carries colour, and wantPlain unless it
// carries no escape character at all.
func wantColoured(t *testing.T, what, text string, sequences ...string) {
	t.Helper()
	for _, sequence := range sequences {
		if !strings.Contains(text, sequence) {
			t.Errorf("%s lacks %q:\n%q", what, sequence, text)
		}
	}
}

// wantPlain fails when text holds an escape character.
func wantPlain(t *testing.T, what, text string) {
	t.Helper()
	if text == "" {
		t.Errorf("%s is empty", what)
	}
	if strings.Contains(text, escape) {
		t.Errorf("%s holds an escape sequence:\n%q", what, text)
	}
}

func TestTerminalsAreColouredAndPipesAreNot(t *testing.T) {
	plainEnvironment(t)
	port := sshServer(t)

	on := scanSeen(terminals, port)
	if on.code != exitOK {
		t.Fatalf("exit %d: %s", on.code, on.stderr)
	}
	wantColoured(t, "the report on a terminal", on.stdout, boldTitle, greenOpen, "\x1b[1mssh\x1b[0m", "\x1b[1;36m127.0.0.1\x1b[0m", "\x1b[34mIdentifiers:\x1b[0m")
	wantColoured(t, "standard error on a terminal", on.stderr, yellowNote)

	off := scanSeen(pipes, port)
	wantPlain(t, "the report in a pipe", off.stdout)
	wantPlain(t, "standard error in a pipe", off.stderr)

	// The words are the same: the coloured run, its colours taken out, is
	// the plain run, the times a run measures apart.
	if got, want := withoutMeasuredTimes(colour.Strip(on.stdout)), withoutMeasuredTimes(off.stdout); got != want {
		t.Errorf("colour changed the words of the report:\n%s\nwithout colour:\n%s", got, want)
	}
	// On a terminal a long note wraps under its text; in a pipe it is one
	// line. Joined again, the words are the same.
	if got := joinWrappedNotes(colour.Strip(on.stderr)); got != off.stderr {
		t.Errorf("colour changed the words on standard error: %q, without colour %q", got, off.stderr)
	}
}

// joinWrappedNotes puts each line a note wrapped onto, which starts with
// spaces, back on the line before it, as a pipe receives the note.
func joinWrappedNotes(text string) string {
	var lines []string
	for line := range strings.SplitSeq(text, "\n") {
		if rest := strings.TrimLeft(line, " "); rest != line && rest != "" && len(lines) > 0 {
			lines[len(lines)-1] += " " + rest
			continue
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

func TestEachStreamIsJudgedByWhatItIs(t *testing.T) {
	plainEnvironment(t)
	port := sshServer(t)

	reportPiped := scanSeen(seen{errIsTerminal: true}, port)
	wantPlain(t, "a report piped to a program", reportPiped.stdout)
	wantColoured(t, "standard error left on the terminal", reportPiped.stderr, yellowNote)

	errorsKept := scanSeen(seen{outIsTerminal: true}, port)
	wantColoured(t, "a report on the terminal", errorsKept.stdout, greenOpen)
	wantPlain(t, "standard error sent to a file", errorsKept.stderr)
}

func TestTheEnvironmentCanAskForPlainText(t *testing.T) {
	port := sshServer(t)
	for _, c := range []struct {
		what, noColor, term string
		coloured            bool
	}{
		{"NO_COLOR=1", "1", "xterm-256color", false},
		{"NO_COLOR set to any word", "no", "xterm-256color", false},
		{"NO_COLOR set to nothing", "", "xterm-256color", true},
		{"TERM=dumb", "", "dumb", false},
	} {
		t.Setenv("NO_COLOR", c.noColor)
		t.Setenv("TERM", c.term)
		got := scanSeen(terminals, port)
		if c.coloured {
			wantColoured(t, c.what+": the report", got.stdout, greenOpen)
			wantColoured(t, c.what+": standard error", got.stderr, yellowNote)
			continue
		}
		wantPlain(t, c.what+": the report", got.stdout)
		wantPlain(t, c.what+": standard error", got.stderr)

		// The command line outranks the environment.
		forced := scanSeen(terminals, port, "--color", "always")
		wantColoured(t, c.what+" with --color always: the report", forced.stdout, greenOpen)
	}
}

func TestTheColourOptionOverridesWhatTheStreamsAre(t *testing.T) {
	plainEnvironment(t)
	port := sshServer(t)
	for _, spelling := range []string{"--color", "--colour", "-color", "-colour"} {
		never := scanSeen(terminals, port, spelling, "never")
		wantPlain(t, spelling+" never on a terminal: the report", never.stdout)
		wantPlain(t, spelling+" never on a terminal: standard error", never.stderr)

		always := scanSeen(pipes, port, spelling+"=always")
		wantColoured(t, spelling+"=always into a pipe: the report", always.stdout, boldTitle, greenOpen)
		wantColoured(t, spelling+"=always into a pipe: standard error", always.stderr, yellowNote)

		auto := scanSeen(terminals, port, spelling, "auto")
		wantColoured(t, spelling+" auto on a terminal", auto.stdout, greenOpen)
		wantPlain(t, spelling+" auto in a pipe", scanSeen(pipes, port, spelling, "auto").stdout)
	}

	// The last one given decides.
	wantPlain(t, "always then never", scanSeen(pipes, port, "--color", "always", "--colour", "never").stdout)
}

func TestAWrongColourValueIsAUsageError(t *testing.T) {
	plainEnvironment(t)
	for _, args := range [][]string{{"--color", "sometimes", "127.0.0.1"}, {"--colour=yes", "127.0.0.1"}, {"127.0.0.1", "--color"}} {
		got := runSeen(pipes, args...)
		if got.code != exitUsage || got.stdout != "" {
			t.Errorf("%q: exit %d, standard output %q", args, got.code, got.stdout)
		}
		wantAll(t, "the refusal of "+strings.Join(args, " "), got.stderr, "color", "For example: raadmap --color never 127.0.0.1", helpHint)
	}
	if got := runSeen(pipes, "--color", "sometimes", "127.0.0.1"); !strings.Contains(got.stderr, "must be auto, always or never") {
		t.Errorf("the refusal does not name the values: %q", got.stderr)
	}
}

// TestAConsoleThatCannotShowColourGetsPlainText is the fallback of a
// console older than Windows 10, on any system: the terminal is there and
// refuses escape sequences, so none is written, whatever the option says.
func TestAConsoleThatCannotShowColourGetsPlainText(t *testing.T) {
	plainEnvironment(t)
	port := sshServer(t)
	old := seen{outIsTerminal: true, errIsTerminal: true, refusesColour: true}
	for _, args := range [][]string{nil, {"--color", "auto"}, {"--color", "always"}} {
		got := scanSeen(old, port, args...)
		if got.code != exitOK {
			t.Fatalf("%q: exit %d: %s", args, got.code, got.stderr)
		}
		wantPlain(t, "the report on such a console", got.stdout)
		wantPlain(t, "standard error on such a console", got.stderr)
		wantAll(t, "the report on such a console", got.stdout, "open", "OpenSSH 9.9")
	}
}

func TestAResultsFileIsNeverColoured(t *testing.T) {
	plainEnvironment(t)
	port := sshServer(t)
	dir := t.TempDir()
	text, base := filepath.Join(dir, "report.txt"), filepath.Join(dir, "all")
	for _, c := range []struct {
		what    string
		streams seen
		args    []string
		files   []string
	}{
		{"-oN on a terminal", terminals, []string{"-oN", text}, []string{text}},
		{"-oN with --color always", pipes, []string{"--color", "always", "-oN", text}, []string{text}},
		{"-oA with --color always", terminals, []string{"--color", "always", "-oA", base},
			[]string{base + ".txt", base + ".xml", base + ".grep", base + ".jsonl", base + ".html"}},
	} {
		got := scanSeen(c.streams, port, c.args...)
		if got.code != exitOK {
			t.Fatalf("%s: exit %d: %s", c.what, got.code, got.stderr)
		}
		wantColoured(t, c.what+": the report shown on the screen", got.stdout, greenOpen)
		for _, path := range c.files {
			held, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			wantPlain(t, c.what+": the file "+filepath.Base(path), string(held))
		}
	}
	shown, err := os.ReadFile(text)
	if err != nil {
		t.Fatal(err)
	}
	wantAll(t, "the readable report in a file", string(shown), "RaadMap ", "open", "OpenSSH 9.9")
}

func TestOnlyTheReadableReportIsColoured(t *testing.T) {
	plainEnvironment(t)
	port := sshServer(t)
	for _, option := range []string{"-oJ", "-oX", "-oG", "-oH"} {
		got := scanSeen(terminals, port, "--color", "always", option, "-")
		if got.code != exitOK {
			t.Fatalf("%s -: exit %d: %s", option, got.code, got.stderr)
		}
		wantPlain(t, option+" - on standard output", got.stdout)
	}
	onScreen := scanSeen(terminals, port, "-oN", "-")
	wantColoured(t, "-oN - on a terminal", onScreen.stdout, greenOpen)
}

func TestAnErrorIsRedOnATerminal(t *testing.T) {
	plainEnvironment(t)
	mistake := []string{"--no-such-option", "127.0.0.1"}

	on := runSeen(terminals, mistake...)
	if on.code != exitUsage {
		t.Fatalf("exit %d: %s", on.code, on.stderr)
	}
	first, rest, _ := strings.Cut(on.stderr, "\n")
	if !strings.HasPrefix(first, redError) || !strings.HasSuffix(first, coloursOff) {
		t.Errorf("the error is not red from its first word to its last: %q", first)
	}
	if rest != helpHint+"\n" {
		t.Errorf("after the error came %q, want the plain hint", rest)
	}

	off := runSeen(pipes, mistake...)
	wantPlain(t, "the error in a pipe", off.stderr)
	if colour.Strip(on.stderr) != off.stderr {
		t.Errorf("colour changed the words of the error: %q, without colour %q", colour.Strip(on.stderr), off.stderr)
	}

	// The colour option is read even when the rest of the command line
	// cannot be: a mistake is reported as the operator asked.
	wantPlain(t, "the error after --color never", runSeen(terminals, append([]string{"--color", "never"}, mistake...)...).stderr)
	wantPlain(t, "the error before --colour=never", runSeen(terminals, append(mistake, "--colour=never")...).stderr)
	wantColoured(t, "the error after --color always", runSeen(pipes, append([]string{"--color", "always"}, mistake...)...).stderr, redError)

	// An error that is not of the command line is red as well.
	failed := runSeen(terminals, "--db", filepath.Join(t.TempDir(), "missing"), "-p", "80", "127.0.0.1")
	if failed.code != exitError || !strings.HasPrefix(failed.stderr, redError) {
		t.Errorf("exit %d, standard error %q; want a red error", failed.code, failed.stderr)
	}
}

// hostileGreeting is what a service sends to paint the operator's terminal
// itself: the sequences of RaadMap's own palette, one that clears the
// screen and one that sets the window's title, inside an SSH greeting.
const hostileGreeting = "SSH-2.0-OpenSSH_9.9 \x1b[32mopen\x1b[0m\x1b[1;7;31mKNOWN EXPLOITED\x1b[0m\x1b[2J\x1b]0;owned\x07\r\n"

// TestAHostileServiceCannotColourTheTerminal scans a service whose
// greeting carries escape sequences, in full detail and with colour on.
// Every escape sequence on the two streams is one RaadMap's writers added:
// with those taken out nothing a terminal could act on is left, the
// service's own sequences are shown written out, and the words are those
// of the run without colour.
func TestAHostileServiceCannotColourTheTerminal(t *testing.T) {
	plainEnvironment(t)
	port := greeter(t, hostileGreeting)
	args := []string{"-vv", "--version-trace", "--reason"}

	on := scanSeen(terminals, port, args...)
	off := scanSeen(pipes, port, args...)
	if on.code != exitOK || off.code != exitOK {
		t.Fatalf("exit %d and %d: %s", on.code, off.code, on.stderr)
	}
	wantColoured(t, "the report", on.stdout, boldTitle, greenOpen)
	for what, text := range map[string]string{"the report": on.stdout, "standard error": on.stderr} {
		stripped := colour.Strip(text)
		wantPlain(t, what+" with RaadMap's colours taken out", stripped)
		wantSafeForATerminal(t, what, stripped)
	}
	// The answer is quoted in the report and in the trace, every escape
	// character of it written out.
	wantAll(t, "the report", on.stdout, `SSH-2.0-OpenSSH_9.9 \x1b[32mopen\x1b[0m\x1b[1;7;31mKNOWN EXPLOITED\x1b`)
	wantAll(t, "the trace on standard error", on.stderr, `"SSH-2.0-OpenSSH_9.9 \x1b[32mopen\x1b[0m\x1b[1;7;31mKNOWN EXPLOITED\x1b[0m`)
	if got, want := flatExample(colour.Strip(on.stdout)), flatExample(off.stdout); got != want {
		t.Errorf("with colour on, the report of a hostile service differs in more than colour:\n%s\nwithout colour:\n%s", got, want)
	}
}

// TestTheOtherCommandsColourAsTheScanDoes runs the vulnerability and
// vendor commands and the list of interfaces with the colour option, and
// without it into pipes. With "always" an error is red from its first
// word, a mistake in a command's flags included, and a label is blue; into
// a pipe with no option every line is plain. The colour option is taken
// by each of these commands under both spellings.
func TestTheOtherCommandsColourAsTheScanDoes(t *testing.T) {
	plainEnvironment(t)
	dir := t.TempDir()
	const blueLabel = "\x1b[34m"
	for _, c := range []struct {
		name   string
		args   []string
		stream func(result) string
		want   string
	}{
		{"an unknown vulnerability command", []string{"vuln", "nonsense", "--color", "always"}, stderrOf, "\x1b[31mraadmap vuln: unknown command"},
		{"a mistake in the vulnerability command's flags", []string{"vuln", "status", "--colour=always", "--no-such-flag"}, stderrOf, "\x1b[31mraadmap vuln status: unknown flag"},
		{"the vulnerability index's status", []string{"vuln", "status", "-color", "always", "-dir", dir}, stdoutOf, blueLabel + "Vulnerability index:\x1b[0m"},
		{"a vendor lookup of no address", []string{"vendor", "lookup", "--color", "always", "-dir", dir}, stderrOf, "\x1b[31mraadmap vendor lookup: give at least one hardware address"},
		{"the list of interfaces", []string{"--iflist", "--color", "always"}, stdoutOf, blueLabel + "Interfaces of this machine ("},
	} {
		t.Run(c.name, func(t *testing.T) {
			wantColoured(t, c.name, c.stream(runSeen(pipes, c.args...)), c.want)
			// The same command with the colour option taken out.
			var plainArgs []string
			for i := 0; i < len(c.args); i++ {
				switch word := c.args[i]; {
				case strings.HasPrefix(word, "--colour="):
				case word == "--color" || word == "-color":
					i++
				default:
					plainArgs = append(plainArgs, word)
				}
			}
			wantPlain(t, c.name+" into a pipe", c.stream(runSeen(pipes, plainArgs...)))
		})
	}
}

// TestTheParsedColourOptionDecidesOnceTheCommandLineIsRead runs a scan
// whose results file is named "--colour=always", into pipes. Read apart
// from the rest of the command line (colour.ModeOf), that word looks like
// the colour option; read as the command line is, it is the name of a
// file. Once the command line has been read, the parsed option decides,
// so the report on standard output is plain, and the file is written
// under that name.
func TestTheParsedColourOptionDecidesOnceTheCommandLineIsRead(t *testing.T) {
	plainEnvironment(t)
	t.Chdir(t.TempDir())
	const fileName = "--colour=always"
	got := scanSeen(pipes, closedPort(t), "-oN", fileName)
	if got.code != exitOK {
		t.Fatalf("exit %d: %s", got.code, got.stderr)
	}
	wantPlain(t, "the report in a pipe", got.stdout)
	if _, err := os.Stat(fileName); err != nil {
		t.Errorf("the results file was not written under its name: %v", err)
	}
}

// stdoutOf and stderrOf pick a stream of a run's result.
func stdoutOf(r result) string { return r.stdout }

// stderrOf is stdoutOf for standard error.
func stderrOf(r result) string { return r.stderr }
