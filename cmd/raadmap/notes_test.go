package main

import (
	"bytes"
	"maps"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/cli"
	"github.com/cortextrace/raadmap/internal/colour"
	"github.com/cortextrace/raadmap/internal/discover"
	"github.com/cortextrace/raadmap/internal/notetest"
)

const (
	// notesFile is the file that holds the words of every note the
	// command adds for itself.
	notesFile = "notes.go"
	// noticesFile is the file of the vulnerability package that holds the
	// notices of the sources, which the command adds as closing notes.
	noticesFile = "../../internal/vuln/doc.go"
	// noticeSuffix ends the name of each of those notices, and
	// noticePackage is how the command names their package.
	noticeSuffix  = "Notice"
	noticePackage = "vuln."
)

// noteFormats returns every format the command may word a note from, by
// the name the source gives it: the constants of the notes file, and the
// notices of the sources.
func noteFormats(t *testing.T) map[string]string {
	t.Helper()
	formats, err := notetest.Constants(notesFile)
	if err != nil {
		t.Fatal(err)
	}
	if len(formats) == 0 {
		t.Fatalf("%s holds no note: this test reads nothing", notesFile)
	}
	notices, err := notetest.Constants(noticesFile)
	if err != nil {
		t.Fatal(err)
	}
	maps.DeleteFunc(notices, func(name, _ string) bool { return !strings.HasSuffix(name, noticeSuffix) })
	if len(notices) == 0 {
		t.Fatalf("%s holds no notice: this test reads nothing of it", noticesFile)
	}
	for name, text := range notices {
		formats[noticePackage+name] = text
	}
	return formats
}

// TestEveryNoteOfTheCommandBeginsWithAWord reads the words of every note
// the command adds to a plan or a report and holds each sentence of each to
// beginning with a word of RaadMap's own. A note that began with an
// address ("fd00:db8::2 is this machine's own ...") was printed with the
// address's first letter made a capital, which names an address nobody
// holds. The address now comes after "The address", and no sentence of a
// note begins with a value of any kind.
func TestEveryNoteOfTheCommandBeginsWithAWord(t *testing.T) {
	for _, fault := range notetest.CheckConstants(noteFormats(t)) {
		t.Error(fault)
	}
}

// TestANoteOfTheCommandIsWordedInTheNotesFile reads the source of the
// command and fails when a note is added from anything but a named format
// (a constant of the notes file, or a notice of a source), or when the
// command sets the notes of a plan or a report itself, past the two methods
// that add one. The test above reads the named formats and nothing else, so
// it holds every note only for as long as every note is worded there.
func TestANoteOfTheCommandIsWordedInTheNotesFile(t *testing.T) {
	sinks, err := notetest.Sinks(".", "Notef", "AddNotef")
	if err != nil {
		t.Fatal(err)
	}
	if len(sinks) == 0 {
		t.Fatal("no place was found that adds a note: this test reads nothing")
	}
	for _, fault := range notetest.CheckSinks(sinks, noteFormats(t)) {
		t.Error(fault)
	}
	own, err := notetest.Constants(notesFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range notetest.Unused(sinks, own) {
		t.Errorf("%s is in the notes file and nothing adds it: take it out", name)
	}
}

// ownIPv6 is the address of siteNetworks that is this machine's own on its
// unique local network, and ownIPv6Changed is what it must never be printed
// as: the first letter made a capital, which is another address.
const (
	ownIPv6        = "fd00:db8::2"
	ownIPv6Changed = "Fd00:db8::2"
)

// screenOf returns what the screen prints for the notes of a plan.
func screenOf(plan *cli.Plan) string {
	var buf bytes.Buffer
	newScreen(&buf, colour.Off(), plan).notes(plan)
	return buf.String()
}

// TestANoteNamesAnIPv6AddressAsItIs prepares the two runs whose note names
// one of this machine's own addresses, with an IPv6 address, and reads the
// screen. The note of each began with the address, and the screen gave the
// first letter of a note its capital: "Fd00:db8::2 is this machine's own".
// Each note now begins with a word, the screen prints it without changing
// a character, and the address is on the screen as the system gives it.
func TestANoteNamesAnIPv6AddressAsItIs(t *testing.T) {
	for _, c := range []struct {
		what string
		args []string
		want string
	}{
		{"the neighbour methods alone, which leave the address out",
			[]string{"-sn", "-PR", ownIPv6, "fd00:db8::8"},
			"Note: The address fd00:db8::2 is this machine's own and left out: a machine is not its own neighbour.\n"},
		{"a neighbour method beside connections, which sends the address nothing",
			[]string{"-sn", "-PS22", "-PR", ownIPv6, "fd00:db8::8"},
			"Note: The address fd00:db8::2 is this machine's own and is found by connection alone: " +
				"-PR sends it nothing, because a machine is not its own neighbour.\n"},
		{"several addresses of this machine's own",
			[]string{"-sn", "-PS22", "-PR", "-PE", ownIPv6, "192.168.1.2", "fd00:db8::8"},
			"Note: The addresses fd00:db8::2, 192.168.1.2 are this machine's own and are found by connection alone: " +
				"-PR and -PE send them nothing, because a machine is not its own neighbour.\n"},
	} {
		run := prepare(t, siteNetworks(), discover.Script{}, c.args...)
		if run.err != nil {
			t.Errorf("%s: %v, want the run served", c.what, run.err)
			continue
		}
		screen := screenOf(run.plan)
		if screen != c.want {
			t.Errorf("%s: the screen = %q, want %q", c.what, screen, c.want)
		}
		if strings.Contains(screen, ownIPv6Changed) {
			t.Errorf("%s: the screen names %s, an address nobody holds: %q", c.what, ownIPv6Changed, screen)
		}
	}
}

// TestTheScreenChangesNothingInANoteOfTheCommand prints, through the
// screen, every note a set of prepared runs adds to its plan, and checks
// each line against the note as it was worded: the label, then the note,
// character for character. A note of the command's own begins with a
// capital already, so the screen has nothing to change in one.
func TestTheScreenChangesNothingInANoteOfTheCommand(t *testing.T) {
	for _, args := range [][]string{
		{"-sn", "-PR", ownIPv6, "fd00:db8::8"},
		{"-sn", "-PS22", "-PR", "-PE", ownIPv6, "192.0.2.1", "2001:db8::1"},
		{"-sn", "-PS22", "-PE", "fe80::2%en0", "192.168.1.5"},
		{"--local-network"},
		{"--local-network", "--max-targets", "6"},
	} {
		run := prepare(t, siteNetworks(), answering(), args...)
		if run.err != nil {
			t.Errorf("%v: %v, want the run served", args, run.err)
			continue
		}
		if len(run.plan.Notes) == 0 {
			t.Errorf("%v: the run has no note, so it shows nothing here", args)
		}
		var want strings.Builder
		for _, note := range run.plan.Notes {
			want.WriteString(noteLabel + note + "\n")
		}
		if screen := screenOf(run.plan); screen != want.String() {
			t.Errorf("%v: the screen = %q, want each note as it was worded: %q", args, screen, want.String())
		}
	}
}
