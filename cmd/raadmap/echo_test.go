package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/maker"
	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/vuln"
)

// The tests in this file hold the three commands (the scan, "vuln" and
// "vendor") to one way of repeating a word the user typed. A message that
// says what is wrong with a word repeats it through output.Echo: every
// character that does not print is written out, a backslash of the user's
// own is doubled like that of any other value, and nothing is dropped or
// turned into a space. The same word therefore reads the same whichever
// command reports it, and a line holds one kind of escape.

// typedWord is a word no honest command line holds. It carries an escape
// sequence that clears the screen, a backslash of the user's own, a
// character that reorders text, a double quote and a tab, with capitals.
const typedWord = "A\x1b[2Jb\\C\u202ed\"e\tf"

// How typedWord must not be shown.
const (
	// singleBackslash is the user's backslash as a line shows it when the
	// word was written out and not sanitised: single, so that a reader
	// cannot tell it from the start of an escape.
	singleBackslash = `b\C`
	// doubledBackslash is the same backslash as Echo shows it.
	doubledBackslash = `b\\C`
	// otherNotation is the character that reorders text in the notation
	// of Go's own quoting, which Echo does not use.
	otherNotation = `\u202e`
	// escapedQuote is a double quote as Go's own quoting shows it.
	escapedQuote = `\"`
)

// echoCase is one command line that is wrong in a word, and how the
// message repeats the word.
type echoCase struct {
	// what names the case.
	what string
	// args is the command line.
	args []string
	// shown is the word as the message must show it.
	shown string
}

// quoted is typedWord as a message repeats a value.
func quoted() string { return output.EchoQuoted(typedWord) }

// echoCases lists a mistake in a typed word for each command and each kind
// of word: an option or flag that does not exist, a value that cannot be
// read, a command that does not exist, a word too many, and the names the
// commands look up.
func echoCases(t *testing.T) []echoCase {
	t.Helper()
	listFile := filepath.Join(t.TempDir(), `li\st`)
	if err := os.WriteFile(listFile, []byte("127.0.0.1\n\x7fnot a list\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	output1 := filepath.Join(t.TempDir(), `out\put`)
	missingList := filepath.Join(t.TempDir(), `li\st-missing`)
	missingFolder := filepath.Join(t.TempDir(), `out\put`, "none", "a.xml")
	return []echoCase{
		{"scan: a list file that does not exist", []string{"-p", "80", "-iL", missingList}, output.EchoQuoted(missingList)},
		{"scan: an output in a folder that does not exist", []string{"-p", "80", "-oX", missingFolder, "127.0.0.1"}, output.EchoQuoted(missingFolder)},
		{"scan: an option that does not exist", []string{"--" + typedWord}, "--" + output.Echo(typedWord)},
		{"scan: a letter that is no option", []string{"-" + typedWord[1:]}, "-" + output.Echo(typedWord[1:])},
		{"scan: a scan type that does not exist", []string{"-s" + typedWord[1:]}, "-s" + output.Echo(typedWord[1:])},
		{"scan: a value for an option that takes none", []string{"-Pn" + typedWord}, quoted()},
		{"scan: a port", []string{"-p", typedWord, "127.0.0.1"}, quoted()},
		{"scan: a number", []string{"--rate", typedWord, "127.0.0.1"}, quoted()},
		{"scan: a length of time", []string{"--host-timeout", typedWord, "127.0.0.1"}, quoted()},
		{"scan: a timing template", []string{"-T", typedWord, "127.0.0.1"}, quoted()},
		{"scan: a switch", []string{"--open=" + typedWord, "127.0.0.1"}, quoted()},
		{"scan: a block of addresses", []string{"-p", "80", typedWord + "/24"}, output.EchoQuoted(typedWord + "/24")},
		{"scan: a range of addresses", []string{"-p", "80", "127.0.0.1-" + typedWord}, output.EchoQuoted("127.0.0.1-" + typedWord)},
		{"scan: an exclusion", []string{"-p", "80", "--exclude", typedWord + "/24", "127.0.0.1"}, output.EchoQuoted(typedWord + "/24")},
		{"scan: a target that cannot be a host name", []string{"-p", "80", typedWord}, quoted()},
		{"scan: an exclusion that cannot be a host name", []string{"-p", "80", "--exclude", typedWord, "127.0.0.1"}, quoted()},
		{"scan: a list file that is none", []string{"-p", "80", "-iL", listFile}, output.EchoQuoted(listFile)},
		{"scan: one file for two outputs", []string{"-p", "80", "-oN", output1, "-oX", output1, "127.0.0.1"}, output.EchoQuoted(output1)},
		{"vuln: a command that does not exist", []string{"vuln", typedWord}, quoted()},
		{"vuln: a flag that does not exist", []string{"vuln", "status", "-" + typedWord}, "-" + output.Echo(typedWord)},
		{"vuln: a word too many", []string{"vuln", "status", typedWord}, quoted()},
		{"vuln: a number", []string{"vuln", "lookup", "-limit", typedWord, "OpenSSH", "9.6p1"}, quoted()},
		{"vuln: a switch", []string{"vuln", "status", "-json=" + typedWord}, quoted()},
		{"vuln: a product", []string{"vuln", "lookup", typedWord, "1.0"}, quoted()},
		{"vuln: an operating system", []string{"vuln", "lookup", "-os", typedWord, "OpenSSH", "9.6p1"}, quoted()},
		{"vuln: an edition", []string{"vuln", "lookup", "-edition", typedWord, "OpenSSH", "9.6p1"}, quoted()},
		{"vuln: a CPE name", []string{"vuln", "lookup", "-cpe", typedWord}, quoted()},
		{"vuln: a character of a CPE name", []string{"vuln", "lookup", "-cpe", "cpe:2.3:a:" + typedWord + ":x"}, output.EchoQuoted("cpe:2.3:a:" + typedWord + ":x")},
		{"vendor: a command that does not exist", []string{"vendor", typedWord}, quoted()},
		{"vendor: a flag that does not exist", []string{"vendor", "status", "-" + typedWord}, "-" + output.Echo(typedWord)},
		{"vendor: a word too many", []string{"vendor", "status", typedWord}, quoted()},
		{"vendor: a hardware address", []string{"vendor", "lookup", typedWord}, quoted()},
	}
}

// TestEveryCommandEchoesATypedWordTheSameWay runs each command line of
// echoCases through the whole program and reads what it printed. The word
// is there as Echo writes it, the run is refused, and the output holds
// nothing a terminal could act on, no second notation for a character that
// does not print, and no backslash of the user's left single.
func TestEveryCommandEchoesATypedWordTheSameWay(t *testing.T) {
	// Neither command reads the user's own index or copy of the registry.
	t.Setenv(vuln.DirEnv, t.TempDir())
	t.Setenv(maker.DirEnv, t.TempDir())
	for _, c := range echoCases(t) {
		got := raadmap("", c.args...)
		if got.code == exitOK {
			t.Errorf("%s: the command line was accepted", c.what)
		}
		printed := got.stderr + got.stdout
		if !strings.Contains(got.stderr, c.shown) {
			t.Errorf("%s: the message does not repeat the word as %s:\n%s", c.what, c.shown, got.stderr)
		}
		wantSafeForATerminal(t, c.what, printed)
		if strings.Contains(printed, otherNotation) || strings.Contains(printed, escapedQuote) {
			t.Errorf("%s: the word is written in a second notation:\n%s", c.what, printed)
		}
		if strings.Contains(strings.ReplaceAll(printed, doubledBackslash, ""), singleBackslash) {
			t.Errorf("%s: the user's own backslash is not doubled somewhere:\n%s", c.what, printed)
		}
	}
}

// TestTheTitleOfALookupEchoesTheVersion checks the one place a command
// repeats a typed word that is not wrong: the first line of "vuln lookup",
// which names the product and the version asked about. A version is free
// text, and it is shown as it was typed, written out.
func TestTheTitleOfALookupEchoesTheVersion(t *testing.T) {
	localIndex(t)
	got := raadmap("", "vuln", "lookup", "OpenSSH", typedWord)
	if got.code != exitOK {
		t.Fatalf("exit %d: %s", got.code, got.stderr)
	}
	title, _, _ := strings.Cut(got.stdout, "\n")
	if want := "OpenSSH " + output.Echo(typedWord); title != want {
		t.Errorf("the lookup is titled %q, want %q", title, want)
	}
	wantSafeForATerminal(t, "the lookup", got.stdout)
}

// TestAFolderTypedForTheIndexIsEchoed checks the lines of "vuln status" and
// "vendor status" that name the folder the user gave with -dir: the folder
// is repeated through Echo like any typed word, its backslash doubled.
func TestAFolderTypedForTheIndexIsEchoed(t *testing.T) {
	folder := filepath.Join(t.TempDir(), `my\index`)
	for _, args := range [][]string{
		{"vuln", "status", "-dir", folder},
		{"vendor", "status", "-dir", folder},
	} {
		got := raadmap("", args...)
		printed := got.stdout + got.stderr
		if !strings.Contains(printed, output.Echo(folder)) {
			t.Errorf("%s: the folder is not repeated as %s:\n%s", strings.Join(args[:2], " "), output.Echo(folder), printed)
		}
		if strings.Contains(strings.ReplaceAll(printed, `my\\index`, ""), `my\index`) {
			t.Errorf("%s: the folder's backslash is left single:\n%s", strings.Join(args[:2], " "), printed)
		}
	}
}
