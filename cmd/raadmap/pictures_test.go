package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/cortextrace/raadmap/internal/colour"
	"github.com/cortextrace/raadmap/internal/maker"
	"github.com/cortextrace/raadmap/internal/vuln"
)

// The pictures of a terminal in the documentation (docs/images) are runs,
// like every example of program output on its pages. Each shows what one
// command printed on a terminal in the documentation's laboratory: the
// stand-in services on this machine's loopback address and the index of
// invented records (internal/doclab). The test below makes those runs
// through this program's own entry point, with its two streams taken for
// terminals, and checks what a picture must and must not hold.
//
// Asked to, it also writes each run to a file, escape sequences and all:
// the transcript a terminal emulator is given to draw the picture.
// tools/screenshots/make.sh does that and draws them; run it when the look
// of the report changes.

// transcriptsEnv names the directory the transcripts are written to. When
// it is unset the runs are made and checked and nothing is written.
const transcriptsEnv = "RAADMAP_WRITE_TRANSCRIPTS"

// promptText stands before the command in a transcript: a plain prompt,
// which names no machine, no person and no folder.
const promptText = "$ "

// transcriptSuffix ends the name of a transcript.
const transcriptSuffix = ".ansi"

// The record of the transcripts the pictures were drawn from. make.sh
// copies it beside the pictures once they are drawn; the test of stale
// pictures compares it with fresh runs.
const (
	// recordName is the record's file name, in the folder of transcripts
	// and beside the pictures.
	recordName = "transcripts.sha256"
	// picturesFolder is where the pictures and the record are, from this
	// package.
	picturesFolder = "../../docs/images"
)

// timeInPicture matches a figure a run measures, in a line that may be
// coloured: a moment, how long the scan took, a latency, the days left on
// a certificate. Each differs from run to run and is left out of the hash
// of a transcript (transcriptHash).
var timeInPicture = []*regexp.Regexp{
	regexp.MustCompile(`\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} [A-Z]+`),
	regexp.MustCompile(`(Elapsed:(\x1b\[0m)? )\S+`),
	regexp.MustCompile(`\(\S+ ms median latency\)`),
	regexp.MustCompile(`\(expires in \d+ days\)`),
}

// transcriptHash is the SHA-256 of a transcript, colours included, with
// the figures a run measures replaced: two runs that differ only in their
// times have the same hash, and a change to any word or colour changes it.
func transcriptHash(transcript string) string {
	for _, figure := range timeInPicture {
		transcript = figure.ReplaceAllStringFunc(transcript, func(found string) string {
			if label := figure.FindStringSubmatch(found); len(label) > 1 {
				return label[1] + measuredTime
			}
			return measuredTime
		})
	}
	sum := sha256.Sum256([]byte(transcript))
	return hex.EncodeToString(sum[:])
}

// recordLine is the line of the record for one picture: its hash and the
// name of its transcript, as sha256sum writes them.
func recordLine(name, transcript string) string {
	return transcriptHash(transcript) + "  " + name + transcriptSuffix + "\n"
}

// pictures are the runs the documentation shows as pictures, each by the
// name of its picture.
var pictures = []struct {
	// name is the name of the picture, without theme or suffix.
	name string
	// command is the command line, program name included.
	command string
	// noIndex runs the command with no vulnerability index.
	noIndex bool
	// shows are the sequences the picture is there to show.
	shows []string
}{
	{
		name: "scan", command: "raadmap -sV -n -p 20022,20125,20129 127.0.0.1", noIndex: true,
		shows: []string{"\x1b[1mRaadMap ", "\x1b[1;36m127.0.0.1\x1b[0m", "\x1b[32mopen\x1b[0m", "\x1b[1mssh\x1b[0m",
			"\x1b[34mKey exchange:\x1b[0m", "\x1b[33mNote:\x1b[0m", "\x1b[1mRaadMap done:"},
	},
	{
		name: "udp", command: "raadmap -sU -n --show-closed -p 20020-20029 127.0.0.1",
		shows: []string{"\x1b[32mopen\x1b[0m", "\x1b[31mclosed\x1b[0m", "\x1b[33mopen|filtered\x1b[0m"},
	},
	{
		name: "vulnerabilities", command: "raadmap -n -p 20022 127.0.0.1",
		shows: []string{"\x1b[34mVulnerabilities (", "\x1b[1;35mcritical\x1b[0m", "\x1b[31mhigh\x1b[0m", "\x1b[33mmedium\x1b[0m",
			"\x1b[1;7;31mKNOWN EXPLOITED\x1b[0m", "\x1b[34mCondition:\x1b[0m"},
	},
}

// screenWriter is the screen of a terminal: what both streams of a run
// are written to, in the order the writes are made.
type screenWriter struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

// Write adds to the screen.
func (s *screenWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

// onATerminal runs a command of the laboratory as a person at a terminal
// sees it: standard output and standard error on one screen, both taken
// for terminals, and nothing in the environment that asks for plain text.
// It returns what the screen showed.
func (l *laboratory) onATerminal(command string, noIndex bool) (string, error) {
	words := strings.Fields(command)
	if len(words) < 2 || words[0] != programWord {
		return "", fmt.Errorf("the command %q must begin with %q", command, programWord)
	}
	l.t.Chdir(l.t.TempDir())
	index := l.index
	if noIndex {
		index = l.noIndex
	}
	l.t.Setenv(vuln.DirEnv, index)
	l.t.Setenv(maker.DirEnv, l.registry)
	l.t.Setenv(colour.NoColorEnv, "")
	l.t.Setenv(colour.TermEnv, "xterm-256color")
	m := thisMachine
	m.terminal = func(io.Writer) colour.Stream { return colour.Stream{Terminal: true} }
	screen := &screenWriter{}
	if code := runOn(m, words[1:], strings.NewReader(""), screen, screen); code != exitOK {
		return "", fmt.Errorf("%q exited %d: %s", command, code, screen.buf.String())
	}
	return screen.buf.String(), nil
}

// privateWords returns what a picture must never show of the machine it
// was made on: its host name, the name of the person signed in and that
// person's home folder.
func privateWords(t *testing.T) map[string]string {
	t.Helper()
	words := map[string]string{}
	if host, err := os.Hostname(); err == nil && host != "" && host != "localhost" {
		words["the host name of this machine"] = host
	}
	if person, err := user.Current(); err == nil {
		words["the name of the person signed in"] = person.Username
		words["their home folder"] = person.HomeDir
	}
	return words
}

// TestThePicturedRunsAreColouredAndNameNoOne makes each pictured run and
// checks what a picture must and must not hold: the colours it is there
// to show, the same words without them, no line wider than 80 columns and
// nothing that names this machine or the person using it. It then holds
// the pictures to the program's output today: the record beside them
// (transcripts.sha256) must give the hash of each fresh run, so that a
// change to the report fails here until tools/screenshots/make.sh draws
// the pictures again. Asked to (RAADMAP_WRITE_TRANSCRIPTS), it writes the
// runs and their record for make.sh instead.
func TestThePicturedRunsAreColouredAndNameNoOne(t *testing.T) {
	if testing.Short() {
		t.Skip("the pictured runs scan the laboratory, which takes a few seconds")
	}
	// The runs change the working folder, so the pictures' folder is
	// found first.
	folder, err := filepath.Abs(picturesFolder)
	if err != nil {
		t.Fatal(err)
	}
	lab := openLaboratory(t)
	private := privateWords(t)
	var record strings.Builder
	for _, picture := range pictures {
		screen, err := lab.onATerminal(picture.command, picture.noIndex)
		if err != nil {
			t.Fatal(err)
		}
		wantColoured(t, "the picture "+picture.name, screen, picture.shows...)
		plain := colour.Strip(screen)
		wantPlain(t, "the picture "+picture.name+" with its colours taken out", plain)
		wantAll(t, "the picture "+picture.name, plain, "Command: "+picture.command, "Scan report for 127.0.0.1")
		for what, word := range private {
			if word != "" && strings.Contains(plain, word) {
				t.Errorf("the picture %s shows %s", picture.name, what)
			}
		}
		for _, line := range strings.Split(plain, "\n") {
			if len([]rune(line)) > 80 {
				t.Errorf("the picture %s has a line wider than a terminal of 80 columns: %q", picture.name, line)
			}
		}
		transcript := promptText + picture.command + "\n" + screen
		record.WriteString(recordLine(picture.name, transcript))
		if dir := os.Getenv(transcriptsEnv); dir != "" {
			if err := os.WriteFile(filepath.Join(dir, picture.name+transcriptSuffix), []byte(transcript), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	if dir := os.Getenv(transcriptsEnv); dir != "" {
		// make.sh puts the record beside the pictures once it has drawn
		// them, so that it never describes pictures that were not drawn.
		if err := os.WriteFile(filepath.Join(dir, recordName), []byte(record.String()), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	kept, err := os.ReadFile(filepath.Join(folder, recordName))
	if err != nil {
		t.Fatalf("the pictures have no record of the runs they show: %v; run tools/screenshots/make.sh", err)
	}
	if string(kept) != record.String() {
		t.Errorf("a picture in docs/images is older than the output it shows; run tools/screenshots/make.sh to draw it again.\n"+
			"recorded:\n%sa fresh run:\n%s", kept, record.String())
	}
	for _, picture := range pictures {
		for _, theme := range []string{"dark", "light"} {
			if _, err := os.Stat(filepath.Join(folder, picture.name+"-"+theme+".png")); err != nil {
				t.Errorf("the picture %s has no %s drawing: %v", picture.name, theme, err)
			}
		}
	}
}

// TestATranscriptHashLeavesOutOnlyTheTimes holds transcriptHash to its
// rule: two runs that differ in a moment, how long they took or a latency
// have the same hash, and a run that differs in a word or a colour does
// not.
func TestATranscriptHashLeavesOutOnlyTheTimes(t *testing.T) {
	run := func(started, elapsed, latency, state string) string {
		return "\x1b[34mStarted:\x1b[0m " + started + " UTC\n" +
			"Host is up (" + latency + " ms median latency).\n" +
			"20/tcp  " + state + "\n" +
			"\x1b[34mElapsed:\x1b[0m " + elapsed + "\n"
	}
	first := transcriptHash(run("2026-12-16 23:03:29", "312ms", "0.148", "\x1b[32mopen\x1b[0m"))
	if again := transcriptHash(run("2027-01-02 04:05:06", "4.116s", "12.5", "\x1b[32mopen\x1b[0m")); again != first {
		t.Error("two runs that differ only in their times have different hashes")
	}
	if word := transcriptHash(run("2026-12-16 23:03:29", "312ms", "0.148", "\x1b[32mshut\x1b[0m")); word == first {
		t.Error("a changed word left the hash as it was")
	}
	if colour := transcriptHash(run("2026-12-16 23:03:29", "312ms", "0.148", "\x1b[31mopen\x1b[0m")); colour == first {
		t.Error("a changed colour left the hash as it was")
	}
}
