package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/streamtest"
)

// mayWriteDirectly lists, by file and function, the direct writes the
// collector is allowed, each with the reason it is safe. Every line it
// prints for a person leaves through the one writer (internal/terminal).
var mayWriteDirectly = map[string]string{
	"main.go:main":                "names the streams of the process, to hand them on",
	"observation.go:regexLiteral": "builds a pattern in memory; nothing is written to a stream here",
	"observation.go:write": "encodes the observation as YAML for its file: every answer in it is quoted already (output.Quote), " +
		"the product's version line is cleaned (firstLineCleaned), and the lines above the YAML leave through the one writer",
}

// TestTheCollectorWritesItsLinesInOnePlace reads the source of the
// collector and fails when anything but the one writer writes to a stream.
// An error of the collector can repeat what a container or the image tool
// said, and neither may reach a terminal raw.
func TestTheCollectorWritesItsLinesInOnePlace(t *testing.T) {
	found, err := streamtest.DirectWrites(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range streamtest.Check(found, mayWriteDirectly) {
		t.Error(fault)
	}
}

// TestAMistakeInTheCommandLineIsPrintedSafely gives the collector a flag it
// does not have, whose name carries an escape sequence. The flag package
// repeats the name in what it prints; it must reach the stream with the
// escape written out, never as the character a terminal acts on.
func TestAMistakeInTheCommandLineIsPrintedSafely(t *testing.T) {
	const escape = "\x1b"
	var stderr bytes.Buffer
	if _, err := parse([]string{"-" + escape + "[2Jwiped"}, &stderr); err == nil {
		t.Fatal("a flag the collector does not have was accepted")
	}
	printed := stderr.String()
	if printed == "" {
		t.Fatal("nothing was printed for a flag the collector does not have")
	}
	if strings.Contains(printed, escape) {
		t.Errorf("an escape character reached the stream: %q", printed)
	}
	if !strings.Contains(printed, `\x1b[2Jwiped`) {
		t.Errorf("the flag's name is not written out in %q", printed)
	}
}

// TestTheVersionLineOfAContainerIsCleaned checks the one text of an
// observation that a program in the container wrote and nothing quoted:
// the first line is kept, without the characters a terminal acts on or
// that reorder text, and a line far longer than a version is cut.
func TestTheVersionLineOfAContainerIsCleaned(t *testing.T) {
	if got, want := firstLineCleaned("nginx version: nginx/1.27.5\nbuilt by gcc\n"), "nginx version: nginx/1.27.5"; got != want {
		t.Errorf("first line = %q, want %q", got, want)
	}
	hostile := "ver \x1b[2J1.0\u202e\x00 \u009bend\r"
	if got, want := firstLineCleaned(hostile), "ver [2J1.0 end"; got != want {
		t.Errorf("cleaned = %q, want %q", got, want)
	}
	if got := firstLineCleaned(strings.Repeat("v", 4*maxVersionLineRunes)); len([]rune(got)) > maxVersionLineRunes {
		t.Errorf("a long line was kept at %d characters, want at most %d", len([]rune(got)), maxVersionLineRunes)
	}
}
