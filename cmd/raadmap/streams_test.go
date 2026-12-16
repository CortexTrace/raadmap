package main

import (
	"testing"

	"github.com/cortextrace/raadmap/internal/streamtest"
)

// mayWriteDirectly lists, by file and function, the direct writes the
// command is allowed, each with the reason it is safe. Every other line it
// prints leaves through the one writer (internal/terminal).
var mayWriteDirectly = map[string]string{
	"main.go:runOn":   "the help text, which is RaadMap's own from the first word to the last and many lines long",
	"main.go:main":    "names the streams of the process, to hand them on",
	"sinks.go:stream": "hands a record to the writer of the JSON lines (output.Writer), which encodes every value it writes and escapes what does not print",
	"sinks.go:finish": "buffers an output for the writers of the reports (output.WriteReportWith), which make their own text safe; nothing is written to the buffer here",
}

// TestTheCommandWritesItsLinesInOnePlace reads the source of the command
// and fails when anything but the one writer writes to a stream: through a
// function of the standard library, a function of the language, the
// standard logger, a method of a writer or the making of a wrapper round
// one (an encoder, a buffered writer), in a function or in the value of a
// variable. The promise that nothing reaches a terminal raw holds
// because there is one place to keep it in.
//
// It holds for the scan command, which is this package. The vulnerability
// commands (internal/vulncli) and the vendor commands (internal/maker) are
// held to the same writer by the same reading, each in a test of its own.
func TestTheCommandWritesItsLinesInOnePlace(t *testing.T) {
	found, err := streamtest.DirectWrites(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range streamtest.Check(found, mayWriteDirectly) {
		t.Error(fault)
	}
}
