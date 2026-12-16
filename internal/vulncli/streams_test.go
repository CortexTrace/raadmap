package vulncli

import (
	"testing"

	"github.com/cortextrace/raadmap/internal/streamtest"
)

// mayWriteDirectly lists, by file and function, the direct writes the
// vulnerability commands are allowed, each with the reason it is safe.
// Every other line they print leaves through the one writer
// (internal/terminal).
var mayWriteDirectly = map[string]string{
	"status.go:statusTable": "lays the table of a status out in memory, with every foreign word cleaned of line breaks; its lines then leave through the one writer",
}

// TestTheVulnerabilityCommandsWriteTheirLinesInOnePlace reads the source of
// this package and fails when anything but the one writer writes to a
// stream. A summary, a condition and a product's name come from the index,
// which was built from what the sources published, and a word of the
// command line is repeated in a message: none of it may reach a terminal
// raw, and the promise holds because there is one place to keep it in.
//
// The JSON forms (-json) leave through output.WriteJSONDocument, which
// encodes them as the JSON lines of a scan are encoded and writes every
// character that does not print as an escape. An encoder made here, round
// the command's own stream, would be reported as a direct write.
func TestTheVulnerabilityCommandsWriteTheirLinesInOnePlace(t *testing.T) {
	found, err := streamtest.DirectWrites(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range streamtest.Check(found, mayWriteDirectly) {
		t.Error(fault)
	}
}
