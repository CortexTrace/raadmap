package maker

import (
	"testing"

	"github.com/cortextrace/raadmap/internal/streamtest"
)

// mayWriteDirectly lists, by file and function, the direct writes this
// package is allowed, each with the reason it is safe. Every line the
// vendor commands print leaves through the one writer (internal/terminal).
var mayWriteDirectly = map[string]string{
	"store.go:writeCopy": "writes the file of the local copy, not a line for a terminal",
}

// TestTheVendorCommandsWriteTheirLinesInOnePlace reads the source of this
// package and fails when anything but the one writer writes to a stream.
// The name of an organisation comes from a registry someone else wrote, and
// a word of the command line is repeated in a message: neither may reach a
// terminal raw, and the promise holds because there is one place to keep it
// in.
func TestTheVendorCommandsWriteTheirLinesInOnePlace(t *testing.T) {
	found, err := streamtest.DirectWrites(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range streamtest.Check(found, mayWriteDirectly) {
		t.Error(fault)
	}
}
