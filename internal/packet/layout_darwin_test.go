//go:build darwin

package packet

import "testing"

// TestTheSystemsLayoutIsTheOneTheReaderWasTestedWith ties the layout the
// reader is tested with on every system (capture_test.go) to the one this
// system's own headers give, so the test of the reader is a test of what
// runs on macOS.
func TestTheSystemsLayoutIsTheOneTheReaderWasTestedWith(t *testing.T) {
	if systemLayout != darwinLayout {
		t.Errorf("the system's layout is %+v, and the reader was tested with %+v", systemLayout, darwinLayout)
	}
}
