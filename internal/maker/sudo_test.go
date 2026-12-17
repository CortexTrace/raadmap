package maker

import (
	"os"
	"strings"
	"testing"
)

// TestUpdateIsRefusedUnderSudo holds "vendor update" to the user who runs
// it: run as root through sudo it downloads nothing and writes nothing,
// and says to run it without sudo.
func TestUpdateIsRefusedUnderSudo(t *testing.T) {
	h, dir := newHarness(t)
	h.registries = newListingServer(t).registries()
	h.euid = func() int { return 0 }
	h.env["SUDO_USER"] = "someone"
	if status := h.run("update"); status == ExitOK || !strings.Contains(h.stderr.String(), "without sudo") {
		t.Fatalf("an update under sudo: exit %d, %q", status, h.stderr.String())
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("an update under sudo wrote %d file(s)", len(entries))
	}
}
