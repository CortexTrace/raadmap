package vulncli

import (
	"os"
	"strings"
	"testing"
)

// TestUpdateIsRefusedUnderSudo holds "vuln update" to the user who runs
// it: run as root through sudo it downloads nothing and writes nothing,
// and says to run it without sudo.
func TestUpdateIsRefusedUnderSudo(t *testing.T) {
	h := newHarness(t)
	h.env.euid = func() int { return 0 }
	h.env.getenv = func(name string) string {
		if name == "SUDO_UID" {
			return "501"
		}
		return ""
	}
	status := h.run("update", "-dir", h.indexDir, "-db", h.dbDir)
	if status == ExitOK || !strings.Contains(h.stderr.String(), "without sudo") {
		t.Fatalf("an update under sudo: exit %d, %q", status, h.stderr.String())
	}
	if _, err := os.Stat(h.indexDir); !os.IsNotExist(err) {
		t.Errorf("an update under sudo made its index folder: %v", err)
	}
	if len(h.keys) != 0 {
		t.Errorf("an update under sudo made %d request(s)", len(h.keys))
	}
}
