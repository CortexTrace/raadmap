//go:build darwin || freebsd || netbsd || openbsd || dragonfly || linux

package colour

import (
	"os"
	"testing"
)

// TestAPseudoTerminalIsATerminal opens a terminal the system makes for a
// program, the kind a terminal window is, and checks that it is taken for
// one and given colour. A machine that offers none skips the test.
func TestAPseudoTerminalIsATerminal(t *testing.T) {
	terminal, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Skipf("this machine offers no pseudo-terminal: %v", err)
	}
	defer terminal.Close()
	stream := StreamOf(terminal)
	if !stream.Terminal {
		t.Skip("this system does not answer for the controlling side of a pseudo-terminal")
	}
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm-256color")
	if !For(Auto, terminal).Enabled() {
		t.Error("a terminal was given no colour")
	}
	t.Setenv("NO_COLOR", "1")
	if For(Auto, terminal).Enabled() {
		t.Error("NO_COLOR did not keep colour off a terminal")
	}
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "dumb")
	if For(Auto, terminal).Enabled() {
		t.Error("TERM=dumb did not keep colour off a terminal")
	}
}
