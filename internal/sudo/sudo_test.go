package sudo

import (
	"strings"
	"testing"
)

// TestElevatedIsRootThroughSudo holds Elevated to the one case it names:
// root, with a variable sudo sets.
func TestElevatedIsRootThroughSudo(t *testing.T) {
	env := func(vars map[string]string) func(string) string {
		return func(name string) string { return vars[name] }
	}
	for _, c := range []struct {
		euid int
		vars map[string]string
		want bool
	}{
		{0, map[string]string{"SUDO_UID": "501"}, true},
		{0, map[string]string{"SUDO_USER": "someone"}, true},
		{0, nil, false},
		{501, map[string]string{"SUDO_UID": "501"}, false},
	} {
		if got := Elevated(c.euid, env(c.vars)); got != c.want {
			t.Errorf("euid %d with %v: %v, want %v", c.euid, c.vars, got, c.want)
		}
	}
	if msg := Refusal("raadmap vuln update").Error(); !strings.Contains(msg, "without sudo") {
		t.Errorf("the refusal does not say how to run the command: %q", msg)
	}
}
