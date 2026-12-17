package colour

import "testing"

// TestModeOfReadsACommandLineTheParserRefuses checks the reading that
// is made apart from the parser, for the line that reports a mistake: it
// finds the colour option before and after the mistake, keeps the last
// value that is one of the three, and stops where the options end.
func TestModeOfReadsACommandLineTheParserRefuses(t *testing.T) {
	for _, c := range []struct {
		args []string
		want Mode
	}{
		{nil, Auto},
		{[]string{"--no-such-option", "--color", "never"}, Never},
		{[]string{"--colour=always", "--no-such-option"}, Always},
		{[]string{"--color", "sometimes"}, Auto},
		{[]string{"--color", "never", "--color", "sometimes"}, Never},
		{[]string{"--color"}, Auto},
		{[]string{"color", "never"}, Auto},
		{[]string{"--colorful", "never"}, Auto},
		{[]string{"--", "--color", "never"}, Auto},
		{[]string{"--color", "never", "--", "--color", "always"}, Never},
	} {
		if got := ModeOf(c.args); got != c.want {
			t.Errorf("ModeOf(%q) = %v, want %v", c.args, got, c.want)
		}
	}
}

// TestAModeIsAFlagValue checks that a Mode reads the option's words as the
// flag package hands them over, and refuses any other word with the list
// of the three.
func TestAModeIsAFlagValue(t *testing.T) {
	var m Mode
	for _, word := range ModeWords {
		if err := m.Set(word); err != nil || m.String() != word {
			t.Errorf("Set(%q): mode %v, error %v", word, m, err)
		}
	}
	if err := m.Set("sometimes"); err == nil || err.Error() != "must be auto, always or never" || m != Never {
		t.Errorf("Set of a wrong word: error %v, mode %v; want the list of words and the mode left as it was", err, m)
	}
}
