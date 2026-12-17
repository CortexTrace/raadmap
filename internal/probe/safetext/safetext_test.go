package safetext

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// TestCleanRemovesControlAndEscapeSequences holds Clean to its rule: white
// space folds to one space and is trimmed, and every other character that
// does not print, and every byte that is not UTF-8, is removed.
func TestCleanRemovesControlAndEscapeSequences(t *testing.T) {
	cases := map[string]string{
		"plain":                   "plain",
		"  two   words\r\n":       "two words",
		"\x1b[31mred\x1b[0m":      "[31mred[0m",
		"bell\a and\x00 nul":      "bell and nul",
		"tab\tseparated\vtext":    "tab separated text",
		"caf\xc3\xa9":             "caf\u00e9",
		"bad\xff\xfeutf8":         "badutf8",
		"rtl\u202eoverride":       "rtloverride",
		"c1\u009bcontrol":         "c1control",
		"non\u00a0breaking space": "non breaking space",
		"":                        "",
		"\r\n\t ":                 "",
	}
	for in, want := range cases {
		if got := Clean(in, 80); got != want {
			t.Errorf("Clean(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestFieldKeepsWhatTheServiceSent holds Field to its rule: ASCII white
// space folds to one space and is trimmed, and every other character is
// kept exactly as the service sent it, an escape character, a character
// that does not print and a byte that is not UTF-8 included. The four
// characters a service types to look like an escape stay four characters,
// so a format that escapes the value can tell the two apart.
func TestFieldKeepsWhatTheServiceSent(t *testing.T) {
	cases := map[string]string{
		"plain":                   "plain",
		"  two   words\r\n":       "two words",
		"\x1b[31mred\x1b[0m":      "\x1b[31mred\x1b[0m",
		`typed \x1b[31m`:          `typed \x1b[31m`,
		"bell\a and\x00 nul":      "bell\a and\x00 nul",
		"tab\tseparated\vtext":    "tab separated text",
		"caf\xc3\xa9":             "caf\u00e9",
		"bad\xff\xfeutf8":         "bad\xff\xfeutf8",
		"rtl\u202eoverride":       "rtl\u202eoverride",
		"c1\u009bcontrol":         "c1\u009bcontrol",
		"next\u0085line":          "next\u0085line",
		"non\u00a0breaking space": "non\u00a0breaking space",
		`back\slash`:              `back\slash`,
		"":                        "",
		"\r\n\t ":                 "",
	}
	for in, want := range cases {
		if got := Field(in, 80); got != want {
			t.Errorf("Field(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestFieldNeverCutsACharacterInTwo cuts values whose characters of more
// than one byte, and bytes that are not UTF-8, fall at the bound: the
// value keeps whole characters only, each counted once, and stays within
// the bound.
func TestFieldNeverCutsACharacterInTwo(t *testing.T) {
	const value = "ab\u00e9\xff\x1b\u202e cd"
	for bound := 1; bound <= 12; bound++ {
		got := Field(value, bound)
		if n := len([]rune(got)); n > bound {
			t.Errorf("bound %d: %q holds %d characters", bound, got, n)
		}
		rest := strings.TrimSuffix(got, truncationMark)
		if !strings.HasPrefix(value, rest) {
			t.Errorf("bound %d: %q is not the start of the value", bound, got)
		}
		if got != value && bound > len(truncationMark) && !strings.HasSuffix(got, truncationMark) {
			t.Errorf("bound %d: %q was cut without the mark", bound, got)
		}
	}
}

func TestCleanBoundsAndMarksTruncation(t *testing.T) {
	long := strings.Repeat("a", 500)
	got := Clean(long, 20)
	if utf8.RuneCountInString(got) != 20 || !strings.HasSuffix(got, "...") {
		t.Errorf("Clean cut to %q (%d runes)", got, utf8.RuneCountInString(got))
	}
	if got := Clean("exactly-ten", 11); got != "exactly-ten" {
		t.Errorf("a value at the bound must not be marked: %q", got)
	}
	if got := Clean("word "+long, 8); utf8.RuneCountInString(got) > 8 {
		t.Errorf("bound exceeded: %q", got)
	}
	if got := Clean("anything", 0); got != "" {
		t.Errorf("zero bound must give nothing, got %q", got)
	}
	if got := Clean(strings.Repeat("\u00e9", 50), 10); utf8.RuneCountInString(got) != 10 || !utf8.ValidString(got) {
		t.Errorf("multi-byte cut produced %q", got)
	}
}

func TestToken(t *testing.T) {
	for _, ok := range []string{"curve25519-sha256", "aes256-gcm@openssh.com", "GET", "hmac-sha2-256"} {
		if !Token(ok, 64, ",") {
			t.Errorf("%q should be a token", ok)
		}
	}
	for _, bad := range []string{"", "with space", "comma,inside", "ctl\x01", "high\x80", strings.Repeat("x", 65)} {
		if Token(bad, 64, ",") {
			t.Errorf("%q should be refused", bad)
		}
	}
}
