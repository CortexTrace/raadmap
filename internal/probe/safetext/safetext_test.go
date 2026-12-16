package safetext

import (
	"strings"
	"testing"
	"unicode/utf8"
)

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
