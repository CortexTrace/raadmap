package output

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// TestEchoRepeatsAWordAsSanitiseWritesIt checks the one way a typed word
// is repeated: every character that does not print is written out, a
// backslash is doubled, and nothing is dropped or turned into a space, so
// the echo reads back to exactly the word. The escapes are those of
// Sanitise and of no other notation.
func TestEchoRepeatsAWordAsSanitiseWritesIt(t *testing.T) {
	cases := []struct{ name, word, want string }{
		{"a plain word", "8o", "8o"},
		{"capitals are kept", "T:80,Top100", "T:80,Top100"},
		{"an escape sequence", "a\x1b[2Jb", `a\x1b[2Jb`},
		{"a backslash of the user's own", `C:\out\scan.txt`, `C:\\out\\scan.txt`},
		{"text that imitates an escape", `\x1b`, `\\x1b`},
		{"a character that reorders text", "abc\u202edef", `abc\u{202e}def`},
		{"a tab, a line break and a space", "a\tb\nc d", `a\tb\nc d`},
		{"a double quote", `say "hi"`, `say "hi"`},
		{"a byte that is not text", "ab\xffcd", `ab\xffcd`},
		{"another script", "caf\u00e9", "caf\u00e9"},
		{"empty", "", ""},
	}
	for _, c := range cases {
		got := Echo(c.word)
		if got != c.want {
			t.Errorf("%s: Echo(%q) = %q, want %q", c.name, c.word, got, c.want)
		}
		if got != Sanitise(c.word) {
			t.Errorf("%s: Echo(%q) = %q is not what Sanitise writes, %q", c.name, c.word, got, Sanitise(c.word))
		}
		if back, ok := readBack(got); !ok || back != c.word {
			t.Errorf("%s: %q reads back as %q (whole escapes only: %v), want the word %q", c.name, got, back, ok, c.word)
		}
		if quoted := EchoQuoted(c.word); quoted != `"`+c.want+`"` {
			t.Errorf("%s: EchoQuoted(%q) = %q, want the echo between double quotes", c.name, c.word, quoted)
		}
	}
}

// TestEchoCutsAWordThatIsTooLong checks the bound: a word of EchoLimit
// characters is repeated whole, a longer one is cut to at most EchoLimit
// characters and marked, and the cut falls between escapes.
func TestEchoCutsAWordThatIsTooLong(t *testing.T) {
	whole := strings.Repeat("a", EchoLimit)
	if got := Echo(whole); got != whole {
		t.Errorf("a word of %d characters was changed: %q", EchoLimit, got)
	}
	longest := strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("b", 61)
	if len(longest) != 253 || Echo(longest) != longest {
		t.Errorf("the longest host name (%d characters) is not repeated whole", len(longest))
	}
	for name, long := range map[string]string{
		"plain":   strings.Repeat("a", EchoLimit+1),
		"escapes": strings.Repeat("\x1b", EchoLimit),
		"slashes": strings.Repeat(`\`, EchoLimit),
	} {
		got := Echo(long)
		kept, marked := strings.CutSuffix(got, truncationMark)
		if !marked {
			t.Errorf("%s: a word that is too long was not marked as cut: %q", name, got)
			continue
		}
		if width := utf8.RuneCountInString(kept); width > EchoLimit {
			t.Errorf("%s: the echo is %d characters, more than %d", name, width, EchoLimit)
		}
		if back, ok := readBack(kept); !ok || !strings.HasPrefix(long, back) {
			t.Errorf("%s: the cut split an escape: %q", name, kept[max(0, len(kept)-8):])
		}
	}
}
