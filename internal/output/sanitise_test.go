package output

import (
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestSanitise(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"plain text is unchanged", "OpenSSH_9.6p1 Debian-4", "OpenSSH_9.6p1 Debian-4"},
		{"text in another script is unchanged", "Caf\u00e9 \u65e5\u672c\u8a9e", "Caf\u00e9 \u65e5\u672c\u8a9e"},
		{"a backslash is doubled", `C:\temp`, `C:\\temp`},
		{"text that imitates an escape reads as its own characters", `\x1b[2J \n \u{202e}`, `\\x1b[2J \\n \\u{202e}`},
		{"two backslashes become four", `\\`, `\\\\`},
		{"a backslash before a character of several bytes", "a\\\u0416", `a\\` + "\u0416"},
		{"line breaks and tabs", "a\r\nb\tc", `a\r\nb\tc`},
		{"an escape sequence that clears the screen", "\x1b[2J", `\x1b[2J`},
		{"NUL and delete", "\x00\x7f", `\x00\x7f`},
		{"a C1 control sequence introducer", "\u009b31m", `\u{9b}31m`},
		{"a right-to-left override", "abc\u202edef", `abc\u{202e}def`},
		{"a line separator and a byte order mark", "\u2028\ufeff", `\u{2028}\u{feff}`},
		{"a no-break space", "a\u00a0b", `a\u{a0}b`},
		{"bytes that are not UTF-8", "\xff\xfeok", `\xff\xfeok`},
		{"a character beyond the basic plane that does not print", "\U000e0001", `\u{e0001}`},
		{"empty", "", ""},
	}
	for _, c := range cases {
		got := Sanitise(c.in)
		if got != c.want {
			t.Errorf("%s: Sanitise(%q) = %q, want %q", c.name, c.in, got, c.want)
		}
		if back, ok := readBack(got); !ok || back != c.in {
			t.Errorf("%s: %q reads back as %q (whole escapes only: %v), want %q", c.name, got, back, ok, c.in)
		}
		if again := Printable(got); again != got {
			t.Errorf("%s: the last check changed sanitised text: %q", c.name, again)
		}
	}
}

// readBack returns the value that sanitised text stands for, by undoing
// each escape Sanitise writes. It reports false when a backslash in the
// text does not begin a whole escape, which Sanitise never writes.
func readBack(clean string) (value string, wholeEscapes bool) {
	var b strings.Builder
	for len(clean) > 0 {
		unit := escapeUnit(clean)
		clean = clean[len(unit):]
		switch {
		case unit[0] != escapeLead:
			b.WriteString(unit)
		case escapeLength(unit) != len(unit):
			return "", false
		case unit == backslashEscape:
			b.WriteByte(escapeLead)
		case unit == `\n`:
			b.WriteByte('\n')
		case unit == `\r`:
			b.WriteByte('\r')
		case unit == `\t`:
			b.WriteByte('\t')
		case unit[1] == hexEscapeLetter:
			code, _ := strconv.ParseUint(unit[shortEscapeLength:], 16, 8)
			b.WriteByte(byte(code))
		default:
			code, _ := strconv.ParseUint(unit[len(codePointEscapeOpen):len(unit)-1], 16, 32)
			b.WriteRune(rune(code))
		}
	}
	return b.String(), true
}

func TestSanitiseCoversEveryByte(t *testing.T) {
	all := make([]byte, 256)
	for i := range all {
		all[i] = byte(i)
	}
	clean := Sanitise(string(all))
	assertPrintable(t, []byte(clean), "")
	if back, ok := readBack(clean); !ok || back != string(all) {
		t.Errorf("the 256 bytes do not read back from %q", clean)
	}
}

// TestPrintableIsTheLastCheckAndNotTheRule holds Printable to its two
// halves: what does not print is written out exactly as Sanitise writes it,
// and a backslash is left alone, so sanitised text and text that was quoted
// (Quote) pass through it unchanged however often it is applied.
func TestPrintableIsTheLastCheckAndNotTheRule(t *testing.T) {
	for in, want := range map[string]string{
		"plain":                      "plain",
		`C:\temp`:                    `C:\temp`,
		`a\\b \x1b \u{202e} \r\n\t`:  `a\\b \x1b \u{202e} \r\n\t`,
		"\x1b[2J\r\n\t":              `\x1b[2J\r\n\t`,
		"\u202e\xff":                 `\u{202e}\xff`,
		Quote([]byte("A\\\r\n\x00")): `A\\\r\n\x00`,
		Sanitise(hostile):            Sanitise(hostile),
	} {
		got := Printable(in)
		if got != want {
			t.Errorf("Printable(%q) = %q, want %q", in, got, want)
		}
		if again := Printable(got); again != got {
			t.Errorf("Printable applied twice changed %q to %q", got, again)
		}
	}
	assertPrintable(t, []byte(Printable(hostile)), "")
}

// TestEscapeUnitReadsOnlyWholeEscapes checks the piece a cut may fall
// after: a whole escape, or one character. A backslash that begins no whole
// escape is a character by itself, so the character after it, of however
// many bytes, is never cut through.
func TestEscapeUnitReadsOnlyWholeEscapes(t *testing.T) {
	for in, want := range map[string]string{
		`\\rest`:                 `\\`,
		`\nrest`:                 `\n`,
		`\rrest`:                 `\r`,
		`\trest`:                 `\t`,
		`\x1brest`:               `\x1b`,
		`\u{9b}rest`:             `\u{9b}`,
		`\u{10ffff}rest`:         `\u{10ffff}`,
		"plain":                  "p",
		"\u0416rest":             "\u0416",
		"\U0001f600rest":         "\U0001f600",
		`\`:                      `\`,
		"\\\u0416":               `\`,
		"\\\U0001f600":           `\`,
		`\x`:                     `\`,
		`\x1`:                    `\`,
		`\xZZ`:                   `\`,
		"\\x\u0416\u0416":        `\`,
		"\\x1\u0416":             `\`,
		`\u`:                     `\`,
		`\u{`:                    `\`,
		`\u{}`:                   `\`,
		`\u{9b`:                  `\`,
		`\u{1234567}`:            `\`,
		"\\u{\u0416}":            `\`,
		`\q`:                     `\`,
		`\X1B`:                   `\`,
		"\xff":                   "\xff",
		Sanitise("\\\u0416")[2:]: "\u0416",
	} {
		if got := escapeUnit(in); got != want {
			t.Errorf("escapeUnit(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestBoundedNeverExceedsItsWidthOrSplitsAnEscape(t *testing.T) {
	for limit := 1; limit < 60; limit++ {
		got := bounded(hostile, limit)
		body, cut := strings.CutSuffix(got, truncationMark)
		if !cut {
			t.Fatalf("limit %d: %q was not marked as cut", limit, got)
		}
		if width := utf8.RuneCountInString(body); width > limit {
			t.Errorf("limit %d: %d characters printed", limit, width)
		}
		if !strings.HasPrefix(Sanitise(hostile), body) {
			t.Errorf("limit %d: %q is not the start of the sanitised text", limit, body)
		}
		if _, whole := readBack(body); !whole {
			t.Errorf("limit %d: the cut split an escape: %q", limit, body)
		}
	}
	if got := bounded("short", 10); got != "short" {
		t.Errorf("text within the limit changed: %q", got)
	}
}

// cutLimit is the width the tests of a cut ask for: wide enough that a
// backslash can stand before the cut, at it and after it.
const cutLimit = 12

// awkwardToCut are values a cut could split inside a character: a
// backslash a service sent, followed by a character of two, three or four
// bytes. A cut that read the backslash as the start of an escape would take
// the next byte or the next three with it. Each begins with lead letters,
// so the backslash stands at a chosen distance from the cut.
func awkwardToCut(lead int) []string {
	letters := strings.Repeat("a", lead)
	tail := strings.Repeat("b", cutLimit)
	return []string{
		// A banner: letters, a backslash and a Cyrillic letter.
		letters + "\\\u0416" + tail,
		letters + "\\x\u0416\u0416" + tail,
		letters + "\\\u65e5\u672c" + tail,
		letters + "\\\U0001f600" + tail,
		letters + "\\u{\u0416" + tail,
		letters + `\\` + "\u0416" + tail,
		letters + "\\" + "\x1b\u0416" + tail,
		// A name a device announced on the local network, with a backslash
		// before a Cyrillic letter.
		letters + "\\\u041b\u0430\u0431._ipp._tcp.local",
	}
}

// TestACutNeverSplitsACharacter moves a backslash followed by a character
// of several bytes across every position of a cut. The text kept must be
// valid UTF-8, printable, no wider than asked, the start of the sanitised
// value, and must end on a whole escape, so that it still reads back.
func TestACutNeverSplitsACharacter(t *testing.T) {
	for lead := 0; lead <= cutLimit+2; lead++ {
		for _, value := range awkwardToCut(lead) {
			for _, cutter := range []struct {
				name string
				cut  func(string, int) string
				// whole is the text the cut is the start of.
				whole string
			}{
				{"bounded", bounded, Sanitise(value)},
				{"boundedQuoted", boundedQuoted, Printable(value)},
			} {
				got := cutter.cut(value, cutLimit)
				body := strings.TrimSuffix(got, truncationMark)
				if !utf8.ValidString(body) {
					t.Fatalf("%s(%q, %d) = %q, which is not valid UTF-8: the cut split a character", cutter.name, value, cutLimit, got)
				}
				assertPrintable(t, []byte(got), "")
				if utf8.RuneCountInString(body) > cutLimit || !strings.HasPrefix(cutter.whole, body) {
					t.Errorf("%s(%q, %d) = %q", cutter.name, value, cutLimit, got)
				}
			}
			if _, whole := readBack(strings.TrimSuffix(bounded(value, cutLimit), truncationMark)); !whole {
				t.Errorf("bounded(%q, %d) ends inside an escape", value, cutLimit)
			}
			for width := 1; width <= cutLimit; width++ {
				for _, row := range wrapQuoted(Printable(value), width) {
					if !utf8.ValidString(row) {
						t.Fatalf("wrapQuoted(%q, %d) split a character: %q", value, width, row)
					}
				}
			}
		}
	}
}

func TestBoundedList(t *testing.T) {
	kept, omitted := boundedList([]string{"a", "b\n", "c", "d"}, 2, 10)
	if strings.Join(kept, ",") != `a,b\n` || omitted != 2 {
		t.Errorf("kept %q, omitted %d", kept, omitted)
	}
	if kept, omitted = boundedList([]string{"a", "b"}, 0, 10); len(kept) != 2 || omitted != 0 {
		t.Errorf("a limit of zero should keep every item: %q, %d", kept, omitted)
	}
}

func TestPostQuantum(t *testing.T) {
	for name, want := range map[string]bool{
		"sntrup761x25519-sha512@openssh.com": true,
		"mlkem768x25519-sha256":              true,
		"X25519MLKEM768":                     true,
		"SecP256r1MLKEM768":                  true,
		"X25519Kyber768Draft00":              true,
		"curve25519-sha256":                  false,
		"ecdh-sha2-nistp256":                 false,
		"diffie-hellman-group16-sha512":      false,
		"X25519":                             false,
		"":                                   false,
	} {
		if got := postQuantum(name); got != want {
			t.Errorf("postQuantum(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestCompactRanges(t *testing.T) {
	for want, ports := range map[string][]int{
		"":                 nil,
		"22":               {22},
		"1-3":              {3, 1, 2, 2},
		"1-21,23-79,443":   append(append(firstPorts(21), rangeOf(23, 79)...), 443),
		"80,443,8000-8002": {8001, 443, 80, 8000, 8002},
	} {
		if got := compactRanges(ports); got != want {
			t.Errorf("compactRanges = %q, want %q", got, want)
		}
	}
}

// rangeOf returns the ports from first to last.
func rangeOf(first, last int) []int {
	var ports []int
	for p := first; p <= last; p++ {
		ports = append(ports, p)
	}
	return ports
}

// TestCPEURI checks the conversion with the names the CPE Naming
// Specification 2.3 uses as its examples (NIST IR 7695): each URI is the one
// section 6.1.2.4 gives for the name, and the formatted string is the same
// name in the form of section 6.2. It also checks that input which is not a
// formatted string is refused.
func TestCPEURI(t *testing.T) {
	for in, want := range map[string]string{
		"cpe:2.3:a:microsoft:internet_explorer:8.0.6001:beta:*:*:*:*:*:*":              "cpe:/a:microsoft:internet_explorer:8.0.6001:beta",
		"cpe:2.3:a:microsoft:internet_explorer:8.*:sp?:*:*:*:*:*:*":                    "cpe:/a:microsoft:internet_explorer:8.%02:sp%01",
		"cpe:2.3:a:hp:insight_diagnostics:7.4.0.1570:-:*:*:online:win2003:x64:*":       "cpe:/a:hp:insight_diagnostics:7.4.0.1570:-:~~online~win2003~x64~",
		"cpe:2.3:a:hp:openview_network_manager:7.51:*:*:*:*:linux:*:*":                 "cpe:/a:hp:openview_network_manager:7.51::~~~linux~~",
		`cpe:2.3:a:foo\\bar:big\$money_manager_2010:*:*:*:*:special:ipod_touch:80gb:*`: "cpe:/a:foo%5cbar:big%24money_manager_2010:::~~special~ipod_touch~80gb~",
		"cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*":                                 "cpe:/a:openbsd:openssh:9.6:p1",
		"cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*":                                 "cpe:/o:linux:linux_kernel",
		`cpe:2.3:a:vendor:a\:b:1.0:*:*:en-us:*:*:*:*`:                                  "cpe:/a:vendor:a%3ab:1.0:::en-us",
	} {
		if got, ok := cpeURI(in); !ok || got != want {
			t.Errorf("cpeURI(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{"", "cpe:/a:openbsd:openssh:9.6p1", "cpe:2.3:a:too:few", "cpe:2.3:a:v:p:1:*:*:*:*:*:*:*:extra",
		`cpe:2.3:a:v:p:1\`, "cpe:2.3:a:v:p with space:1:*:*:*:*:*:*:*"} {
		if got, ok := cpeURI(in); ok {
			t.Errorf("cpeURI(%q) = %q; want it refused", in, got)
		}
	}
}
