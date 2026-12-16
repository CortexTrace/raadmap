package output

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/cortextrace/raadmap/internal/notetest"
)

func TestStartOfLineGivesASentenceItsCapital(t *testing.T) {
	for in, want := range map[string]string{
		"the neighbour table could not be read": "The neighbour table could not be read",
		"vulnerabilities were not matched: x":   "Vulnerabilities were not matched: x",
		"At least 2 row(s) were passed over":    "At least 2 row(s) were passed over",
		"éclat":                                 "Éclat",
		"a":                                     "A",
		"":                                      "",
	} {
		if got := StartOfLine(in); got != want {
			t.Errorf("StartOfLine(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestStartOfLineNeverAltersAValue holds StartOfLine to changing a plain
// word and nothing else. An IPv6 address whose first letter is made a
// capital, "Fd00:db8::2", is an address nobody holds, and a scanner must
// not print one. Whatever stands first in a sentence and is not a word in
// small letters is a value, or may be one, and comes back as it went in.
func TestStartOfLineNeverAltersAValue(t *testing.T) {
	for what, in := range map[string]string{
		"an IPv6 address":                        "fd00:db8::2 is this machine's own",
		"an IPv6 address of letters alone":       "fe::ad is this machine's own",
		"an IPv6 address that ends in colons":    "fd:: is this machine's own",
		"a link-local address with its zone":     "fe80::1%en0 is this machine's own",
		"an IPv6 address alone":                  "fd00:db8::2",
		"a host name":                            "printer.example.org is not on one",
		"a host name with a digit":               "nas2 is not on one",
		"a host name that ends in a dot":         "printer. is not on one",
		"a list of names":                        "printer, scanner are not on one",
		"a hardware address":                     "aa:bb:cc:dd:ee:ff has no maker",
		"a hardware address written with dashes": "aa-bb-cc-dd-ee-ff has no maker",
		"a hardware address written with dots":   "aabb.ccdd.eeff has no maker",
		"a number":                               "3 IPv6 device(s) were left out",
		"a number in hexadecimal":                "0xff rows",
		"the name of an interface":               "en0 is down",
		"an option":                              "-PR applies only to attached networks",
		"a long option":                          "--no-vuln has no effect here",
		"a quoted command":                       `"raadmap vuln update" builds one`,
		"a name with a capital inside it":        "macOS has no such table",
		"a word with a mark after it":            "however, nothing was sent",
		"a byte that is not text":                "\xffnot text",
		"a space":                                " the table",
	} {
		if got := StartOfLine(in); got != in {
			t.Errorf("%s: StartOfLine(%q) = %q, want it unchanged", what, in, got)
		}
	}
}

// beginnings are things that can stand first in a sentence: plain words,
// words with a mark after them or inside them, names and values. The test
// below shows each to the guard and to the line, alone and with words after
// it.
var beginnings = []string{
	"the", "The", "a", "A", "éclat", "Éclat", "done",
	"however,", "However,", "note:", "Note:", "done;", "done.",
	"IPv6", "TCP", "RaadMap", "RaadMap's", "Known-exploited",
	"macOS", "known-exploited", "it's",
	"printer,", "printer.", "printer.example.org", "nas2", "en0",
	"fd::", "fe::ad", "fd00:db8::2", "fe80::1%en0", "aa:bb:cc:dd:ee:ff",
	"3", "0xff", "-PR", "--no-vuln", `"raadmap`, "%s", "%d", "",
}

// TestTheGuardAndTheLineReadOneFirstWord holds the guard that reads the
// words of every note (notetest.CheckFormat) and the function that gives a
// note its capital (StartOfLine) to one reading of a first word. What the
// guard passes, a line never prints with a small first letter. What a line
// gives a capital to, the guard passes as a word. Were the two to end a
// first word in different places, a note could pass the guard and still be
// taken for a value on its line.
func TestTheGuardAndTheLineReadOneFirstWord(t *testing.T) {
	passed, changed := 0, 0
	for _, beginning := range beginnings {
		for _, sentence := range []string{beginning, beginning + " is not on one"} {
			printed := StartOfLine(sentence)
			first, _ := utf8.DecodeRuneInString(printed)
			isPassed := notetest.CheckFormat(sentence) == nil
			isChanged := printed != sentence
			if isPassed && unicode.IsLower(first) {
				t.Errorf("the guard passes %q as beginning with a word, and a line prints it with a small first letter", sentence)
			}
			if isChanged && !isPassed {
				t.Errorf("a line prints %q as %q, and the guard says it begins with no word", sentence, printed)
			}
			if isPassed {
				passed++
			}
			if isChanged {
				changed++
			}
		}
	}
	if passed == 0 || changed == 0 || passed == 2*len(beginnings) {
		t.Errorf("of %d sentences the guard passed %d and a line changed %d: this test shows nothing", 2*len(beginnings), passed, changed)
	}
}

func TestMidSentenceGivesASentenceItsSmallLetter(t *testing.T) {
	for in, want := range map[string]string{
		"The neighbour table could not be read": "the neighbour table could not be read",
		"At least 2 row(s) were passed over":    "at least 2 row(s) were passed over",
		"A device can be missed":                "a device can be missed",
		"already small":                         "already small",
		"IPv6 devices are not looked for":       "IPv6 devices are not looked for",
		"TCP is tried first":                    "TCP is tried first",
		"RaadMap could not read the table":      "RaadMap could not read the table",
		"3 device(s) were left out":             "3 device(s) were left out",
		"Fd00:db8::2 is this machine's own":     "Fd00:db8::2 is this machine's own",
		"AA:BB:CC:DD:EE:FF has no maker":        "AA:BB:CC:DD:EE:FF has no maker",
		"Printer.example.org is not on one":     "Printer.example.org is not on one",
		"-PR applies only to attached networks": "-PR applies only to attached networks",
		"A":                                     "a",
		"":                                      "",
	} {
		if got := MidSentence(in); got != want {
			t.Errorf("MidSentence(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestEachCaveatReadsRightAloneAndInsideASentence holds every kind of
// caveat to the two forms of its sentence. Alone, as the note on the screen,
// the closing note of the readable report and the text of the JSON lines
// and the XML give it, it begins with a capital. Inside another sentence,
// as a refusal gives it after "Even so, ", it begins with a small letter
// and is otherwise the same sentence. A caveat added later that begins with
// a name would come out wrong inside a sentence, and fails here.
func TestEachCaveatReadsRightAloneAndInsideASentence(t *testing.T) {
	for _, c := range []struct {
		caveat        Caveat
		alone, inside string
	}{
		{NeighbourTablePartial(2), "At least 2 row(s) of the neighbour table", "at least 2 row(s) of the neighbour table"},
		{NeighbourTableUnread("refused"), "The neighbour table could not be read, so devices", "the neighbour table could not be read, so devices"},
		{IPv6SearchTableUnread("refused"), "The neighbour table could not be read, so the IPv6", "the neighbour table could not be read, so the IPv6"},
	} {
		text := c.caveat.Text
		if len(text) < len(c.alone) || text[:len(c.alone)] != c.alone {
			t.Errorf("%s: the sentence %q does not begin %q", c.caveat.Kind, text, c.alone)
			continue
		}
		if text != StartOfLine(text) {
			t.Errorf("%s: the sentence %q is not in the form it has on a line of its own", c.caveat.Kind, text)
		}
		inside := MidSentence(text)
		if inside[:len(c.inside)] != c.inside || inside[1:] != text[1:] {
			t.Errorf("%s: inside a sentence the caveat reads %q, want it to begin %q and be the same after its first letter", c.caveat.Kind, inside, c.inside)
		}
	}
}

// TestPrintedNoteIsTheNoteAsALineShowsIt checks the one function that makes
// a note ready for a line: a capital for a first word, every character a
// terminal could act on written out, and nothing else changed.
func TestPrintedNoteIsTheNoteAsALineShowsIt(t *testing.T) {
	for in, want := range map[string]string{
		"the table could not be read":                    "The table could not be read",
		"The address fd00:db8::2 is this machine's own":  "The address fd00:db8::2 is this machine's own",
		"fd00:db8::2 is this machine's own":              "fd00:db8::2 is this machine's own",
		"the reason given: refused\x1b[2J\nNote: forged": `The reason given: refused\x1b[2J\nNote: forged`,
		"": "",
	} {
		if got := PrintedNote(in); got != want {
			t.Errorf("PrintedNote(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestPrintedNoteCutsALongNoteOnce checks the limit on a note: one that is
// longer is cut at noteLimit characters as printed and marked, the cut
// never splits an escape, and a note that was cut is not cut again, so a
// writer that is handed a printed note prints it as it is.
func TestPrintedNoteCutsALongNoteOnce(t *testing.T) {
	exact := "the " + strings.Repeat("x", noteLimit-len("the "))
	if got := PrintedNote(exact); got != "T"+exact[1:] {
		t.Errorf("a note of exactly %d characters was changed beyond its capital: %q", noteLimit, got)
	}
	long := "the reason given: " + strings.Repeat("busy ", noteLimit)
	cut := PrintedNote(long)
	if want := "T" + long[1:noteLimit] + truncationMark; cut != want {
		t.Errorf("a long note is printed as %q, want its first %d characters and the mark", cut, noteLimit)
	}
	if again := PrintedNote(cut); again != cut {
		t.Errorf("a note that was cut is changed when it is printed again: %q", again)
	}
	// The escape that would straddle the limit is left out whole.
	hostile := strings.Repeat("y", noteLimit-2) + "\x1b" + strings.Repeat("z", 10)
	if got, want := PrintedNote(hostile), strings.Repeat("y", noteLimit-2)+truncationMark; got != want {
		t.Errorf("the cut split an escape: the note ends %q", got[len(got)-20:])
	}
}
