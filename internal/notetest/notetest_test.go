package notetest

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestCheckFormatPassesASentenceThatBeginsWithAWord(t *testing.T) {
	for _, format := range []string{
		"The address %s is this machine's own and left out: a machine is not its own neighbour.",
		"The option -A turns on every detail. Route tracing is asked for apart.",
		"the vulnerability index was built on %s, more than %d days ago.",
		"vulnerabilities were not matched: %s",
		"left out: %d more matching record(s).",
		"Known-exploited status comes from a catalogue.",
		"At least %d row(s) were passed over: a device can be missed. The rest of the table was read.",
		"IPv6 devices are not looked for.",
		"RaadMap's index was built for other products.",
		"done",
	} {
		if err := CheckFormat(format); err != nil {
			t.Errorf("CheckFormat(%q) = %v, want it passed", format, err)
		}
	}
}

// TestCheckFormatRefusesASentenceThatBeginsWithAValue is the rule itself: a
// sentence that begins with a formatting verb begins with whatever value is
// put there, an address among them, and one that begins with an option, a
// number or a quoted command begins with no word either.
func TestCheckFormatRefusesASentenceThatBeginsWithAValue(t *testing.T) {
	for what, format := range map[string]string{
		"a verb for an address":             "%s is this machine's own and left out.",
		"a verb for a number":               "%d IPv6 device(s) were left out.",
		"a verb in a later sentence":        "The option applies only to attached networks. %s not on one.",
		"a verb of any other kind":          "%v could not be listed.",
		"an option":                         "-A turns on every detail RaadMap has.",
		"a long option":                     "--no-vuln has no effect here.",
		"a number":                          "3 rows were passed over.",
		"a quoted command":                  `"raadmap vuln update" builds one.`,
		"a word joined to a verb":           "address%s is not on one.",
		"a space":                           " The table could not be read.",
		"nothing at all":                    "",
		"nothing after the last full stop":  "The table could not be read. ",
		"an address written into the words": "fd00:db8::2 is this machine's own.",
	} {
		if err := CheckFormat(format); err == nil {
			t.Errorf("%s: CheckFormat(%q) passed, want it refused", what, format)
		}
	}
}

// TestCheckFormatRefusesAFirstWordTheLineWouldNotTakeForOne holds the guard
// to the first word as the line that prints a note reads it: up to the next
// space, mark and all. A beginning that carries a mark, or that is written
// small with anything but small letters in it, is left as it is by that
// line, because it may be a value. So the guard judges the word with its
// comma, colon or semicolon, and refuses "however, ...": that note would be
// printed without its capital.
func TestCheckFormatRefusesAFirstWordTheLineWouldNotTakeForOne(t *testing.T) {
	for what, format := range map[string]string{
		"a small word with a comma":           "however, nothing was sent.",
		"a word with a comma":                 "However, nothing was sent.",
		"a word with a colon":                 "Note: nothing was sent.",
		"a word with a semicolon":             "Done; nothing was sent.",
		"a list of names":                     "printer, scanner are not on one.",
		"an address that ends in colons":      "fd:: is this machine's own.",
		"a first sentence of one word":        "done. The table was read.",
		"a later sentence of one word":        "The table was read. Done. Nothing else was sent.",
		"a last sentence of one word":         "The table was read. Done.",
		"a mark in a later sentence":          "The table was read. However, nothing was sent.",
		"a name with a capital inside it":     "macOS has no such table.",
		"a small word with a hyphen":          "known-exploited status comes from a catalogue.",
		"a small word with an apostrophe":     "it's not on one.",
		"a small name that ends in a digit":   "nas2 is not on one.",
		"a small name with a digit inside it": "en0 is down.",
	} {
		if err := CheckFormat(format); err == nil {
			t.Errorf("%s: CheckFormat(%q) passed, want it refused", what, format)
		}
	}
}

// sample is a small package that adds notes in each of the ways Sinks tells
// apart: from a named format, from a format of another package, from words
// written on the spot, from a variable, and by setting the field itself.
const sample = `package sample

const (
	goodNote  = "The table could not be read " + "(%s)."
	badNote   = "%d rows were passed over."
	rawNote   = ` + "`" + `"raadmap" is quoted.` + "`" + `
	otherSize = 3
)

func named(p *plan)    { p.Notef(goodNote, "refused") }
func foreign(r *rep)   { r.AddNotef(vuln.NVDNotice) }
func literal(p *plan)  { p.Notef("%s is this machine's own", addr) }
func variable(p *plan) { p.Notef(text) }
func direct(p *plan)   { p.Notes = append(p.Notes, "10.0.0.1 is down") }
func built() rep       { return rep{Notes: []string{"10.0.0.1 is down"}} }
func reads(p *plan)    { print(len(p.Notes)) }

func (p *plan) Notef(format string, args ...any) { p.Notes = append(p.Notes, format) }
`

// writeSample writes the sample package, with a test file beside it that
// must not be read, and returns its directory.
func writeSample(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, source := range map[string]string{
		"sample.go":      sample,
		"sample_test.go": "package sample\n\nfunc inATest(p *plan) { p.Notes = nil }\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestConstantsReadsTheStringConstantsOfAFile(t *testing.T) {
	got, err := Constants(filepath.Join(writeSample(t), "sample.go"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"goodNote": "The table could not be read (%s).",
		"badNote":  "%d rows were passed over.",
		"rawNote":  `"raadmap" is quoted.`,
	}
	if len(got) != len(want) {
		t.Errorf("constants = %q, want %q", got, want)
	}
	for name, text := range want {
		if got[name] != text {
			t.Errorf("%s = %q, want %q", name, got[name], text)
		}
	}
	faults := CheckConstants(got)
	if len(faults) != 2 || !strings.HasPrefix(faults[0], "badNote: ") || !strings.HasPrefix(faults[1], "rawNote: ") {
		t.Errorf("faults = %q, want one for badNote and one for rawNote, in that order", faults)
	}
}

// TestSinksFindsEveryWayANoteIsAdded checks the reader of a package's
// source against the sample: it finds each call of a method that adds a
// note and each place that sets the notes field, names the constant a note
// is worded from when there is one, and reads no test file.
func TestSinksFindsEveryWayANoteIsAdded(t *testing.T) {
	sinks, err := Sinks(writeSample(t), "Notef", "AddNotef")
	if err != nil {
		t.Fatal(err)
	}
	got := make(map[string]string)
	for _, sink := range sinks {
		got[sink.Function] = sink.Format
		if !strings.HasPrefix(sink.Where, "sample.go:") {
			t.Errorf("%s: found in %s, want only sample.go read", sink.Function, sink.Where)
		}
	}
	want := map[string]string{
		"named": "goodNote", "foreign": "vuln.NVDNotice",
		"literal": "", "variable": "text", "direct": "", "built": "", "Notef": "",
	}
	if len(got) != len(want) {
		t.Errorf("sinks = %q, want %q", got, want)
	}
	for function, format := range want {
		if found, ok := got[function]; !ok || found != format {
			t.Errorf("%s: format %q (found %v), want %q", function, found, ok, format)
		}
	}

	formats := map[string]string{"goodNote": "", "vuln.NVDNotice": "", "idleNote": ""}
	if unused := Unused(sinks, formats); !slices.Equal(unused, []string{"idleNote"}) {
		t.Errorf("unused = %q, want the one format no sink words a note from", unused)
	}
	delete(formats, "idleNote")
	var faulty []string
	for _, fault := range CheckSinks(sinks, formats, "Notef") {
		faulty = append(faulty, fault[strings.Index(fault, "(")+1:strings.Index(fault, ")")])
	}
	slices.Sort(faulty)
	if want := []string{"built", "direct", "literal", "variable"}; !slices.Equal(faulty, want) {
		t.Errorf("faults in %q, want them in %q: the named format, the format of another package and the method that adds a note pass", faulty, want)
	}
}
