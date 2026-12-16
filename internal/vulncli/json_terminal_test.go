package vulncli

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"unicode"
)

// actedOn is a made-up word holding characters a terminal acts on and the
// JSON encoder of the standard library writes as they are: one that
// reorders the text after it (U+202E), one that isolates text (U+2066),
// two control characters above ASCII (U+0085 and U+009B, which begins a
// control sequence on its own), the delete character and a byte order
// mark. An escape character is with them; the encoder escapes that one
// itself.
const actedOn = "9.6\u202e\u2066\u0085\u009b31m\x7f\ufeff\x1bp1"

// assertSafeJSON fails the test unless printed is JSON a terminal can show
// as it is: every character of it prints or ends a line, and none of the
// characters of actedOn is in it raw.
func assertSafeJSON(t *testing.T, what, printed string) {
	t.Helper()
	for _, r := range printed {
		if r != '\n' && !unicode.IsPrint(r) {
			t.Errorf("%s holds the character U+%04X raw; a terminal would act on it:\n%q", what, r, printed)
			return
		}
	}
	for _, r := range actedOn {
		if r > unicode.MaxASCII && strings.ContainsRune(printed, r) {
			t.Errorf("%s holds U+%04X raw:\n%q", what, r, printed)
		}
	}
}

// TestTheJSONOfALookupIsSafeToShowOnATerminal gives "vuln lookup -json" a
// version that holds characters a terminal acts on. The version is a word
// of the command line and the answer repeats it: what is printed must hold
// none of them raw, and must still decode to the word exactly as given.
func TestTheJSONOfALookupIsSafeToShowOnATerminal(t *testing.T) {
	h := newHarness(t)
	h.update()
	if status := h.run("lookup", "-dir", h.indexDir, "-db", h.dbDir, "-json", "-cpe", "cpe:2.3:a:openbsd:openssh", actedOn); status != ExitOK {
		t.Fatalf("lookup -json exited %d: %s", status, h.stderr.String())
	}
	assertSafeJSON(t, "the JSON of a lookup", h.stdout.String())
	var report lookupReport
	if err := json.Unmarshal(h.stdout.Bytes(), &report); err != nil {
		t.Fatalf("the JSON of a lookup does not parse: %v\n%s", err, h.stdout.String())
	}
	if report.Version != actedOn {
		t.Errorf("version read back = %q, want the word as given, %q", report.Version, actedOn)
	}
}

// TestTheJSONOfAStatusIsSafeToShowOnATerminal names, with -dir, an index
// folder whose name holds characters a terminal acts on, once where there
// is no index and once where there is one. "vuln status -json" repeats the
// folder: what is printed must hold none of the characters raw, and must
// still decode to the folder exactly as named.
func TestTheJSONOfAStatusIsSafeToShowOnATerminal(t *testing.T) {
	h := newHarness(t)
	absent := filepath.Join(t.TempDir(), "index "+actedOn)
	if status := h.run("status", "-json", "-dir", absent); status != ExitFailed {
		t.Fatalf("status -json of a folder with no index exited %d, want %d: %s", status, ExitFailed, h.stderr.String())
	}
	assertStatusNames(t, h, absent, false)

	h.indexDir = filepath.Join(t.TempDir(), "built "+actedOn)
	h.update()
	if status := h.run("status", "-json", "-dir", h.indexDir); status != ExitOK {
		t.Fatalf("status -json exited %d: %s", status, h.stderr.String())
	}
	assertStatusNames(t, h, h.indexDir, true)
}

// assertStatusNames checks the JSON of a status the harness has just
// printed: safe for a terminal, naming dir exactly, and reporting an index
// as present or not.
func assertStatusNames(t *testing.T, h *harness, dir string, present bool) {
	t.Helper()
	assertSafeJSON(t, "the JSON of a status", h.stdout.String())
	var report statusReport
	if err := json.Unmarshal(h.stdout.Bytes(), &report); err != nil {
		t.Fatalf("the JSON of a status does not parse: %v\n%s", err, h.stdout.String())
	}
	if report.Dir != dir || report.Present != present {
		t.Errorf("status read back dir %q, present %t; want %q, %t", report.Dir, report.Present, dir, present)
	}
}
