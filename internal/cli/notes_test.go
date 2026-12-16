package cli

import (
	"testing"

	"github.com/cortextrace/raadmap/internal/notetest"
)

// notesFile is the file that holds the words of every note of a plan.
const notesFile = "notes.go"

// TestEveryNoteOfAPlanBeginsWithAWord reads the words of every note a plan
// can give and holds each sentence of each to beginning with a word of
// RaadMap's own. A note is printed on a line of its own and its first word
// is given a capital there; a value in that place (an option, an address, a
// number) is no word, and an address given a capital is another address.
func TestEveryNoteOfAPlanBeginsWithAWord(t *testing.T) {
	formats, err := notetest.Constants(notesFile)
	if err != nil {
		t.Fatal(err)
	}
	if len(formats) == 0 {
		t.Fatalf("%s holds no note: this test reads nothing", notesFile)
	}
	for _, fault := range notetest.CheckConstants(formats) {
		t.Error(fault)
	}
}

// TestANoteOfAPlanIsWordedInTheNotesFile reads the source of the package
// and fails when a note is added from anything but a constant of the notes
// file, or when a function other than Notef sets the notes of a plan. The
// test above reads that file and nothing else, so it holds every note only
// for as long as every note is worded there.
func TestANoteOfAPlanIsWordedInTheNotesFile(t *testing.T) {
	formats, err := notetest.Constants(notesFile)
	if err != nil {
		t.Fatal(err)
	}
	sinks, err := notetest.Sinks(".", "Notef")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range notetest.Unused(sinks, formats) {
		t.Errorf("%s is in the notes file and nothing adds it: take it out", name)
	}
	for _, fault := range notetest.CheckSinks(sinks, formats, "Notef") {
		t.Error(fault)
	}
}
