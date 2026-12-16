package vuln

import (
	"maps"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/notetest"
)

// TestEveryNoticeBeginsWithAWord reads the notices of the sources, which a
// report prints as closing notes, and holds each sentence of each to
// beginning with a word. A closing note is printed on a line of its own,
// where its first word is given a capital letter, and a value in the place
// of that word is no word (see internal/notetest).
func TestEveryNoticeBeginsWithAWord(t *testing.T) {
	notices, err := notetest.Constants("doc.go")
	if err != nil {
		t.Fatal(err)
	}
	maps.DeleteFunc(notices, func(name, _ string) bool { return !strings.HasSuffix(name, "Notice") })
	if len(notices) == 0 {
		t.Fatal("doc.go holds no notice: this test reads nothing")
	}
	for _, fault := range notetest.CheckConstants(notices) {
		t.Error(fault)
	}
}
