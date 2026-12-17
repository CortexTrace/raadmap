package db

import (
	"strings"
	"testing"
)

// TestAStreamOfDigitsNamesNothing holds the database to answers that say
// nothing: a port that sends only a run of one digit, or of the characters
// a mail filter writes in place of a banner, without the reply code every
// mail, news or file transfer greeting opens with, is named as no product
// and given no operating system, at any length a greeting is read to.
func TestAStreamOfDigitsNamesNothing(t *testing.T) {
	d, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, unit := range []string{"2", "0", "20", "2 0", "*"} {
		for _, n := range []int{1, 20, 500, 16 << 10} {
			answer := []byte(strings.Repeat(unit, n))
			for _, r := range d.MatchAll("greeting", answer) {
				t.Errorf("%d times %q is named %q (entry %s, operating system %q)", n, unit, r.Product, r.ID, r.OS)
			}
		}
	}
}
