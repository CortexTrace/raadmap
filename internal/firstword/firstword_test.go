package firstword

import "testing"

// TestOfEndsAWordAtASpaceAndNowhereElse pins where a first word ends. A
// mark after the letters stays with them, so a word with a mark is never
// taken for the plain word inside it.
func TestOfEndsAWordAtASpaceAndNowhereElse(t *testing.T) {
	for in, want := range map[string]string{
		"the table could not be read":       "the",
		"The":                               "The",
		"however, nothing was sent":         "however,",
		"left out: 3 record(s)":             "left",
		"note: nothing was sent":            "note:",
		"printer. is not on one":            "printer.",
		"fd:: is this machine's own":        "fd::",
		"fd00:db8::2 is this machine's own": "fd00:db8::2",
		"one\ttwo three":                    "one\ttwo",
		" the table":                        "",
		"":                                  "",
	} {
		if got := Of(in); got != want {
			t.Errorf("Of(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestIsSmallIsTrueOfSmallLettersAndNothingElse(t *testing.T) {
	for word, want := range map[string]bool{
		"the":        true,
		"a":          true,
		"éclat":      true,
		"The":        false,
		"macOS":      false,
		"nas2":       false,
		"however,":   false,
		"fd::":       false,
		"it's":       false,
		"well-known": false,
		"-pr":        false,
		"":           false,
	} {
		if got := IsSmall(word); got != want {
			t.Errorf("IsSmall(%q) = %v, want %v", word, got, want)
		}
	}
}

func TestIsCapitalisedIsTrueOfOneCapitalThenSmallLetters(t *testing.T) {
	for word, want := range map[string]bool{
		"The":         true,
		"A":           true,
		"Éclat":       true,
		"the":         false,
		"IPv6":        false,
		"TCP":         false,
		"RaadMap":     false,
		"However,":    false,
		"Fd00:db8::2": false,
		"3":           false,
		"":            false,
	} {
		if got := IsCapitalised(word); got != want {
			t.Errorf("IsCapitalised(%q) = %v, want %v", word, got, want)
		}
	}
}
