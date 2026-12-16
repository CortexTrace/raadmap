// Package firstword holds the one definition of the first word of a
// sentence, and of the two plain forms such a word can have.
//
// Two places read the first word of a note and must read the same one. The
// function that gives a note its capital on a line of its own
// (output.StartOfLine) changes a first word that is plain and leaves
// anything else alone, because anything else may be a value. The guard that
// reads the words of every note in the source (internal/notetest) refuses a
// note that begins with anything but a word. If the two cut a sentence in
// different places, the guard could pass a beginning that the first then
// treats as a value and prints without its capital. Both take the word from
// here, so they cannot.
package firstword

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Break is what ends the first word of a sentence: a space, and nothing
// else. A comma, a colon, a semicolon or a full stop that follows the
// letters is part of what stands first, so "however," is not the word
// "however". The reason is that a mark may belong to a value: "fd::" is an
// address, and "printer," may open a list of names.
const Break = " "

// Of returns a sentence up to its first space: its first word, or whatever
// stands in the place of one. It is empty for a sentence that is empty or
// begins with a space.
func Of(sentence string) string {
	word, _, _ := strings.Cut(sentence, Break)
	return word
}

// IsSmall reports whether word is a plain word in small letters: at least
// one letter, every one of them small, and nothing else. No capital, no
// digit and no mark of any kind: "the", but not "macOS", "nas2", "fd::" or
// "however,".
func IsSmall(word string) bool {
	return word != "" && allSmall(word)
}

// IsCapitalised reports whether word is a plain word as it begins a
// sentence: one capital, then small letters and nothing else ("At", "The",
// "A"). An abbreviation ("IPv6", "TCP") and a name with a capital inside it
// ("RaadMap") are not.
func IsCapitalised(word string) bool {
	first, size := utf8.DecodeRuneInString(word)
	return unicode.IsUpper(first) && allSmall(word[size:])
}

// allSmall reports whether every character of text is a small letter. It is
// true of empty text.
func allSmall(text string) bool {
	for _, r := range text {
		if !unicode.IsLower(r) {
			return false
		}
	}
	return true
}
