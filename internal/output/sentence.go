package output

import (
	"unicode"
	"unicode/utf8"

	"github.com/cortextrace/raadmap/internal/firstword"
)

// This file holds the one rule for the first letter of a sentence of
// RaadMap's own that is said in more than one place: a note, above all,
// and the sentence of a caveat.
//
// Where such a sentence is printed on its own, at the start of a line or
// after a label such as "Note: ", it begins with a capital letter. That is
// how it is kept, and how the JSON lines and the XML document carry it.
// Where it goes on inside another sentence, after words such as "Even so, ",
// it begins with a small one. Each form is made here and nowhere else, so
// no caller keeps a second copy of a sentence for the sake of one letter.

// StartOfLine returns a sentence as it stands when it is printed on its
// own: with a capital first letter. Every place that prints a note on a
// line of its own passes the note through it, so a note begins with a
// capital whoever worded it.
//
// Only a plain word is changed: a first word written in small letters and
// nothing else ("the", "vulnerabilities"). A sentence that begins with
// anything else is returned as it is, because anything else may be a value
// and a scanner must never alter a value. That covers an address
// ("fd00:db8::2", which would otherwise be printed as an address nobody
// holds), a name with a dot or a digit in it, a hardware address, a number,
// an option such as -PR, a quoted command, and a name written with a
// capital inside it ("macOS").
//
// A value that happens to be one small word (the bare name of a host, say)
// cannot be told from a word, so no rule here can protect it. What does is
// the wording: no note and no caveat begins with a value. A test in each
// package that words notes holds every format to that. Those tests and this
// function take the first word of a sentence from one place
// (internal/firstword), so what they pass as a word is what is read here.
func StartOfLine(sentence string) string {
	if !firstword.IsSmall(firstword.Of(sentence)) {
		return sentence
	}
	return withFirstLetter(sentence, unicode.ToUpper)
}

// MidSentence returns a sentence as it stands when it goes on inside
// another, after words such as "Even so, " or after a colon: with a small
// first letter.
//
// Only an ordinary word at the start of a sentence is changed: one capital
// followed by small letters and nothing else ("At", "The", "A"). An
// abbreviation ("IPv6", "TCP"), a name with a capital inside it
// ("RaadMap") and anything that is not a word are returned unchanged. A
// name that is written with one capital ("Linux") cannot be told from an
// ordinary word, so a sentence that begins with such a name must not be
// handed to it.
func MidSentence(sentence string) string {
	if !firstword.IsCapitalised(firstword.Of(sentence)) {
		return sentence
	}
	return withFirstLetter(sentence, unicode.ToLower)
}

// withFirstLetter returns sentence with its first character changed by
// change, which is unicode.ToUpper or unicode.ToLower.
func withFirstLetter(sentence string, change func(rune) rune) string {
	first, size := utf8.DecodeRuneInString(sentence)
	return string(change(first)) + sentence[size:]
}
