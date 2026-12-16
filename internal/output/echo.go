package output

// This file holds the one way a message repeats a word the user typed: an
// option the parser does not know, a value it cannot read, a command that
// does not exist, the name of a product or of a file. Every command of
// RaadMap (the scan, "vuln" and "vendor") repeats such a word through Echo
// or EchoQuoted, so the same word reads the same wherever a mistake in it
// is reported.

// EchoLimit is the most characters of one word a message repeats. It is
// above the length of the longest host name (253 characters), so a name
// that could be real is shown whole; a longer word is cut and marked.
const EchoLimit = 256

// echoQuote stands before and after a word EchoQuoted repeats.
const echoQuote = `"`

// Echo returns a word of the command line as a message repeats it. The
// word is a value RaadMap did not write, and it is treated as every such
// value is: Sanitise writes out each character that does not print and
// doubles a backslash. Nothing is dropped and nothing is turned into a
// space, so the word reads back to exactly what was typed, and the line it
// stands in holds one kind of escape. A word of more than EchoLimit
// characters is cut there, between two characters or escapes, and marked.
//
// Like Sanitise, Echo is applied once to a word and never to its own
// result.
func Echo(word string) string {
	return bounded(word, EchoLimit)
}

// EchoQuoted returns Echo between double quotes, for a word repeated in the
// middle of a sentence: "abc" is not a port number. A double quote inside
// the word is left as it is: an escape for it would be a second kind
// beside those of Sanitise.
func EchoQuoted(word string) string {
	return echoQuote + Echo(word) + echoQuote
}
