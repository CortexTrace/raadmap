package output

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// This file holds the one rule every report format shares for text a scanned
// service sent: nothing but printable characters leaves RaadMap. A banner, a
// page title, a certificate name or a reverse DNS name is chosen by whoever
// runs the service, so it may carry terminal escape sequences, characters that
// reorder the text on screen, or bytes that are not text at all.
//
// The rule has two steps, and each has one function:
//
//   - Sanitise is for a value, exactly as it arrived. It is applied once to
//     each value, by the code that puts the value into a line.
//   - Printable is for a line, or for text that was sanitised already. It
//     is the last check before text is written, and it may be applied any
//     number of times.

// Limits and marks for text taken from a service.
const (
	// truncationMark is appended to a field that was cut short.
	truncationMark = " [...]"
	// lastASCII is the highest ASCII character.
	lastASCII = 0x7f
)

// Sanitise returns a value with every character a terminal or a file format
// could act on replaced by a visible escape, so the result holds printable
// characters only:
//
//   - a backslash becomes \\;
//   - a line feed, carriage return or tab becomes \n, \r or \t;
//   - any other ASCII control character, and any byte that is not valid
//     UTF-8, becomes \xNN;
//   - any other character that does not print (the C1 control characters, the
//     characters that reorder or hide text, line and paragraph separators,
//     unassigned and private-use characters, and every space other than the
//     ASCII space) becomes \u{N}, N being its code point in hexadecimal.
//
// Printable text without a backslash, in any script, is returned unchanged.
//
// The backslash is doubled because every escape begins with one. With that,
// each backslash in the result begins an escape Sanitise wrote, so the
// result reads back to exactly one value: \x1b is the escape character, and
// the four characters a service sent to look like it are written \\x1b. It
// is also what lets text be cut or wrapped between escapes without ever
// cutting through a character (see escapeUnit).
//
// Sanitise is therefore applied once to a value and never to its own
// result, which would double each backslash again. Text that is sanitised
// already, and a whole line built from such text, go through Printable.
func Sanitise(s string) string {
	return escaped(s, true)
}

// Printable returns s with every character that does not print replaced by
// the escape Sanitise writes for it, and every backslash left as it is.
// Sanitised text, and any other text that holds printable characters only,
// is returned unchanged, so applying Printable again changes nothing.
//
// It is the last check before text is written: the writer of a line calls
// it on the whole line, whatever the line was built from, so a value that
// was never sanitised still cannot put a control character on a terminal.
// It does not stand in for Sanitise, because it leaves a value's own
// backslash single, which a reader cannot tell from the start of an escape.
func Printable(s string) string {
	return escaped(s, false)
}

// escaped returns s with every character that does not print replaced by
// its escape and, when doubleBackslash is set, every backslash by two.
func escaped(s string, doubleBackslash bool) string {
	if isPrintableASCII(s) && !(doubleBackslash && strings.ContainsRune(s, escapeLead)) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size <= 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r == escapeLead && doubleBackslash:
			b.WriteString(backslashEscape)
		default:
			writePrintable(&b, r)
		}
		i += size
	}
	return b.String()
}

// isPrintableASCII reports whether s holds printable ASCII only, the common
// case that needs no rewriting unless a backslash is to be doubled.
func isPrintableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < firstPrintable || s[i] > lastPrintable {
			return false
		}
	}
	return true
}

// writePrintable writes one valid character as it is when it prints, and
// otherwise the escape Sanitise describes for it.
func writePrintable(b *strings.Builder, r rune) {
	switch {
	case r == '\n':
		b.WriteString(`\n`)
	case r == '\r':
		b.WriteString(`\r`)
	case r == '\t':
		b.WriteString(`\t`)
	case r <= lastASCII && (r < firstPrintable || r > lastPrintable):
		fmt.Fprintf(b, `\x%02x`, r)
	case unicode.IsPrint(r):
		b.WriteRune(r)
	default:
		fmt.Fprintf(b, `\u{%x}`, r)
	}
}

// Escapes as Quote and Sanitise write them.
const (
	// escapeLead is the character every escape begins with.
	escapeLead = '\\'
	// backslashEscape stands for one backslash of the value.
	backslashEscape = `\\`
	// shortEscapeLength is the length of a two-character escape such as \n.
	shortEscapeLength = 2
	// shortEscapeLetters are the characters that may follow the backslash of
	// a two-character escape: \\, \n, \r and \t.
	shortEscapeLetters = `\nrt`
	// hexEscapeLetter follows the backslash of a \xNN escape, and
	// hexEscapeLength is the length of the whole escape.
	hexEscapeLetter = 'x'
	hexEscapeLength = 4
	// codePointEscapeOpen begins a \u{N} escape and codePointEscapeClose ends
	// it. N has from one to codePointEscapeDigits hexadecimal digits, the
	// longest being \u{10ffff}.
	codePointEscapeOpen   = `\u{`
	codePointEscapeClose  = '}'
	codePointEscapeDigits = 6
	// hexDigits are the digits Sanitise and Quote write an escape with.
	hexDigits = "0123456789abcdef"
)

// escapeUnit returns the escape, or failing that the single character, at
// the start of sanitised text: the smallest piece that may be cut off or
// moved to another line without splitting an escape or a character. s must
// not be empty.
//
// Only a whole escape counts as one. A backslash followed by anything else
// is a character by itself, and so is the character after it: text that
// reached here without being sanitised (which Printable allows) is still
// cut between characters, never inside one.
func escapeUnit(s string) string {
	if length := escapeLength(s); length > 0 {
		return s[:length]
	}
	_, size := utf8.DecodeRuneInString(s)
	return s[:size]
}

// escapeLength returns the length in bytes of the whole escape s begins
// with, or zero when s does not begin with one.
func escapeLength(s string) int {
	if len(s) < shortEscapeLength || s[0] != escapeLead {
		return 0
	}
	switch {
	case strings.IndexByte(shortEscapeLetters, s[1]) >= 0:
		return shortEscapeLength
	case s[1] == hexEscapeLetter && len(s) >= hexEscapeLength && allHexDigits(s[shortEscapeLength:hexEscapeLength]):
		return hexEscapeLength
	case strings.HasPrefix(s, codePointEscapeOpen):
		return codePointEscapeLength(s)
	}
	return 0
}

// codePointEscapeLength returns the length of the \u{N} escape s begins
// with, or zero when what follows \u{ is not one to codePointEscapeDigits
// hexadecimal digits and a closing brace.
func codePointEscapeLength(s string) int {
	digits := s[len(codePointEscapeOpen):]
	count := 0
	for count < len(digits) && count < codePointEscapeDigits && allHexDigits(digits[count:count+1]) {
		count++
	}
	if count == 0 || count == len(digits) || digits[count] != codePointEscapeClose {
		return 0
	}
	return len(codePointEscapeOpen) + count + 1
}

// allHexDigits reports whether every byte of s is a hexadecimal digit as
// the escapes write them, in lower case.
func allHexDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if strings.IndexByte(hexDigits, s[i]) < 0 {
			return false
		}
	}
	return true
}

// bounded returns a value sanitised and cut to at most limit characters as
// printed, with a mark after it when it was cut. The cut never splits an
// escape or a character, so the result is as wide as it claims however
// hostile s is. Like Sanitise, it is applied once to a value.
func bounded(s string, limit int) string {
	return cut(Sanitise(s), limit)
}

// boundedQuoted is bounded for an answer the scanner quoted already (see
// Quote), whose backslashes are those of its escapes and must not be doubled
// again. The text still goes through Printable, because a record can also
// come from a file or a program that filled the field by hand.
func boundedQuoted(quoted string, limit int) string {
	return cut(Printable(quoted), limit)
}

// cut returns clean, text that holds printable characters only, cut to at
// most limit characters with a mark after it when it was cut. The cut falls
// between two units (see escapeUnit).
func cut(clean string, limit int) string {
	if utf8.RuneCountInString(clean) <= limit {
		return clean
	}
	width, end := 0, 0
	for end < len(clean) {
		unit := escapeUnit(clean[end:])
		unitWidth := utf8.RuneCountInString(unit)
		if width+unitWidth > limit {
			break
		}
		width += unitWidth
		end += len(unit)
	}
	return clean[:end] + truncationMark
}

// boundedList returns up to limit items of list, each bounded to itemLimit
// characters, and how many items were left out. A limit of zero keeps every
// item.
func boundedList(list []string, limit, itemLimit int) (kept []string, omitted int) {
	if limit > 0 && len(list) > limit {
		omitted = len(list) - limit
		list = list[:limit]
	}
	kept = make([]string, len(list))
	for i, item := range list {
		kept[i] = bounded(item, itemLimit)
	}
	return kept, omitted
}

// joinNonEmpty joins the parts that are not empty with sep.
func joinNonEmpty(sep string, parts ...string) string {
	kept := make([]string, 0, len(parts))
	for _, part := range parts {
		if part != "" {
			kept = append(kept, part)
		}
	}
	return strings.Join(kept, sep)
}

// plural returns one when n is 1 and many otherwise, for counted nouns.
func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
