// Package safetext makes text a scanned service sent safe to print and to
// store. A service's answer is untrusted: it may carry control characters,
// terminal escape sequences, invalid UTF-8 or simply far more text than a
// report should hold. Every value RaadMap reports from an answer, other
// than the quoted evidence, passes through this package first.
package safetext

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// truncationMark is appended to a value that was cut to its bound, so a
// reader can tell a short value from a shortened one.
const truncationMark = "..."

// Clean returns s with every run of white space folded into one space,
// every character that is not printable removed, invalid UTF-8 dropped and
// the result trimmed and cut to at most maxRunes characters. A value that
// was cut ends in "..." (counted within maxRunes).
//
// "Printable" is unicode.IsPrint: letters, marks, numbers, punctuation,
// symbols and the ASCII space. It excludes the C0 and C1 control
// characters (so no ESC can start a terminal escape sequence) and the
// format characters such as the bidirectional overrides that can make text
// display in a misleading order. It is for text that is not a service's
// answer, such as the names of a published list, where a character that
// does not print is noise. A field read from a service's answer goes
// through Field instead.
func Clean(s string, maxRunes int) string {
	return bounded(s, maxRunes, false)
}

// Field bounds a field read from a service's answer, such as an SSH
// server's software or an HTTP page title, and keeps every character the
// service sent: a control character, any other character that does not
// print and a byte that is not UTF-8 all stay as they came. Each output
// format makes them safe in its own way when it writes the field
// (output.Sanitise for the text formats, the XML and the HTML report, and
// the JSON encoding for the JSON lines). That is what lets a reader of a
// report tell an escape character the service sent, written \x1b, from
// the four characters \x1b it typed, written \\x1b, and a reader of the
// JSON lines get back the text the service sent.
//
// Only white space is changed: it is trimmed from both ends, and each run
// of ASCII white space (space, tab, line feed, vertical tab, form feed and
// carriage return) becomes one space, as HTML and HTTP treat it. Any other
// space, such as a no-break space, is kept. A value longer than maxRunes
// characters, a byte that is not UTF-8 counting as one, is cut after a
// whole character and ends in "..." (counted within maxRunes).
//
// The result is not safe to print as it is: it must reach the screen or a
// file through an output format, never directly.
func Field(s string, maxRunes int) string {
	return bounded(s, maxRunes, true)
}

// bounded is Clean, or Field when keep is set.
func bounded(s string, maxRunes int, keep bool) string {
	if maxRunes <= 0 {
		return ""
	}
	// pieces are the characters kept, each with a space before it when
	// white space came before it in s. A piece holds one character, or one
	// byte that is not UTF-8.
	var pieces []string
	kept := 0
	pendingSpace := false
	truncated := false
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		piece := s[i : i+size]
		i += size
		switch {
		case keep && isASCIISpace(r), !keep && unicode.IsSpace(r):
			pendingSpace = kept > 0
			continue
		case !keep && (r == utf8.RuneError || !unicode.IsPrint(r)):
			continue
		}
		need := 1
		if pendingSpace {
			need++
		}
		if kept+need > maxRunes {
			truncated = true
			break
		}
		if pendingSpace {
			piece = " " + piece
			pendingSpace = false
		}
		pieces = append(pieces, piece)
		kept += need
	}
	if !truncated {
		return strings.Join(pieces, "")
	}
	return markTruncated(pieces, kept, maxRunes)
}

// isASCIISpace reports whether r is ASCII white space: a space, tab, line
// feed, vertical tab, form feed or carriage return.
func isASCIISpace(r rune) bool {
	return r == ' ' || (r >= '\t' && r <= '\r')
}

// markTruncated ends the pieces of a value that was cut with the
// truncation mark, dropping whole pieces from the end until the value and
// the mark fit within maxRunes characters, so that a character is never cut
// in two. kept is the number of characters the pieces hold, a space before
// a piece counted as one.
func markTruncated(pieces []string, kept, maxRunes int) string {
	markRunes := utf8.RuneCountInString(truncationMark)
	if maxRunes <= markRunes {
		return strings.Join(pieces, "")
	}
	for len(pieces) > 0 && kept+markRunes > maxRunes {
		kept -= pieceLength(pieces[len(pieces)-1])
		pieces = pieces[:len(pieces)-1]
	}
	return strings.TrimRight(strings.Join(pieces, ""), " ") + truncationMark
}

// pieceLength is the number of characters a piece counts for: one, and one
// more for the space before it.
func pieceLength(piece string) int {
	if len(piece) > 1 && piece[0] == ' ' {
		return 2
	}
	return 1
}

// Token reports whether s is a non-empty run of at most maxBytes visible
// US-ASCII characters (0x21 to 0x7E) with none of the bytes in exclude. It
// is the test for protocol names such as an SSH algorithm or an HTTP
// method, which their specifications restrict to such characters.
func Token(s string, maxBytes int, exclude string) bool {
	if s == "" || len(s) > maxBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < firstVisible || c > lastVisible || strings.IndexByte(exclude, c) >= 0 {
			return false
		}
	}
	return true
}

// Visible US-ASCII bounds: every printable character except the space.
const (
	firstVisible = 0x21
	lastVisible  = 0x7e
)
