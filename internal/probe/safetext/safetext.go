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
// display in a misleading order.
func Clean(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	var b strings.Builder
	kept := 0
	pendingSpace := false
	truncated := false
	for _, r := range s {
		if r == utf8.RuneError {
			continue
		}
		if unicode.IsSpace(r) {
			pendingSpace = kept > 0
			continue
		}
		if !unicode.IsPrint(r) {
			continue
		}
		need := 1
		if pendingSpace {
			need = 2
		}
		if kept+need > maxRunes {
			truncated = true
			break
		}
		if pendingSpace {
			b.WriteByte(' ')
			pendingSpace = false
		}
		b.WriteRune(r)
		kept += need
	}
	if !truncated {
		return b.String()
	}
	return markTruncated(b.String(), maxRunes)
}

// markTruncated replaces the tail of s with the truncation mark so the
// whole stays within maxRunes characters.
func markTruncated(s string, maxRunes int) string {
	markRunes := utf8.RuneCountInString(truncationMark)
	if maxRunes <= markRunes {
		return s
	}
	runes := []rune(s)
	if len(runes) > maxRunes-markRunes {
		runes = runes[:maxRunes-markRunes]
	}
	return strings.TrimRight(string(runes), " ") + truncationMark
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
