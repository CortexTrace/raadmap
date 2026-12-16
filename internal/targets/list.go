package targets

import (
	"bufio"
	"fmt"
	"io"
	"strings"
)

// Limits on a list file, so a wrong file (a binary, a log) fails with a
// message instead of filling memory.
const (
	// maxListLine is the longest line a list file may hold, in bytes.
	maxListLine = 64 * 1024
	// maxListItems is the most expressions one list file may hold.
	maxListItems = 1 << 20
)

// commentMark starts a comment that runs to the end of the line.
const commentMark = "#"

// ReadList reads target expressions from a list file. Expressions are
// separated by spaces, tabs, commas or new lines, and "#" starts a comment
// that runs to the end of its line. The expressions are returned as
// written; Parser.Parse and Parser.ParseExclusions expand them.
func ReadList(r io.Reader) ([]string, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, bufio.MaxScanTokenSize), maxListLine)
	var items []string
	for line := 1; sc.Scan(); line++ {
		text, _, _ := strings.Cut(sc.Text(), commentMark)
		for _, item := range strings.FieldsFunc(text, isListSeparator) {
			if !isPlainText(item) {
				return nil, fmt.Errorf("line %d does not hold target expressions: it contains a character that is not printable text", line)
			}
			if len(items) >= maxListItems {
				return nil, fmt.Errorf("more than %d entries", maxListItems)
			}
			items = append(items, item)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("line longer than %d bytes or unreadable: %w", maxListLine, err)
	}
	return items, nil
}

// isListSeparator reports whether r separates two expressions on a line.
func isListSeparator(r rune) bool {
	return r == ' ' || r == '\t' || r == ',' || r == '\r'
}

// Printable ASCII bounds: every form of target is written inside them,
// including internationalised names in their ASCII form (RFC 5890).
const (
	firstPrintable = 0x21
	lastPrintable  = 0x7e
)

// isPlainText reports whether item is made only of printable ASCII, which
// keeps the bytes of a wrong file out of error messages and lookups.
func isPlainText(item string) bool {
	for i := 0; i < len(item); i++ {
		if item[i] < firstPrintable || item[i] > lastPrintable {
			return false
		}
	}
	return true
}
