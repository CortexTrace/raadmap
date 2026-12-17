package names

import (
	"strings"

	"github.com/cortextrace/raadmap/internal/probe/safetext"
)

// maxHostNameLen is the longest host name the DNS allows (RFC 1035
// section 2.3.4).
const maxHostNameLen = 253

// cleanText bounds text a device supplied: white space is folded and the
// result is cut to maxTextRunes, and every other character is kept as the
// device sent it (safetext.Field), for the output formats to escape.
func cleanText(s string) string {
	return safetext.Field(s, maxTextRunes)
}

// isHostName reports whether name is made only of the characters a host
// name may hold and is no longer than the DNS allows.
func isHostName(name string) bool {
	if name == "" || len(name) > maxHostNameLen {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-', c == '_', c == '.':
		default:
			return false
		}
	}
	return true
}

// distinct appends name to names unless it is empty, already there in
// any mix of upper and lower case, or names is full.
func distinct(names []string, name string) []string {
	if name == "" || len(names) >= maxNamesPerSource {
		return names
	}
	for _, kept := range names {
		if strings.EqualFold(kept, name) {
			return names
		}
	}
	return append(names, name)
}
